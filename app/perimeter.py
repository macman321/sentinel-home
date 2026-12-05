"""Perimeter status: live state of the OPNsense firewall and its security services, plus events that
network devices (e.g. a managed switch) send by syslog. Pulled from the OPNsense REST API (opnsense section
of the config; key and secret from the environment) and cached briefly so page refreshes never hammer the
firewall. Nothing here connects to a switch: switch events only appear if the switch sends syslog.
"""
import sys
import threading
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parent))

_CACHE = {"ts": 0, "data": None}
_LOCK = threading.Lock()
TTL = 15


def _client():
    from ingest import opnsense
    return opnsense.OPNsense(timeout=8)


def _get(c, path):
    try:
        r = c._sess().get(c.base_url + path, timeout=8)
        return r.json() if r.ok else None
    except Exception:
        return None


def _switch():
    """Events from network devices listed in syslog.network_devices (link up/down, logins). Passive only."""
    from sentinel_home import config
    devs = [str(x) for x in config.get()["syslog"]["network_devices"] or []]
    sw = {"devices": devs, "state": "pending" if not devs else "off", "events": []}
    try:
        import telemetry
    except Exception:
        return sw
    try:
        day = time.time() - 86400
        q = telemetry._q
        sw["link_flaps_24h"] = q("SELECT count(*) n FROM device_events WHERE ts>? AND kind='link_down'", (day,))[0]["n"]
        sw["logins_24h"] = q("SELECT count(*) n FROM device_events WHERE ts>? AND kind='login'", (day,))[0]["n"]
        sw["events"] = q("SELECT ts, kind, port, msg FROM device_events ORDER BY ts DESC LIMIT 12")
        last = q("SELECT max(ts) t FROM device_events")
        sw["last_event"] = last[0]["t"] if last else None
        if sw["last_event"] and time.time() - sw["last_event"] < 7 * 86400:
            sw["state"] = "live"
    except Exception:
        sw["events"] = []
    return sw


def _telemetry_counts():
    try:
        import telemetry
    except Exception:
        return {}
    try:
        day = time.time() - 86400
        q = telemetry._q
        return {
            "fw_events": q("SELECT count(*) n FROM fw_events WHERE ts>?", (day,))[0]["n"],
            "fw_blocked": q("SELECT count(*) n FROM fw_events WHERE ts>? AND action='block'", (day,))[0]["n"],
            "dns": q("SELECT count(*) n FROM dns_queries WHERE ts>?", (day,))[0]["n"],
            "dns_blocked": q("SELECT count(*) n FROM dns_queries WHERE ts>? AND blocked=1", (day,))[0]["n"],
            "ids": q("SELECT count(*) n FROM ids_alerts WHERE ts>?", (day,))[0]["n"],
        }
    except Exception:
        return {}


def _collect():
    out = {"ts": time.time(), "firewall": {"state": "off"}, "services": [], "switch": _switch(),
           "telemetry": _telemetry_counts()}
    try:
        import inside
        out["mirror"] = inside.sensor()
    except Exception as e:
        out["mirror"] = {"error": str(e)}
    try:
        c = _client()
    except Exception as e:
        out["firewall"]["error"] = str(e)
        return out
    if not c.configured:
        out["firewall"] = {"state": "pending", "error": c.why_not()}
        return out
    info = _get(c, "/api/diagnostics/system/system_information") or {}
    res = _get(c, "/api/diagnostics/system/systemResources") or {}
    gw = _get(c, "/api/routes/gateway/status") or {}
    if not info:
        out["firewall"] = {"state": "off", "url": c.base_url}
        return out
    mem = res.get("memory", {})
    wan = next((g for g in gw.get("items", []) if g.get("name", "").startswith("WAN") and "6" not in g.get("name", "")), {})
    out["firewall"] = {
        "state": "live", "url": c.base_url, "name": info.get("name"),
        "version": (info.get("versions") or ["?"])[0].replace("-amd64", ""),
        "os": (info.get("versions") or ["", "?"])[1] if len(info.get("versions") or []) > 1 else None,
        "mem_used_pct": round(100 * float(mem.get("used", 0)) / float(mem.get("total", 1)), 1) if mem.get("total") else None,
        "wan": {"address": wan.get("address"), "status": wan.get("status_translated") or wan.get("status"),
                "delay": wan.get("delay"), "loss": wan.get("loss")},
        "pinned": bool(c.fingerprint or c.ca_path),
    }
    ids = _get(c, "/api/ids/service/status") or {}
    ids_cfg = (_get(c, "/api/ids/settings/get") or {}).get("ids", {}).get("general", {})
    mode = next((k for k, v in (ids_cfg.get("mode") or {}).items() if v.get("selected")), "pcap")
    dns_tot = _get(c, "/api/unbound/overview/totals/10") or {}
    cs = _get(c, "/api/crowdsec/service/status") or {}
    alias = _get(c, "/api/firewall/alias_util/list/" + c.alias) or {}
    quarantined = len(alias.get("rows", [])) if isinstance(alias, dict) else 0
    out["services"] = [
        {"id": "ids", "name": "Intrusion detection", "engine": "Suricata", "icon": "siren",
         "state": "live" if ids.get("status") == "running" else "off",
         "mode": "Blocking (IPS)" if mode in ("netmap", "divert") else "Alert only (IDS)",
         "detail": "ET Open + abuse.ch rule sets on WAN and LAN"},
        {"id": "dns", "name": "DNS filtering", "engine": "Unbound DNSBL", "icon": "shield-ban",
         "state": "live" if dns_tot.get("blocklist_size") else "warn",
         "mode": f"{int(dns_tot.get('blocklist_size') or 0):,} domains",
         "detail": f"{int(dns_tot.get('total') or 0):,} queries · {int((dns_tot.get('blocked') or {}).get('total') or 0):,} blocked since start",
         "top": [k.rstrip(".") for k in list((dns_tot.get("top") or {}).keys())[:5]]},
        {"id": "crowdsec", "name": "Community blocklist", "engine": "CrowdSec", "icon": "users",
         "state": "live" if cs.get("status") == "running" else "off",
         "mode": "Firewall bouncer", "detail": "Shares and receives attacker IPs worldwide"},
        {"id": "quarantine", "name": "Quarantine", "engine": "Sentinel Home → firewall", "icon": "ban",
         "state": "live", "mode": "You approve every block",
         "detail": f"{quarantined} device(s) quarantined · auto-expire · gateway and this machine protected"},
    ]
    return out


def snapshot(force=False):
    from sentinel_home import config
    if config.demo():
        from sentinel_home import demo
        return demo.perimeter()
    if not config.really_enabled("opnsense"):
        return {"ts": time.time(), "firewall": {"state": "pending", "error": "opnsense.enabled is false"},
                "services": [], "switch": _switch(), "telemetry": _telemetry_counts()}
    with _LOCK:
        if force or not _CACHE["data"] or time.time() - _CACHE["ts"] > TTL:
            _CACHE["data"] = _collect()
            _CACHE["ts"] = time.time()
        return _CACHE["data"]
