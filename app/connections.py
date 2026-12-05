"""Internet connections, enriched with geo/ASN/threat intel. Two scopes, same row shape:

  scope="home"  every device in the house: Zeek conn.log from a switch mirror port (zeek_conn), named with the
                TLS SNI / DNS answer each device actually used, attributed to devices (IPv6 via MAC).
                Needs the zeek integration.
  scope="mac"   this machine only: `lsof` every 15 s, with process names. (The scope keeps its original
                id "mac" in the API; it works the same on Linux.)

Home rows also pick up this machine's process names when it talks to the same endpoint.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sentinel_home import config  # noqa: E402

try:
    from ingest import intel as ti  # threat-intel + geo (built by the ingest package)
except Exception:  # package not ready yet
    ti = None


def home_point():
    """Where arcs on the globe start: network.home_location. Leave lat/lng empty to draw no home marker.
    Use a rough location (your city), never an exact address."""
    if config.demo():
        return {"lat": 39.8, "lng": -98.6, "label": "Sample home (made up)"}
    loc = config.get()["network"]["home_location"]
    return {"lat": loc.get("lat"), "lng": loc.get("lng"), "label": str(loc.get("label") or "Home")}


HOME = home_point()
_state = {"ts": 0, "conns": {}, "history": {}}
_lock = threading.Lock()


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast  # ff0e::/16 multicast counts as "global" to ipaddress


def _enrich(ip: str, with_rdns: bool = True) -> dict:
    out = {"country": None, "city": None, "cc": None, "asn": None, "as_org": None, "lat": None, "lng": None, "intel": [], "rdns": None}
    if with_rdns:  # whole-home rows are named from the SNI/DNS the device used instead (no 1.5 s lookups x 2,000)
        from rdns import rdns  # reverse DNS often names the service outright (dns.google, *.1e100.net)
        out["rdns"] = rdns(ip)
    if ti is None:
        return out
    try:
        g = ti.geo(ip) or {}
        out.update({"country": g.get("country"), "city": g.get("city"), "cc": g.get("cc"), "asn": g.get("asn"), "as_org": g.get("as_org"),
                    "lat": g.get("lat"), "lng": g.get("lon") if g.get("lon") is not None else g.get("lng")})
        out["intel"] = ti.ip_intel(ip) or []
    except Exception as e:
        out["error"] = str(e)
    return out


_cache: dict[str, dict] = {}


def collect():
    if not shutil.which("lsof"):
        _state["error"] = "lsof is not installed, so this machine's connections can't be listed"
        return
    out = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-iUDP"], capture_output=True, text=True, timeout=20).stdout
    now = time.time()
    conns = {}
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        proc, name = parts[0].replace("\\x20", " "), parts[-1] if parts[-1] != "(ESTABLISHED)" else parts[-2]
        m = re.search(r"->\[?([0-9a-fA-F:.]+?)\]?:(\d+)$", name)
        if not m:
            continue
        rip, rport = m.group(1), int(m.group(2))
        if not _public(rip):
            continue
        key = (rip, rport)
        c = conns.setdefault(key, {"ip": rip, "port": rport, "procs": set(), "sockets": 0})
        c["procs"].add(proc)
        c["sockets"] += 1
    with _lock:
        hist = _state["history"]
        for (rip, rport), c in conns.items():
            if rip not in _cache or _cache[rip].get("no_rdns"):
                _cache[rip] = _enrich(rip)
            h = hist.setdefault(rip, {"ip": rip, "first_seen": now, "ports": set(), "procs": set()})
            h["last_seen"] = now
            h["ports"].add(rport)
            h["procs"] |= c["procs"]
        for k in [k for k, v in hist.items() if now - v["last_seen"] > 24 * 3600]:
            hist.pop(k, None)
        _state.update(ts=now, conns=conns)


def loop():
    while True:
        try:
            collect()
        except Exception as e:
            print("connections error", e, file=sys.stderr)
        time.sleep(15)


def snapshot():
    with _lock:
        now = time.time()
        live = {}
        for (rip, rport), c in _state["conns"].items():
            e = live.setdefault(rip, {"ip": rip, "ports": set(), "procs": set(), "sockets": 0})
            e["ports"].add(rport); e["procs"] |= c["procs"]; e["sockets"] += c["sockets"]
        rows = []
        for rip, h in _state["history"].items():
            g = _cache.get(rip, {})
            l = live.get(rip)
            rows.append({"ip": rip, "live": bool(l), "sockets": l["sockets"] if l else 0,
                         "ports": sorted(h["ports"]), "procs": sorted(h["procs"]),
                         "first_seen": h["first_seen"], "last_seen": h["last_seen"],
                         "new": now - h["first_seen"] < 900, **{k: g.get(k) for k in ("country", "city", "cc", "asn", "as_org", "lat", "lng", "rdns")},
                         "intel": g.get("intel") or []})
        rows.sort(key=lambda r: (not r["intel"], not r["live"], -r["sockets"]))
        by_cc, by_org = {}, {}
        for r in rows:
            if r["live"]:
                by_cc[r["cc"] or "??"] = by_cc.get(r["cc"] or "??", 0) + 1
                by_org[r["as_org"] or "Unknown"] = by_org.get(r["as_org"] or "Unknown", 0) + 1
        return {"home": home_point(), "ts": _state["ts"], "geo_ready": ti is not None, "rows": rows, "error": _state.get("error"),
                "live": sum(1 for r in rows if r["live"]), "intel_hits": sum(1 for r in rows if r["intel"]),
                "by_country": sorted(by_cc.items(), key=lambda x: -x[1]), "by_org": sorted(by_org.items(), key=lambda x: -x[1])[:10],
                "scope": "mac", "source": "Live sockets on this machine · lsof"}


# ------------------------------------------------------------------ whole home (Zeek, switch mirror)
_home_cache = {"ts": 0, "key": None, "data": None}
LIVE_S = 300          # a Zeek connection ending (or a Mac socket open) within 5 min counts as live
MAX_ROWS = 600        # endpoints returned to the page (sorted: intel, live, bytes)


def _local(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return config.is_home_addr(a)


def _home_rows(hours, names, mac_names):
    import telemetry
    since = time.time() - hours * 3600
    pairs = telemetry._q(
        "SELECT resp_h ip, orig_h dev, count(*) n, sum(coalesce(orig_bytes,0)) up, sum(coalesce(resp_bytes,0)) down, "
        "min(ts) first, max(ts + coalesce(duration,0)) last, group_concat(DISTINCT resp_p) ports, "
        "group_concat(DISTINCT proto) protos "
        "FROM zeek_conn WHERE ts>=? AND local_orig=1 AND coalesce(local_resp,0)=0 GROUP BY resp_h, orig_h", (since,))
    if not pairs:
        return None
    ip_mac = {r["ip"]: (r["mac"] or "").lower() for r in telemetry._q(
        "SELECT orig_h ip, max(orig_mac) mac FROM zeek_conn WHERE ts>=? AND local_orig=1 GROUP BY orig_h", (since,))}
    sni = {}
    for r in telemetry._q("SELECT resp_h ip, sni, count(*) n FROM zeek_tls WHERE ts>=? AND sni IS NOT NULL "
                          "GROUP BY resp_h, sni ORDER BY n DESC", (since,)):
        sni.setdefault(r["ip"], r["sni"])
    dns = {r["ip"]: r["q"] for r in telemetry._q(
        "SELECT j.value ip, max(query) q FROM zeek_dns, json_each(zeek_dns.answers) j "
        "WHERE ts>=? AND answers IS NOT NULL GROUP BY j.value", (since,))}

    def dev_name(ip):
        if ip in names:
            return names[ip]
        mac = ip_mac.get(ip)
        return (mac_names or {}).get(mac) if mac else None

    # Device identity = MAC (one phone's IPv4 + IPv6 addresses are one device). Generic or duplicate names
    # ("Private-address device", "iPhone") get a short MAC suffix so different devices never merge.
    ident = {}
    for d in {p["dev"] for p in pairs}:
        mac = ip_mac.get(d)
        ident[d] = {"key": mac or d, "name": dev_name(d), "mac": mac}
    by_name = {}
    for v in ident.values():
        if v["name"]:
            by_name.setdefault(v["name"], set()).add(v["key"])
    for v in ident.values():
        if v["name"] and (len(by_name[v["name"]]) > 1 or v["name"].startswith("Private")) and v["mac"]:
            v["name"] = "%s · %s" % (v["name"], v["mac"][-5:].replace(":", ""))
    ipv4 = {}
    for d, v in ident.items():
        if "." in d:
            ipv4[v["key"]] = d

    agg = {}
    for p in pairs:
        a = agg.setdefault(p["ip"], {"ip": p["ip"], "n": 0, "up": 0, "down": 0, "first": p["first"], "last": p["last"],
                                     "ports": set(), "protos": set(), "devs": {}})
        a["n"] += p["n"]; a["up"] += p["up"]; a["down"] += p["down"]
        a["first"] = min(a["first"], p["first"]); a["last"] = max(a["last"], p["last"] or 0)
        a["ports"] |= {int(x) for x in (p["ports"] or "").split(",") if x.isdigit()}
        a["protos"] |= set((p["protos"] or "").split(",")) - {""}
        v = ident[p["dev"]]
        e = a["devs"].setdefault(v["key"], {"name": v["name"], "ip": ipv4.get(v["key"], p["dev"]), "bytes": 0,
                                            "last": 0})
        e["bytes"] += p["up"] + p["down"]
        e["last"] = max(e["last"], p["last"] or 0)

    with _lock:
        mac_procs = {h["ip"]: h["procs"] for h in _state["history"].values()}
        mac_live = {rip for (rip, _p) in _state["conns"]}
    now = time.time()
    rows = []
    for rip, a in agg.items():
        if not _public(rip):
            continue
        devs = sorted(a["devs"].values(), key=lambda e: -e["bytes"])
        rows.append({"ip": rip, "name": sni.get(rip) or dns.get(rip), "conns": a["n"], "bytes_out": a["up"],
                     "bytes_in": a["down"], "ports": sorted(a["ports"]), "protos": sorted(a["protos"]),
                     "devices": devs, "procs": sorted(mac_procs.get(rip, ())),
                     "first_seen": a["first"], "last_seen": a["last"],
                     "live": now - (a["last"] or 0) < LIVE_S or rip in mac_live})
    return rows


def home_snapshot(hours=24, names=None, mac_names=None):
    """Whole-house view. Falls back to the this-machine view when the mirror sensor has no data."""
    key = (hours, len(names or {}))
    if _home_cache["data"] and _home_cache["key"] == key and time.time() - _home_cache["ts"] < 20:
        return _home_cache["data"]
    rows = _home_rows(hours, names or {}, mac_names or {})
    if rows is None:
        out = snapshot()
        out["fallback"] = ("Whole-home view needs the zeek integration (a mirror-port sensor); showing this machine only."
                           if not config.enabled("zeek") else
                           "The whole-home sensor (Zeek on a mirror port) has no data yet; showing this machine only.")
        return out
    now = time.time()
    for r in rows:
        if r["ip"] not in _cache:
            _cache[r["ip"]] = dict(_enrich(r["ip"], with_rdns=False), no_rdns=True)
        g = _cache[r["ip"]]
        r.update({k: g.get(k) for k in ("country", "city", "cc", "asn", "as_org", "lat", "lng")})
        r["rdns"] = r.pop("name") or g.get("rdns")
        r["intel"] = g.get("intel") or []
        r["new"] = now - r["first_seen"] < 900 and now - (_home_cache.get("started") or now) > 3600
        r["sockets"] = r["conns"]
    rows.sort(key=lambda r: (not r["intel"], not r["live"], -(r["bytes_in"] + r["bytes_out"])))
    by_cc, by_org, devs = {}, {}, {}
    for r in rows:
        if r["live"]:
            by_cc[r["cc"] or "??"] = by_cc.get(r["cc"] or "??", 0) + 1
            by_org[r["as_org"] or "Unknown"] = by_org.get(r["as_org"] or "Unknown", 0) + 1
        for d in r["devices"]:
            k = d["name"] or d["ip"]
            e = devs.setdefault(k, {"name": k, "ip": d["ip"], "endpoints": 0, "bytes": 0, "live": 0})
            e["endpoints"] += 1
            e["bytes"] += d["bytes"]
            e["live"] += int(now - d["last"] < LIVE_S)
    out = {"home": home_point(), "ts": now, "geo_ready": ti is not None, "scope": "home", "hours": hours,
           "rows": rows[:MAX_ROWS], "total_endpoints": len(rows),
           "live": sum(1 for r in rows if r["live"]), "intel_hits": sum(1 for r in rows if r["intel"]),
           "by_country": sorted(by_cc.items(), key=lambda x: -x[1]), "by_org": sorted(by_org.items(), key=lambda x: -x[1])[:10],
           "devices": sorted(devs.values(), key=lambda d: -d["bytes"]),
           "source": "Mirror port · Zeek"}
    _home_cache.update(ts=time.time(), key=key, data=out)
    return out


_home_cache["started"] = time.time()


def reload_intel():
    global ti
    try:
        import importlib
        from ingest import intel as m
        ti = importlib.reload(m)
        _cache.clear()
        return True
    except Exception:
        return False
