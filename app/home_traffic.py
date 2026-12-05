"""Whole-home traffic for the Traffic page (the "Whole home" scope; "Just this machine" stays on traffic.py).

Three sources, all from the OPNsense firewall every device's internet traffic passes through:
  * live throughput   /api/diagnostics/traffic/interface  WAN byte counters, sampled every 2 s
  * live per device   /api/diagnostics/traffic/top/lan     per-address rates (takes ~6 s, polled every 10 s)
  * history           flows_minute (NetFlow, ingest)       bytes per minute and per device

Devices are named through the inventory; IPv6 addresses resolve to devices via the MACs Zeek saw on the mirror.
"""
from __future__ import annotations

import ipaddress
import sys
import threading
import time
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import telemetry  # noqa: E402
from sentinel_home import config  # noqa: E402

WINDOW = 300                      # live points kept (2 s each = 10 min)
_series: deque = deque(maxlen=WINDOW)
_top = {"ts": 0, "rows": [], "error": None}
_ndp = {"ts": 0, "map": {}}       # IPv6 address -> MAC from the firewall's neighbour table (all privacy addresses)
_state = {"last": None, "error": None, "iface": None, "started": False}
_lock = threading.Lock()


def _client():
    from ingest import opnsense
    return opnsense.OPNsense(timeout=12)


def is_home(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return (a.is_private or config.in_lan(a)) and not a.is_link_local and not a.is_multicast


def _wan_sample(c):
    r = c.get("diagnostics/traffic/interface")
    if not r.get("ok"):
        raise RuntimeError(r.get("error") or "firewall API error")
    d = r["data"]
    w = d["interfaces"][str(config.get()["opnsense"]["wan_interface"] or "wan")]
    return float(d["time"]), int(w["bytes received"]), int(w["bytes transmitted"]), \
        int(w["packets received"]), int(w["packets transmitted"]), w.get("device")


def _rate_loop():
    c = _client()
    while True:
        try:
            t, rb, tb, rp, tp, dev = _wan_sample(c)
            with _lock:
                prev = _state["last"]
                _state.update(last=(t, rb, tb, rp, tp), error=None, iface=dev)
                if prev and t > prev[0] and rb >= prev[1] and tb >= prev[2]:
                    dt = t - prev[0]
                    # WAN rx = the house downloading, WAN tx = the house uploading
                    _series.append({"t": t, "rx": (rb - prev[1]) * 8 / dt, "tx": (tb - prev[2]) * 8 / dt,
                                    "rxp": round((rp - prev[3]) / dt), "txp": round((tp - prev[4]) / dt)})
        except Exception as e:
            with _lock:
                _state["error"] = str(e)[:200]
        time.sleep(2)


def _refresh_ndp(c):
    if time.time() - _ndp["ts"] < 60:
        return
    r = c.get("diagnostics/interface/get_ndp")
    if r.get("ok") and isinstance(r.get("data"), list):
        m = {x["ip"].split("%")[0]: (x.get("mac") or "").lower() for x in r["data"] if x.get("ip") and x.get("mac")}
        with _lock:
            _ndp.update(ts=time.time(), map=m)


def _top_loop():
    c = _client()
    while True:
        try:
            try:
                _refresh_ndp(c)
            except Exception:
                pass
            lan = str(config.get()["opnsense"]["lan_interface"] or "LAN").lower()
            r = c.get("diagnostics/traffic/top/" + lan)
            if not r.get("ok"):
                raise RuntimeError(r.get("error") or "firewall API error")
            rows = []
            for x in (r["data"].get(lan) or {}).get("records", []):
                ip = x.get("address")
                if not is_home(ip):
                    continue
                # On the LAN interface "in" = from the device (upload), "out" = to the device (download).
                rows.append({"ip": ip, "up_bps": x.get("rate_bits_in") or 0, "down_bps": x.get("rate_bits_out") or 0,
                             "peers": [d.get("address") for d in (x.get("details") or [])][:5]})
            with _lock:
                _top.update(ts=time.time(), rows=rows, error=None)
        except Exception as e:
            with _lock:
                _top["error"] = str(e)[:200]
        time.sleep(10)


def start():
    with _lock:
        if _state["started"]:
            return
        _state["started"] = True
    threading.Thread(target=_rate_loop, daemon=True, name="home-rate").start()
    threading.Thread(target=_top_loop, daemon=True, name="home-top").start()


def latest():
    with _lock:
        return _series[-1] if _series else None


def history():
    with _lock:
        return list(_series)


_ipmac_cache = {"ts": 0, "map": {}}
_inv_mac = {}  # inventory IPv4 -> MAC, set by set_inventory()


def set_inventory(devs):
    _inv_mac.clear()
    _inv_mac.update({d["ip"]: d["mac"].lower() for d in devs if d.get("mac")})


def _ip_mac(since):
    """IP -> MAC: firewall NDP table (every IPv6 privacy address) + what Zeek saw on the mirror. Cached 60 s."""
    if time.time() - _ipmac_cache["ts"] < 60:
        return _ipmac_cache["map"]
    m = {r["ip"]: (r["mac"] or "").lower() for r in telemetry._q(
        "SELECT orig_h ip, max(orig_mac) mac FROM zeek_conn WHERE ts>=? AND local_orig=1 AND orig_mac IS NOT NULL "
        "GROUP BY orig_h", (time.time() - 6 * 3600,))}
    with _lock:
        m.update(_ndp["map"])
    _ipmac_cache.update(ts=time.time(), map=m)
    return m


def _namer(names, mac_names, since):
    ip_mac = _ip_mac(since)

    def name(ip):
        """-> (display name, device key). Key = MAC whenever known, so a device's IPv4 and all its IPv6 addresses merge."""
        mac = ip_mac.get(ip) or _inv_mac.get(ip)
        if ip in names:
            return names[ip], mac or ip
        if mac and mac in mac_names:
            return mac_names[mac], mac
        return None, mac or ip
    return name


def devices_live(names, mac_names):
    """Per-device live rates from the firewall, merged per device (IPv4 + IPv6 of one phone = one row)."""
    with _lock:
        rows, ts, err = list(_top["rows"]), _top["ts"], _top["error"]
    name = _namer(names, mac_names, time.time() - 6 * 3600)
    out = {}
    for r in rows:
        n, key = name(r["ip"])
        e = out.setdefault(key, {"name": n or r["ip"], "ip": r["ip"], "up_bps": 0, "down_bps": 0, "addrs": []})
        e["up_bps"] += r["up_bps"]
        e["down_bps"] += r["down_bps"]
        e["addrs"].append(r["ip"])
        if "." in r["ip"]:
            e["ip"] = r["ip"]
    res = sorted(out.values(), key=lambda e: -(e["up_bps"] + e["down_bps"]))
    return {"ts": ts, "age_s": round(time.time() - ts, 1) if ts else None, "error": err, "rows": res}


_hist_cache = {}


def history_minutes(hours, names, mac_names):
    """NetFlow history: whole-home bytes per minute (in/out) and the top devices over the window. Cached 30 s."""
    c = _hist_cache.get(hours)
    if c and time.time() - c[0] < 30:
        return c[1]
    out = _history(hours, names, mac_names)
    _hist_cache[hours] = (time.time(), out)
    return out


def _history(hours, names, mac_names):
    since = time.time() - hours * 3600
    rows = telemetry._q(
        "SELECT minute, src, dst, sum(bytes) b FROM flows_minute WHERE minute>=? AND bytes>0 GROUP BY minute, src, dst",
        (int(since),))
    bucket = 60 if hours <= 6 else 300 if hours <= 24 else 1800
    series, dev = {}, {}
    name = _namer(names, mac_names, since)
    for r in rows:
        s_home, d_home = is_home(r["src"]), is_home(r["dst"])
        if s_home == d_home:
            continue          # LAN<->LAN or transit: not internet traffic
        t = r["minute"] // bucket * bucket
        p = series.setdefault(t, [0, 0])
        local = r["src"] if s_home else r["dst"]
        if s_home:
            p[1] += r["b"]    # upload
        else:
            p[0] += r["b"]    # download
        n, key = name(local)
        e = dev.setdefault(key, {"name": n or local, "ip": local, "down": 0, "up": 0})
        if "." in local:
            e["ip"] = local
        e["up" if s_home else "down"] += r["b"]
    pts = [{"t": t, "rx": v[0] * 8 / bucket, "tx": v[1] * 8 / bucket, "down": v[0], "up": v[1]}
           for t, v in sorted(series.items())]
    devs = sorted(dev.values(), key=lambda e: -(e["down"] + e["up"]))[:25]
    first = telemetry._q("SELECT min(minute) m FROM flows_minute WHERE minute>=? AND bytes>0", (int(since) - 86400 * 30,))
    return {"bucket_s": bucket, "points": pts, "devices": devs,
            "total_down": sum(p["down"] for p in pts), "total_up": sum(p["up"] for p in pts),
            "data_since": first[0]["m"] if first and first[0]["m"] else None}


def status():
    with _lock:
        return {"error": _state["error"], "iface": _state["iface"], "points": len(_series),
                "top_error": _top["error"], "top_age_s": round(time.time() - _top["ts"], 1) if _top["ts"] else None}
