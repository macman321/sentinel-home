"""'Inside the house' — read-side analytics over the Zeek mirror-port tables in telemetry.sqlite.

A managed switch mirrors traffic to a spare network interface on this machine (zeek.interface), so Zeek
sees device-to-device (east-west) traffic the firewall never routes, plus every device's TLS
fingerprints. Everything here is read-only; ingest/zeek.py is the writer.
"""
from __future__ import annotations

import ipaddress
import json
import time
from collections import defaultdict
from pathlib import Path

import telemetry
from sentinel_home import config

ROOT = Path(__file__).resolve().parent.parent
DATA = config.data_dir()
RING_STATUS = DATA / "pcap" / "ring_status.json"
INGEST_STATUS = DATA / "ingest_status.json"
ZEEK_SPOOL = DATA / "zeek" / "spool"
# Multicast/broadcast discovery chatter: real but not "who talks to whom".
NOISE_PORTS = {5353, 1900, 137, 138, 67, 68, 546, 547, 5355, 3702}
ICMP6_ND = {133, 134, 135, 136, 137}  # router/neighbour discovery: IPv6's ARP, not a conversation


def _ip(s):
    try:
        return ipaddress.ip_address(s)
    except (ValueError, TypeError):
        return None


def is_lan(s):
    a = _ip(s)
    return bool(a and config.is_home_addr(a) and not a.is_multicast)


def is_group(s):
    a = _ip(s)
    return bool(a and (a.is_multicast or str(a).endswith(".255") or s == "255.255.255.255"))


def _json(p):
    try:
        d = json.loads(Path(p).read_text())
        d["_age"] = time.time() - Path(p).stat().st_mtime
        return d
    except Exception:
        return None


def infra_addrs(since):
    """Every address (IPv4, global IPv6, link-local) used by the gateway and by this sensor machine,
    resolved through the MACs Zeek saw. The gateway's MAC is also the next hop for all internet
    traffic, so only LAN-scope addresses count."""
    firewall = config.gateway()
    selfs = {"192.168.1.10"} if config.demo() else {i for i in config.local_ips() if config.in_lan(i)}
    macs = {r["m"] for r in telemetry._q(
        "SELECT resp_mac m FROM zeek_conn WHERE resp_h=? AND resp_mac IS NOT NULL AND ts>=? LIMIT 1 ", (firewall, since))}
    for me in selfs:
        macs |= {r["m"] for r in telemetry._q(
            "SELECT orig_mac m FROM zeek_conn WHERE orig_h=? AND orig_mac IS NOT NULL AND ts>=? LIMIT 1", (me, since))}
    out = {firewall, *selfs}
    if macs:
        qs = ",".join("?" * len(macs))
        for r in telemetry._q("SELECT DISTINCT orig_h a FROM zeek_conn WHERE ts>=? AND orig_mac IN (%s) "
                              "UNION SELECT DISTINCT resp_h FROM zeek_conn WHERE ts>=? AND resp_mac IN (%s)" % (qs, qs),
                              (since, *macs, since, *macs)):
            if is_lan(r["a"]):
                out.add(r["a"])
    return out


def sensor():
    """Zeek + packet ring health."""
    ring = _json(RING_STATUS) or {}
    ing = _json(INGEST_STATUS) or {}
    info = ing.get("info") or {}
    zsrc = (ing.get("sources") or {}).get("zeek") or {}
    conn_log = ZEEK_SPOOL / "conn.log"
    try:
        zeek_age = time.time() - max(p.stat().st_mtime for p in ZEEK_SPOOL.glob("*.log"))
    except (ValueError, OSError):
        zeek_age = None
    stats = info.get("zeek_stats") or {}
    loss = info.get("zeek_capture_loss") or {}
    last = telemetry._q("SELECT max(ts) t FROM zeek_conn")
    return {
        "iface": ring.get("iface") or str(config.get()["zeek"]["interface"] or config.get()["packet_capture"]["interface"] or "not set"),
        "zeek": {"running": zeek_age is not None and zeek_age < 120, "log_age_s": zeek_age,
                 "conn_log": conn_log.exists(), "ingest_last_seen": zsrc.get("last_seen"),
                 "ingest_error": zsrc.get("last_error"), "lines": (zsrc.get("counters") or {}),
                 "mem_mb": stats.get("mem"), "pkts_proc": stats.get("pkts_proc"),
                 "pkts_dropped": stats.get("pkts_dropped"), "pkts_link": stats.get("pkts_link"),
                 "capture_loss_pct": loss.get("percent_lost"), "capture_loss_ts": loss.get("ts"),
                 "last_conn_ts": last[0]["t"] if last else None},
        "ring": {"running": bool(ring.get("running")) and ring.get("_age", 1e9) < 60,
                 "files": ring.get("files", 0), "bytes": ring.get("bytes", 0),
                 "oldest": ring.get("oldest"), "newest": ring.get("newest"),
                 "window_h": ring.get("window_h", 24), "cap_bytes": ring.get("cap_bytes"),
                 "disk_free": ring.get("disk_free"), "restarts": ring.get("restarts", 0),
                 "dir": ring.get("dir"), "volume": ring.get("volume"), "volume_mounted": ring.get("volume_mounted"),
                 "last_error": ring.get("last_error")},
    }


def _name(ip, names, macs=None):
    if ip in names:
        return names[ip]
    if macs and ip in macs and macs[ip] in names:
        return names[macs[ip]]
    return None


def snapshot(hours=24, names=None, mac_names=None):
    """names: {ip: device name}; mac_names: {mac: device name} (labels IPv6 hosts via their MAC)."""
    names = dict(names or {})
    since = time.time() - hours * 3600
    # IPv6 / link-local hosts: map to device names through the MAC Zeek saw on the wire
    ip_mac = {}
    for r in telemetry._q("SELECT orig_h ip, orig_mac mac FROM zeek_conn WHERE ts>=? AND orig_mac IS NOT NULL "
                          "GROUP BY orig_h", (since,)):
        ip_mac[r["ip"]] = r["mac"].lower()
    for ip, mac in ip_mac.items():
        if ip not in names and mac_names and mac in mac_names:
            names[ip] = mac_names[mac]

    def nm(ip):
        return names.get(ip)

    infra = infra_addrs(since)

    tot = telemetry._q(
        "SELECT count(*) n, sum(coalesce(orig_bytes,0)+coalesce(resp_bytes,0)) b, "
        "sum(local_orig=1 AND local_resp=1) lan, "
        "count(DISTINCT CASE WHEN local_orig=1 THEN coalesce(orig_mac, orig_h) END) hosts "
        "FROM zeek_conn WHERE ts>=?", (since,))
    tot = tot[0] if tot else {}

    # ---- timeline (5-min buckets): internet vs in-house
    bucket = 300 if hours <= 24 else 3600
    series = telemetry._q(
        "SELECT CAST(ts/? AS INT)*? t, sum(local_resp=0 OR local_resp IS NULL) ext, sum(local_resp=1) lan, "
        "sum(coalesce(orig_bytes,0)+coalesce(resp_bytes,0)) b FROM zeek_conn WHERE ts>=? GROUP BY 1 ORDER BY 1",
        (bucket, bucket, since))

    # ---- east-west: device-to-device conversations the firewall never routes
    ew = defaultdict(lambda: {"n": 0, "bytes": 0, "ports": defaultdict(int), "last": 0, "services": set(),
                              "failed": 0})
    for r in telemetry._q(
            "SELECT orig_h, resp_h, resp_p, proto, service, conn_state, ts, "
            "coalesce(orig_bytes,0)+coalesce(resp_bytes,0) b FROM zeek_conn "
            "WHERE ts>=? AND local_orig=1 AND local_resp=1", (since,)):
        if is_group(r["resp_h"]) or r["resp_p"] in NOISE_PORTS or not is_lan(r["resp_h"]):
            continue
        if r["proto"] == "icmp" and r["resp_p"] in ICMP6_ND:
            continue
        if r["resp_h"] in infra and r["orig_h"] not in infra and r["resp_p"] in (53, 853, 5351, 123):
            continue  # normal DNS / NAT-PMP / NTP to the firewall
        k = (r["orig_h"], r["resp_h"])
        e = ew[k]
        e["n"] += 1
        e["bytes"] += r["b"]
        e["ports"]["%s/%s" % (r["resp_p"], r["proto"])] += 1
        e["last"] = max(e["last"], r["ts"])
        if r["service"]:
            e["services"].add(r["service"])
        if r["conn_state"] in ("S0", "REJ", "RSTOS0", "RSTRH", "SH", "OTH"):
            e["failed"] += 1
    east_west = []
    for (a, b), e in ew.items():
        ports = sorted(e["ports"].items(), key=lambda x: -x[1])
        east_west.append({"src": a, "src_name": nm(a), "dst": b, "dst_name": nm(b), "n": e["n"],
                          "bytes": e["bytes"], "ports": [p for p, _ in ports[:5]], "port_count": len(ports),
                          "services": sorted(e["services"]), "last": e["last"], "failed": e["failed"]})
    east_west.sort(key=lambda x: (-x["port_count"], -x["n"]))

    # ---- lateral-movement heuristics: one device touching many peers / many ports internally
    fan = defaultdict(lambda: {"peers": set(), "ports": set(), "failed": 0})
    for x in east_west:
        f = fan[x["src"]]
        f["peers"].add(x["dst"])
        f["ports"].update(x["ports"])
        f["failed"] += x["failed"]
    scanners = [{"ip": ip, "name": nm(ip), "peers": len(f["peers"]), "ports": len(f["ports"]), "failed": f["failed"]}
                for ip, f in fan.items() if (len(f["peers"]) >= 8 or f["failed"] >= 20) and ip not in infra]
    scanners.sort(key=lambda s: -(s["peers"] + s["failed"]))

    # ---- talkers (LAN hosts, bytes both ways)
    talkers = telemetry._q(
        "SELECT orig_h ip, count(*) n, sum(coalesce(orig_bytes,0)) up, sum(coalesce(resp_bytes,0)) down, "
        "count(DISTINCT resp_h) peers FROM zeek_conn WHERE ts>=? AND local_orig=1 GROUP BY orig_h "
        "ORDER BY up+down DESC LIMIT 12", (since,))
    for t in talkers:
        t["name"] = nm(t["ip"])

    # ---- fingerprints: per device JA4 inventory, highlight first-seen inside the window
    fps = telemetry._q(
        "SELECT kind, fp, host, mac, first_ts, last_ts, count, sample, label FROM zeek_fp "
        "WHERE last_ts>=? ORDER BY first_ts DESC", (since,))
    baseline = telemetry._q("SELECT min(first_ts) t FROM zeek_fp")
    baseline = baseline[0]["t"] if baseline and baseline[0]["t"] else None
    # The first hour after the sensor came up is its baseline, not "new".
    warm = (baseline or 0) + 3600
    new_fps = [dict(f, name=nm(f["host"]) or (mac_names or {}).get((f["mac"] or "").lower()))
               for f in fps if f["kind"] in ("ja4", "ja4h") and f["first_ts"] >= max(since, warm)][:40]
    ja4_hosts = defaultdict(set)
    for f in fps:
        if f["kind"] == "ja4":
            ja4_hosts[f["fp"]].add(f["host"])
    # rare = a TLS client fingerprint used by exactly one device in the house
    clients = telemetry._q(
        "SELECT ja4, count(*) n, count(DISTINCT orig_h) hosts, group_concat(DISTINCT sni) snis "
        "FROM zeek_tls WHERE ts>=? AND ja4 IS NOT NULL GROUP BY ja4 ORDER BY n DESC LIMIT 30", (since,))
    labels = {(f["kind"], f["fp"]): f["label"] for f in fps if f["label"]}
    for c in clients:
        c["label"] = labels.get(("ja4", c["ja4"]))
        sn = [s for s in (c.pop("snis") or "").split(",") if s][:4]
        c["snis"] = sn

    # ---- DNS that bypasses the firewall resolver (hard-coded 8.8.8.8 etc.)
    bypass = telemetry._q(
        "SELECT orig_h ip, resp_h resolver, count(*) n, max(ts) last, group_concat(DISTINCT query) q "
        "FROM zeek_dns WHERE ts>=? AND resp_p IN (53,853) "
        "AND resp_h NOT LIKE 'ff02:%' AND resp_h NOT LIKE '224.%' "
        "GROUP BY orig_h, resp_h ORDER BY n DESC LIMIT 200", (since,))
    # Only lookups that don't go to the firewall's resolver (any of its addresses) count; the firewall
    # itself forwarding upstream and this machine's own lookups are expected.
    bypass = [b for b in bypass if b["resolver"] not in infra and b["ip"] not in infra and b["ip"] != b["resolver"]][:20]
    for b in bypass:
        b["name"] = nm(b["ip"])
        b["sample"] = [q for q in (b.pop("q") or "").split(",") if q][:3]

    # ---- clear-text HTTP (credentials/firmware over plain HTTP are worth seeing)
    http = telemetry._q(
        "SELECT orig_h ip, host, count(*) n, max(ts) last, max(user_agent) ua, max(uri) uri FROM zeek_http "
        "WHERE ts>=? GROUP BY orig_h, host ORDER BY n DESC LIMIT 20", (since,))
    for h in http:
        h["name"] = nm(h["ip"])
        h["internal"] = is_lan(h["host"].split(":")[0]) if h["host"] else False

    notices = telemetry._q(
        "SELECT ts, note, msg, sub, src, dst, p FROM zeek_notice WHERE ts>=? ORDER BY ts DESC LIMIT 30", (since,))
    for n in notices:
        n["src_name"], n["dst_name"] = nm(n["src"]), nm(n["dst"])

    tls = telemetry._q("SELECT count(*) n, sum(validation IS NOT NULL AND validation!='ok') bad, "
                       "sum(version IN ('TLSv10','TLSv11','SSLv3')) old FROM zeek_tls WHERE ts>=?", (since,))
    tls = tls[0] if tls else {}

    return {
        "hours": hours, "generated": time.time(), "sensor": sensor(),
        "totals": {"conns": tot.get("n") or 0, "bytes": tot.get("b") or 0, "lan_conns": tot.get("lan") or 0,
                   "hosts": tot.get("hosts") or 0, "tls": tls.get("n") or 0, "tls_old": tls.get("old") or 0,
                   "fingerprints": len({f["fp"] for f in fps if f["kind"] == "ja4"}),
                   "new_fingerprints": len(new_fps), "east_west_pairs": len(east_west),
                   "baseline_since": baseline},
        "series": series, "east_west": east_west[:40], "scanners": scanners[:10], "talkers": talkers,
        "new_fingerprints": new_fps, "tls_clients": clients, "dns_bypass": bypass, "http": http,
        "notices": notices,
    }


def device(ip, hours=24, names=None):
    """Per-device mirror view for the device page."""
    since = time.time() - hours * 3600
    peers = telemetry._q(
        "SELECT resp_h ip, resp_p port, proto, count(*) n, sum(coalesce(orig_bytes,0)+coalesce(resp_bytes,0)) b, "
        "max(local_resp) lan FROM zeek_conn WHERE ts>=? AND orig_h=? GROUP BY resp_h, resp_p, proto "
        "ORDER BY b DESC LIMIT 25", (since, ip))
    sni = telemetry._q("SELECT sni, count(*) n, max(ja4) ja4 FROM zeek_tls WHERE ts>=? AND orig_h=? AND sni IS NOT NULL "
                       "GROUP BY sni ORDER BY n DESC LIMIT 25", (since, ip))
    fps = telemetry._q("SELECT kind, fp, first_ts, last_ts, count, sample, label FROM zeek_fp WHERE host=? "
                       "ORDER BY last_ts DESC LIMIT 25", (ip,))
    for p in peers:
        p["name"] = (names or {}).get(p["ip"])
    return {"ip": ip, "peers": peers, "sni": sni, "fingerprints": fps}
