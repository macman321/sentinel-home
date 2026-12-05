"""Demo mode: fill every page with clearly fictional data.

Nothing here touches the network or reads anything about this machine. `seed()` writes made-up rows into
SQLite files under <data>/demo/ (the same tables the real collectors write), so the dashboard's normal code
renders them. The small functions at the bottom stand in for the collectors that would otherwise talk to a
firewall or inspect this computer.

Rules for the made-up data (so a screenshot can never be mistaken for a real home):
  * people are "Alex" and "Sam"; devices are "Sample ..." or "<person>'s ..."
  * home addresses are 192.168.1.x, MAC addresses start with 02:00:00
  * internet endpoints are well-known public DNS resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9 ...) with invented
    locations, and names under the reserved .example domain
  * the "attacker" in the sample alerts is 203.0.113.50, an address reserved for documentation
"""
from __future__ import annotations

import json
import math
import os
import random
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

GATEWAY = "192.168.1.1"
SELF = "192.168.1.10"
BAD = "203.0.113.50"

# (ip, mac, hostname, vendor, announced name, model, services, first seen days ago)
DEVICES = [
    ("192.168.1.1", "02:00:00:00:00:01", "sample-router", "Sample Networks", None, None, [], 400),
    ("192.168.1.2", "02:00:00:00:00:02", "sample-switch", "Sample Networks", None, None, [], 400),
    ("192.168.1.3", "02:00:00:00:00:03", "sample-access-point", "Sample Networks", None, None, [], 400),
    ("192.168.1.10", "02:00:00:00:00:10", "sample-server", "Sample Computers", None, None, [], 400),
    ("192.168.1.20", "02:00:00:00:00:20", "Alexs-iPhone", None, "Alex's iPhone", None, ["_companion-link._tcp.local."], 300),
    ("192.168.1.21", "02:00:00:00:00:21", "Alexs-MacBook", None, "Alex's MacBook", None, ["_airplay._tcp.local."], 280),
    ("192.168.1.22", "02:00:00:00:00:22", "Sams-iPhone", None, "Sam's iPhone", None, ["_companion-link._tcp.local."], 250),
    ("192.168.1.23", "02:00:00:00:00:23", "Sams-iPad", None, "Sam's iPad", None, [], 200),
    ("192.168.1.30", "02:00:00:00:00:30", "sample-tv", "Sample Electronics", "Sample TV", "Sample TV 55", ["_airplay._tcp.local.", "_googlecast._tcp.local."], 180),
    ("192.168.1.31", "02:00:00:00:00:31", "sample-speaker", "Sample Audio", "Kitchen Soundbar", "Sample Soundbar", ["_spotify-connect._tcp.local."], 170),
    ("192.168.1.32", "02:00:00:00:00:32", "sample-camera", "Sample Cameras", "Sample Camera", "Sample Cam 2", [], 120),
    ("192.168.1.33", "02:00:00:00:00:33", "sample-plug", "Sample Home", "Sample Plug", "Sample Plug Mini", ["_hap._tcp.local.", "_matter._tcp.local."], 90),
    ("192.168.1.34", "02:00:00:00:00:34", "sample-doorbell", "Sample Home", "Sample Doorbell", None, ["_hap._tcp.local."], 60),
    ("192.168.1.40", "02:00:00:00:00:40", "sample-printer", "Sample Printing", "Sample Printer", None, ["_ipp._tcp.local."], 150),
    ("192.168.1.50", "02:00:00:00:00:50", None, None, None, None, [], 2),          # the unidentified newcomer
    ("192.168.1.60", "02:00:00:00:00:60", "Sams-old-laptop", None, "Sam's Laptop", None, [], 220),  # offline
]
OFFLINE = {"192.168.1.60"}
PERSONAL = ["192.168.1.20", "192.168.1.21", "192.168.1.22", "192.168.1.23"]
CLIENTS = [d[0] for d in DEVICES if d[0] not in (GATEWAY, "192.168.1.2", "192.168.1.3") and d[0] not in OFFLINE]
MAC = {d[0]: d[1] for d in DEVICES}
ROOMS = {"192.168.1.30": "Living Room TV", "192.168.1.31": "Kitchen Soundbar", "192.168.1.33": "Bedroom Plug"}

# Well-known public resolvers stand in for "somewhere on the internet". Locations and names are invented.
ENDPOINTS = [
    ("1.1.1.1", "stream.samplevideo.example", "Sydney", "Australia", "AU", 13335, "Cloudflare (demo)", -33.87, 151.21),
    ("1.0.0.1", "cdn.samplevideo.example", "Frankfurt", "Germany", "DE", 13335, "Cloudflare (demo)", 50.11, 8.68),
    ("8.8.8.8", "mail.samplemail.example", "Mountain View", "United States", "US", 15169, "Google (demo)", 37.39, -122.08),
    ("8.8.4.4", "photos.samplecloud.example", "Dublin", "Ireland", "IE", 15169, "Google (demo)", 53.35, -6.26),
    ("9.9.9.9", "updates.sampleos.example", "Zurich", "Switzerland", "CH", 19281, "Quad9 (demo)", 47.37, 8.54),
    ("149.112.112.112", "music.sampleaudio.example", "Toronto", "Canada", "CA", 19281, "Quad9 (demo)", 43.65, -79.38),
    ("208.67.222.222", "play.samplegames.example", "Sao Paulo", "Brazil", "BR", 36692, "OpenDNS (demo)", -23.55, -46.63),
    ("208.67.220.220", "hub.samplehome.example", "Singapore", "Singapore", "SG", 36692, "OpenDNS (demo)", 1.35, 103.82),
]
DOMAINS = ["stream.samplevideo.example", "cdn.samplevideo.example", "mail.samplemail.example", "photos.samplecloud.example", "updates.sampleos.example",
           "music.sampleaudio.example", "play.samplegames.example", "hub.samplehome.example", "www.samplenews.example", "shop.samplestore.example",
           "api.samplecloud.example", "time.sampleos.example"]
BLOCKED_DOMAINS = ["ads.sampleads.example", "metrics.sampletracker.example", "pixel.sampletracker.example"]


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _wipe(d: Path):
    for name in ("devices.sqlite", "identity.sqlite", "presence.sqlite", "people.sqlite", "telemetry.sqlite",
                 "actions.sqlite", "ingest_status.json", "fw_watch.json"):
        for suffix in ("", "-wal", "-shm"):
            try:
                (d / (name + suffix)).unlink()
            except OSError:
                pass


def seed(data_dir: Path):
    """(Re)build the demo databases. Called at start-up so every timestamp is fresh."""
    d = Path(data_dir)
    if d.name != "demo":          # belt and braces: demo data only ever goes into a folder named "demo"
        raise RuntimeError("demo data directory must be named 'demo'")
    d.mkdir(parents=True, exist_ok=True)
    _wipe(d)
    rnd = random.Random(11)
    now = time.time()
    _devices(d, now, rnd)
    _identity(d, now)
    _presence(d, now, rnd)
    _people(d, now)
    _telemetry(d, now, rnd)
    _actions(d, now)
    _status_files(d, now)


# ---------------------------------------------------------------- devices.sqlite
def _devices(d, now, rnd):
    c = sqlite3.connect(d / "devices.sqlite")
    c.executescript("""
        CREATE TABLE IF NOT EXISTS devices (ip TEXT PRIMARY KEY, mac TEXT, hostname TEXT, vendor TEXT,
            first_seen TEXT, last_seen TEXT, status TEXT, notes TEXT);
        CREATE TABLE IF NOT EXISTS health_samples (ts TEXT, target TEXT, kind TEXT, ok INTEGER, avg_ms REAL, loss REAL);
        CREATE INDEX IF NOT EXISTS hs_ts ON health_samples(ts);
        CREATE TABLE IF NOT EXISTS scans (ip TEXT, ts TEXT, ports TEXT, raw_summary TEXT);
        CREATE TABLE IF NOT EXISTS posture_history (ts TEXT PRIMARY KEY, score INTEGER, grade TEXT, penalty INTEGER, findings TEXT);
    """)
    for ip, mac, host, vendor, _n, _m, _s, age in DEVICES:
        off = ip in OFFLINE
        c.execute("INSERT INTO devices VALUES (?,?,?,?,?,?,?,?)",
                  (ip, mac, host, vendor, _iso(now - age * 86400), _iso(now - (9 * 86400 if off else 40)),
                   "inactive" if off else "active", "Made-up device for the demo" if ip == "192.168.1.50" else ""))
    # one device with an exposed service, so the Threats page has an "Exposure" finding to show
    c.execute("INSERT INTO scans VALUES (?,?,?,?)", ("192.168.1.32", _iso(now - 5400), json.dumps([
        {"port": 23, "proto": "tcp", "service": "telnet", "product": "Sample telnetd", "risky": True},
        {"port": 80, "proto": "tcp", "service": "http", "product": "Sample web admin", "risky": True},
        {"port": 554, "proto": "tcp", "service": "rtsp", "product": "", "risky": False}]), "3 open"))
    c.execute("INSERT INTO scans VALUES (?,?,?,?)", ("192.168.1.40", _iso(now - 86400), json.dumps([
        {"port": 631, "proto": "tcp", "service": "ipp", "product": "Sample print server", "risky": False}]), "1 open"))
    rows = []
    for i in range(7 * 24 * 12, 0, -1):            # 7 days, one sample every 5 minutes
        ts = _iso(now - i * 300)
        blip = 2000 < i < 2004                      # a short made-up outage three days ago
        for host, base in ((GATEWAY, 1.4), ("1.1.1.1", 9.0), ("9.9.9.9", 14.0)):
            ok = not (blip and host != GATEWAY)
            rows.append((ts, host, "ping", int(ok), round(base + rnd.random() * base * 0.4, 2) if ok else None, 0.0 if ok else 100.0))
        for srv, base in (("system", 12), ("1.1.1.1", 18)):
            rows.append((ts, srv, "dns", int(not blip), int(base + rnd.random() * 10) if not blip else None, None))
    c.executemany("INSERT INTO health_samples VALUES (?,?,?,?,?,?)", rows)
    hist = []
    for i in range(7 * 24 * 12, 0, -1):
        t = datetime.fromtimestamp(now - i * 300, tz=timezone.utc).replace(second=0, microsecond=0)
        t = t.replace(minute=t.minute - t.minute % 5)
        score = 86 if i > 1500 else 72 if i > 400 else 61
        f = [["Telnet exposed (tcp/23)", 10]] if i <= 1500 else []
        if i <= 400:
            f.append(["Contact with known-malicious ip", 20])
        hist.append((t.isoformat(), score, "B" if score >= 80 else "C" if score >= 70 else "D", 100 - score, json.dumps(f)))
    c.executemany("INSERT OR REPLACE INTO posture_history VALUES (?,?,?,?,?)", hist)
    c.commit()
    c.close()


# ---------------------------------------------------------------- identity.sqlite
def _identity(d, now):
    c = sqlite3.connect(d / "identity.sqlite")
    c.execute("""CREATE TABLE IF NOT EXISTS observations (ip TEXT, source TEXT, kind TEXT, value TEXT, detail TEXT,
                 first_seen TEXT, last_seen TEXT, mac TEXT, PRIMARY KEY (ip, source, kind, value))""")
    ts = _iso(now - 600)
    for ip, mac, host, _v, name, model, services, _a in DEVICES:
        obs = []
        if name:
            obs.append(("mdns", "name", ROOMS.get(ip, name)))
            if ip in ROOMS and ROOMS[ip] != name:
                obs.append(("upnp", "name", name))
        if model:
            obs.append(("upnp", "model", model))
        if host and name:
            obs.append(("mdns", "hostname", host))
        obs += [("mdns", "service", s) for s in services]
        for source, kind, value in obs:
            c.execute("INSERT OR REPLACE INTO observations VALUES (?,?,?,?,?,?,?,?)", (ip, source, kind, value, None, ts, ts, mac))
    c.commit()
    c.close()


# ---------------------------------------------------------------- presence.sqlite
def _presence(d, now, rnd):
    c = sqlite3.connect(d / "presence.sqlite")
    c.executescript("""
        CREATE TABLE IF NOT EXISTS sightings (mac TEXT PRIMARY KEY, ip TEXT, first_seen TEXT, last_seen TEXT, online INTEGER);
        CREATE TABLE IF NOT EXISTS sessions (mac TEXT, ip TEXT, start TEXT, end TEXT);
        CREATE INDEX IF NOT EXISTS sessions_mac ON sessions(mac, start);
        CREATE TABLE IF NOT EXISTS integrity_events (ts TEXT, kind TEXT, severity TEXT, entity TEXT, detail TEXT, acked INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS gateway_mac (mac TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT);
    """)
    c.execute("INSERT INTO gateway_mac VALUES (?,?,?)", (MAC[GATEWAY], _iso(now - 400 * 86400), _iso(now)))
    day0 = datetime.fromtimestamp(now, tz=timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    for ip, mac, *_rest in DEVICES:
        away = ip in ("192.168.1.22", "192.168.1.23")           # Sam is out right now
        online = ip not in OFFLINE and not away
        c.execute("INSERT INTO sightings VALUES (?,?,?,?,?)", (mac, ip, _iso(now - 30 * 86400), _iso(now - (20 if online else 5400)), int(online)))
        if ip in PERSONAL:
            # phones and laptops leave during the day and come back in the evening
            for day in range(7, 0, -1):
                base = day0 - day * 86400
                out = base + (8 + rnd.random()) * 3600
                back = base + (17 + rnd.random() * 2) * 3600
                c.execute("INSERT INTO sessions VALUES (?,?,?,?)", (mac, ip, _iso(back - 86400), _iso(out)))
                last_back = back
            if now > day0 + 9 * 3600:
                c.execute("INSERT INTO sessions VALUES (?,?,?,?)", (mac, ip, _iso(last_back), _iso(day0 + (8 + rnd.random()) * 3600)))
                if away:
                    pass
                elif now > day0 + 17.5 * 3600:
                    c.execute("INSERT INTO sessions VALUES (?,?,?,NULL)", (mac, ip, _iso(day0 + 17.5 * 3600)))
                else:
                    c.execute("INSERT INTO sessions VALUES (?,?,?,NULL)", (mac, ip, _iso(max(day0 + 9 * 3600, now - 3 * 3600))))
            else:
                c.execute("INSERT INTO sessions VALUES (?,?,?,?)", (mac, ip, _iso(last_back), None if not away else _iso(now - 5400)))
        elif ip not in OFFLINE:
            c.execute("INSERT INTO sessions VALUES (?,?,?,NULL)", (mac, ip, _iso(now - 20 * 86400)))
    c.execute("INSERT INTO integrity_events (ts,kind,severity,entity,detail) VALUES (?,?,?,?,?)",
              (_iso(now - 2 * 86400), "new_device", "medium", MAC["192.168.1.50"],
               f"New device {MAC['192.168.1.50']} joined at 192.168.1.50. (Demo data.)"))
    c.commit()
    c.close()


# ---------------------------------------------------------------- people.sqlite
def _people(d, now):
    c = sqlite3.connect(d / "people.sqlite")
    c.executescript("""
      CREATE TABLE IF NOT EXISTS people (name TEXT PRIMARY KEY, aliases TEXT, role TEXT, color TEXT, created TEXT);
      CREATE TABLE IF NOT EXISTS ownership (mac TEXT PRIMARY KEY, person TEXT, method TEXT, ts TEXT, note TEXT);
      CREATE TABLE IF NOT EXISTS claims (id INTEGER PRIMARY KEY, person TEXT, started REAL, expires REAL,
                                         baseline TEXT, status TEXT, result TEXT);
    """)
    for ip, person in (("192.168.1.20", "Alex"), ("192.168.1.21", "Alex"), ("192.168.1.22", "Sam"), ("192.168.1.60", "Sam")):
        c.execute("INSERT INTO ownership VALUES (?,?,?,?,?)", (MAC[ip], person, "assigned", _iso(now - 86400 * 20), "demo"))
    c.commit()
    c.close()


# ---------------------------------------------------------------- telemetry.sqlite
def _telemetry(d, now, rnd):
    import sys
    root = str(Path(__file__).resolve().parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)
    from ingest.store import SCHEMA
    from ingest.zeek import SCHEMA as ZEEK_SCHEMA
    c = sqlite3.connect(d / "telemetry.sqlite")
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    c.executescript(ZEEK_SCHEMA)
    _add_traffic(c, now - 24 * 3600, now, rnd, step=300)
    # firewall decisions + a made-up scanner being dropped
    fw = []
    for i in range(1400):
        ts = now - rnd.random() * 86400
        if i % 5 == 0:
            fw.append((ts, "block", "wan", "in", "tcp", BAD, 40000 + i % 2000, "192.0.2.1", rnd.choice([22, 23, 445, 3389, 8080]),
                       60, "default deny", "0", 4, "match", "sample-firewall"))
        else:
            src = rnd.choice(CLIENTS)
            fw.append((ts, "pass", "lan", "out", "tcp", src, 50000 + i % 9000, rnd.choice(ENDPOINTS)[0], 443, 60,
                       "allow LAN", "0", 4, "match", "sample-firewall"))
    c.executemany("INSERT INTO fw_events (ts,action,iface,dir,proto,src,sport,dst,dport,len,rule,tracker,ipver,reason,host) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", fw)
    # two sample intrusion alerts
    for ago, sid, msg, cat, sev, src, action in (
            (3 * 3600, 9000001, "DEMO Telnet login attempt to a camera", "Attempted Administrator Privilege Gain", 1, BAD, "blocked"),
            (9 * 3600, 9000002, "DEMO Outdated TLS version in use", "Potentially Bad Traffic", 3, "192.168.1.32", "allowed")):
        for k in range(4):
            c.execute("INSERT INTO ids_alerts (ts,sid,rev,gid,msg,category,severity,src,sport,dst,dport,proto,action,raw,host) "
                      "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (now - ago - k * 300, sid, 1, 1, msg, cat, sev, src, 40000 + k, "192.168.1.32" if src == BAD else "9.9.9.9",
                       23 if src == BAD else 443, "TCP", action, "", "sample-firewall"))
    day = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d")
    c.execute("INSERT INTO intel_hits (ts,first_ts,indicator,kind,feed,detail,local_ip,remote_ip,source,day,count) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
              (now - 1800, now - 7200, BAD, "ip", "demo_feed", "Made-up entry for the demo", "192.168.1.32", BAD, "netflow", day, 6))
    c.execute("INSERT INTO intel_hits (ts,first_ts,indicator,kind,feed,detail,local_ip,remote_ip,source,day,count) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
              (now - 900, now - 80000, "198.51.100.7", "ip", "demo_feed", "Made-up scanner", "192.0.2.1", "198.51.100.7", "filterlog", day, 212))
    # DHCP leases name the devices
    for ip, mac, host, *_r in DEVICES:
        if host:
            c.execute("INSERT INTO dhcp_leases (ts,mac,ip,hostname,event,fingerprint,vendor_class,server,iface,host) VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (now - rnd.random() * 40000, mac, ip, host, "ack", None, None, GATEWAY, "lan", "sample-firewall"))
    # network device (switch) events
    for ago, kind, port, msg in ((1200, "link_up", "port 4", "Port 4 link up 1000M full duplex"), (1260, "link_down", "port 4", "Port 4 link down"),
                                 (30000, "login", None, "Administrator signed in from 192.168.1.21"),
                                 (30100, "config", None, "Configuration saved")):
        c.execute("INSERT INTO device_events (ts,peer,app,severity,kind,port,msg,host) VALUES (?,?,?,?,?,?,?,?)",
                  (now - ago, "192.168.1.2", "switch", 5, kind, port, msg, "sample-switch"))
    # TLS fingerprints per device
    for i, ip in enumerate(CLIENTS):
        for k in range(2 + i % 3):
            fp = "t13d15%02dh2_demo%08d_demo%08d" % (10 + k, i, k)
            first = now - (3600 if (ip == "192.168.1.50" and k == 0) else 20 * 86400)
            c.execute("INSERT OR REPLACE INTO zeek_fp (kind,fp,host,mac,first_ts,last_ts,count,sample,label) VALUES (?,?,?,?,?,?,?,?,?)",
                      ("ja4", fp, ip, MAC[ip], first, now - 120, 40 + 7 * k, DOMAINS[(i + k) % len(DOMAINS)], "Sample client" if k == 0 else None))
    c.execute("INSERT INTO zeek_notice (ts,uid,note,msg,sub,src,dst,p) VALUES (?,?,?,?,?,?,?,?)",
              (now - 4000, "Cdemo1", "SSL::Invalid_Server_Cert", "DEMO: self-signed certificate on the camera's web page", "",
               "192.168.1.21", "192.168.1.32", 443))
    c.execute("INSERT OR REPLACE INTO meta VALUES ('demo','1')")
    c.commit()
    c.close()


def _add_traffic(c, start, end, rnd, step=300):
    """Made-up connections, DNS lookups and flow totals between `start` and `end`."""
    zc, zd, zt, dq, fl = [], [], [], [], {}
    t = start
    n = 0
    while t < end:
        hour = datetime.fromtimestamp(t).hour
        busy = 0.35 + 0.65 * max(0.0, math.sin((hour - 7) / 24 * 2 * math.pi)) + (0.5 if 19 <= hour <= 22 else 0)
        for dev in CLIENTS:
            if rnd.random() > 0.55 * busy + 0.15:
                continue
            for _ in range(1 + int(rnd.random() * 2)):
                n += 1
                ep = ENDPOINTS[(hash(dev) + n) % len(ENDPOINTS)] if rnd.random() < 0.3 else rnd.choice(ENDPOINTS[: 3 + CLIENTS.index(dev) % 6])
                ts = t + rnd.random() * step
                heavy = dev in ("192.168.1.30", "192.168.1.21")
                down = int(rnd.uniform(4e4, 3e6) * (12 if heavy else 1) * busy)
                up = int(down * rnd.uniform(0.02, 0.15))
                uid = "Cdemo%07d" % n
                zc.append((ts, uid, dev, 49152 + n % 16000, ep[0], 443, "tcp", "ssl", rnd.uniform(1, 90), up, down, up // 900 + 3,
                           down // 1300 + 3, "SF", 1, 0, "ShADadFf", MAC[dev], MAC[GATEWAY], None))
                zt.append((ts, uid, dev, ep[0], 443, ep[1], "TLSv13", "TLS_AES_128_GCM_SHA256", 1,
                           "t13d15%02dh2_demo%08d_demo%08d" % (10, CLIENTS.index(dev), 0), None, "ok"))
                m = int(ts // 60 * 60)
                for key, b in (((m, dev, ep[0], 443, "tcp"), up), ((m, ep[0], dev, 443, "tcp"), down)):
                    cur = fl.setdefault(key, [0, 0, 0])
                    cur[0] += b; cur[1] += b // 1000 + 1; cur[2] += 1
            for _ in range(1 + int(rnd.random() * 3)):
                ts = t + rnd.random() * step
                blocked = rnd.random() < 0.09
                q = rnd.choice(BLOCKED_DOMAINS) if blocked else rnd.choice(DOMAINS)
                ans = None if blocked else next((e[0] for e in ENDPOINTS if e[1] == q), "1.1.1.1")
                dq.append((ts, dev, q, "A", "NXDOMAIN" if blocked else "NOERROR", int(blocked), "query", ans, "sample-firewall"))
                if ans:
                    zd.append((ts, "Ddemo%07d" % len(zd), dev, GATEWAY, 53, "udp", q, "A", "NOERROR", json.dumps([ans]), 0.012))
        # device-to-device traffic that never leaves the house
        if rnd.random() < 0.6:
            for a, b, port, svc in (("192.168.1.21", "192.168.1.30", 7000, "airplay"), ("192.168.1.20", "192.168.1.31", 1400, "http"),
                                    ("192.168.1.21", "192.168.1.40", 631, "ipp"), ("192.168.1.10", "192.168.1.32", 554, "rtsp")):
                if rnd.random() < 0.5:
                    n += 1
                    ts = t + rnd.random() * step
                    ob, rb = int(rnd.uniform(2e3, 4e5)), int(rnd.uniform(2e3, 9e5))
                    zc.append((ts, "Cdemo%07d" % n, a, 49152 + n % 16000, b, port, "tcp", svc, rnd.uniform(1, 30), ob, rb, ob // 900 + 2,
                               rb // 1200 + 2, "SF", 1, 1, "ShADadFf", MAC[a], MAC[b], None))
        t += step
    c.executemany("INSERT INTO zeek_conn (ts,uid,orig_h,orig_p,resp_h,resp_p,proto,service,duration,orig_bytes,resp_bytes,orig_pkts,"
                  "resp_pkts,conn_state,local_orig,local_resp,history,orig_mac,resp_mac,ja4t) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", zc)
    c.executemany("INSERT INTO zeek_tls (ts,uid,orig_h,resp_h,resp_p,sni,version,cipher,established,ja4,ja4s,validation) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", zt)
    c.executemany("INSERT INTO zeek_dns (ts,uid,orig_h,resp_h,resp_p,proto,query,qtype,rcode,answers,rtt) VALUES (?,?,?,?,?,?,?,?,?,?,?)", zd)
    c.executemany("INSERT INTO dns_queries (ts,client_ip,qname,qtype,rcode,blocked,kind,answer,host) VALUES (?,?,?,?,?,?,?,?,?)", dq)
    for (m, src, dst, dport, proto), (b, p, f) in fl.items():
        c.execute("INSERT INTO flows_minute (minute,src,dst,dport,proto,bytes,packets,flows) VALUES (?,?,?,?,?,?,?,?) "
                  "ON CONFLICT(minute,src,dst,dport,proto) DO UPDATE SET bytes=bytes+excluded.bytes, packets=packets+excluded.packets, "
                  "flows=flows+excluded.flows", (m, src, dst, dport, proto, b, p, f))


# ---------------------------------------------------------------- actions.sqlite
def _actions(d, now):
    c = sqlite3.connect(d / "actions.sqlite")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS actions (
      id INTEGER PRIMARY KEY, created REAL, kind TEXT, target TEXT, reason TEXT, source TEXT,
      state TEXT, ttl_s INTEGER, decided REAL, decided_by TEXT, applied REAL, expires REAL, result TEXT, dry_run INTEGER);
    CREATE TABLE IF NOT EXISTS audit (ts REAL, action_id INTEGER, event TEXT, detail TEXT);
    """)
    c.execute("INSERT INTO actions (created,kind,target,reason,source,state,ttl_s,dry_run) VALUES (?,?,?,?,?,?,?,1)",
              (now - 1500, "quarantine", "192.168.1.32", "Demo: camera contacted a made-up bad address", "owner", "pending", 3600))
    c.execute("INSERT INTO audit VALUES (?,?,?,?)", (now - 1500, 1, "proposed", "Demo: camera contacted a made-up bad address"))
    c.execute("INSERT INTO actions (created,kind,target,reason,source,state,ttl_s,decided,decided_by,applied,expires,result,dry_run) "
              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)",
              (now - 90000, "block_ip", BAD, "Demo: repeated telnet attempts", "owner", "released", 3600, now - 89900, "owner",
               now - 89900, now - 86300, json.dumps({"ok": True, "dry_run": True}), ))
    for ts, ev, det in ((now - 90000, "proposed", "Demo: repeated telnet attempts"), (now - 89900, "approved (dry-run)", "{}"),
                        (now - 86300, "released", "sentinel: TTL expired")):
        c.execute("INSERT INTO audit VALUES (?,?,?,?)", (ts, 2, ev, det))
    c.commit()
    c.close()


# ---------------------------------------------------------------- status files
def _status_files(d, now):
    (d / "pcap").mkdir(parents=True, exist_ok=True)
    (d / "zeek" / "spool").mkdir(parents=True, exist_ok=True)
    (d / "captures").mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, size in (("capture-demo-evening.pcap", 18_400_000), ("ring-192.168.1.32-demo-15m.pcap", 2_300_000)):
        p = d / "captures" / name
        if not p.exists():
            p.write_bytes(b"")            # placeholder with no packets in it: the demo never captures anything
            os.truncate(p, size)          # sparse file, so the list shows a believable size
    _touch_status(d, now)


def _touch_status(d, now):
    src = lambda n: {"counters": {"parsed": n, "rows": n, "records": n}, "last_seen": now - 3, "age_s": 3, "last_error": None}
    st = {"updated": now, "started": now - 86400, "uptime_s": 86400, "pid": 0, "demo": True,
          "sources": {"filterlog": src(48210), "unbound": src(21987), "suricata": src(8), "dhcp": src(41), "switch": src(4),
                      "netflow": src(90312), "zeek": src(15220)},
          "info": {"zeek_stats": {"mem": 212, "pkts_proc": 1820331, "pkts_dropped": 0, "pkts_link": 1820331},
                   "zeek_capture_loss": {"percent_lost": 0.02, "ts": now - 200},
                   "intel_counts": {"ip_indicators": 12840, "cidr_ranges": 1310, "domain_indicators": 40112}},
          "recent_errors": [], "unknown_samples": []}
    _atomic(d / "ingest_status.json", st)
    ring = {"updated": now, "iface": "demo1", "window_h": 24, "cap_bytes": 20e9, "rotate_s": 300, "files": 576,
            "bytes": 7.4e9, "oldest": now - 86400, "newest": now - 20, "running": True, "restarts": 0, "last_error": None,
            "dir": "demo", "volume": "", "volume_mounted": True, "disk_free": 181e9, "min_free": 20e9}
    _atomic(d / "pcap" / "ring_status.json", ring)
    log = d / "zeek" / "spool" / "conn.log"
    log.touch()
    os.utime(log, (now, now))
    _atomic(d / "fw_watch.json", {"ts": now, "level": "ok", "problems": [], "facts": {"wan": "up", "lan": "up", "gateway": "Online"}})


def _atomic(path, obj):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(obj))
    os.replace(tmp, path)


# ---------------------------------------------------------------- keep the demo "alive"
_started = False


def start(data_dir: Path):
    """Background ticker: keeps status files fresh and adds a little made-up traffic every minute, so pages
    that show "live" data stay live. Also pre-fills the made-up locations of the sample endpoints."""
    global _started
    if _started:
        return
    _started = True
    prefill_geo()
    d = Path(data_dir)

    def loop():
        rnd = random.Random(23)
        last = time.time()
        while True:
            time.sleep(5)
            now = time.time()
            try:
                _touch_status(d, now)
                if now - last >= 60:
                    c = sqlite3.connect(d / "telemetry.sqlite", timeout=10)
                    _add_traffic(c, last, now, rnd, step=60)
                    c.commit()
                    c.close()
                    c = sqlite3.connect(d / "devices.sqlite", timeout=10)
                    c.execute("UPDATE devices SET last_seen=? WHERE status='active'", (_iso(now),))
                    c.commit()
                    c.close()
                    c = sqlite3.connect(d / "presence.sqlite", timeout=10)
                    c.execute("UPDATE sightings SET last_seen=? WHERE online=1", (_iso(now),))
                    c.commit()
                    c.close()
                    last = now
            except Exception:
                pass          # demo decoration only

    threading.Thread(target=loop, daemon=True, name="demo-ticker").start()


def prefill_geo():
    """Give the sample endpoints their invented locations (no lookup database is used in demo mode)."""
    try:
        import connections
    except Exception:
        return
    for ip, _name, city, country, cc, asn, org, lat, lng in ENDPOINTS:
        connections._cache[ip] = {"country": country, "city": city, "cc": cc, "asn": asn, "as_org": org, "lat": lat,
                                  "lng": lng, "intel": [], "rdns": None, "no_rdns": True}


def health_tick(db_path, latest):
    """One made-up round of probes (stands in for ping and dig)."""
    rnd = random.Random()
    ts = datetime.now(timezone.utc).isoformat()
    ping = [{"host": h, "label": l, "reachable": True, "loss": 0.0, "avg_ms": round(b + rnd.random() * b * 0.4, 2),
             "jitter_ms": round(rnd.random() * 1.5, 2)}
            for h, l, b in ((GATEWAY, "Gateway", 1.4), ("1.1.1.1", "Cloudflare DNS", 9.0), ("9.9.9.9", "Quad9 DNS", 14.0))]
    dns = [{"server": s, "label": l, "success": True, "ms": int(b + rnd.random() * 10)}
           for s, l, b in (("system", "System resolver", 12), ("1.1.1.1", "Cloudflare DNS", 18))]
    c = sqlite3.connect(db_path, timeout=10)
    c.executemany("INSERT INTO health_samples VALUES (?,?,?,?,?,?)",
                  [(ts, p["host"], "ping", 1, p["avg_ms"], 0.0) for p in ping] + [(ts, x["server"], "dns", 1, x["ms"], None) for x in dns])
    c.commit()
    c.close()
    latest.update({"ping": ping, "dns": dns, "timestamp": ts})


def _wave(t, period, phase=0.0):
    return 0.5 + 0.5 * math.sin(t / period + phase)


def processes():
    t = time.time()
    rows = [("Sample Browser", 2.4e6, 2.1e5), ("Sample Video Call", 1.1e6, 9.0e5), ("Sample Backup", 4.0e4, 1.6e6),
            ("Sample Music", 3.2e5, 1.2e4), ("Sample Mail", 4.0e4, 2.0e4), ("Sample Updater", 9.0e4, 4.0e3)]
    out = [{"process": n, "in_bps": i * (0.4 + _wave(t, 9 + k, k)), "out_bps": o * (0.4 + _wave(t, 7 + k, k * 2)), "instances": 1 + k % 3}
           for k, (n, i, o) in enumerate(rows)]
    return sorted(out, key=lambda r: -(r["in_bps"] + r["out_bps"]))


def inventory_status():
    return {"ok": True, "ts": time.time() - 12, "active": len(DEVICES) - len(OFFLINE), "error": None, "demo": True}


def _home_point(t):
    rx = 6e6 + 9e6 * _wave(t, 41) + 3e6 * _wave(t, 6.5, 1.0)
    tx = 6e5 + 1.2e6 * _wave(t, 29, 2.0) + 3e5 * _wave(t, 4.7)
    return {"t": int(t), "rx": rx, "tx": tx, "rxp": int(rx / 9000), "txp": int(tx / 3500)}


def home_live():
    now = int(time.time()) // 2 * 2
    return [_home_point(now - i * 2) for i in range(150, -1, -1)]


def home_devices_live(names):
    t = time.time()
    rows = []
    for k, ip in enumerate(CLIENTS):
        w = (14 if ip == "192.168.1.30" else 6 if ip == "192.168.1.21" else 1)
        down = w * 4e5 * (0.2 + _wave(t, 23 + k, k))
        rows.append({"ip": ip, "name": names.get(ip) or ip, "addrs": [ip], "down_bps": down, "up_bps": down * (0.04 + 0.1 * _wave(t, 11 + k))})
    rows.sort(key=lambda r: -(r["down_bps"] + r["up_bps"]))
    return {"ts": t - 4, "age_s": 4.0, "error": None, "rows": rows}


def connections_mac():
    now = time.time()
    procs = ["Sample Browser", "Sample Mail", "Sample Music", "Sample Updater", "Sample Video Call", "Sample Backup"]
    rows = []
    for k, (ip, name, city, country, cc, asn, org, lat, lng) in enumerate(ENDPOINTS[:6]):
        live = k != 4
        rows.append({"ip": ip, "live": live, "sockets": (3 - k % 3) if live else 0, "ports": [443], "procs": [procs[k]],
                     "first_seen": now - 3600 * (k + 1), "last_seen": now - (5 if live else 1200), "new": False,
                     "country": country, "city": city, "cc": cc, "asn": asn, "as_org": org, "lat": lat, "lng": lng,
                     "rdns": name, "intel": []})
    by_cc, by_org = {}, {}
    for r in rows:
        if r["live"]:
            by_cc[r["cc"]] = by_cc.get(r["cc"], 0) + 1
            by_org[r["as_org"]] = by_org.get(r["as_org"], 0) + 1
    return {"home": {"lat": 39.8, "lng": -98.6, "label": "Sample home (made up)"}, "ts": now, "geo_ready": True, "rows": rows,
            "error": None, "live": sum(1 for r in rows if r["live"]), "intel_hits": 0,
            "by_country": sorted(by_cc.items(), key=lambda x: -x[1]), "by_org": sorted(by_org.items(), key=lambda x: -x[1]),
            "scope": "mac", "source": "Demo data"}


def perimeter():
    try:
        import perimeter as real
        counts, sw = real._telemetry_counts(), real._switch()
    except Exception:
        counts, sw = {}, {"devices": [], "state": "off", "events": []}
    try:
        import inside
        mirror = inside.sensor()
    except Exception:
        mirror = {}
    sw["devices"], sw["state"] = ["192.168.1.2"], "live"
    return {
        "ts": time.time(), "demo": True, "telemetry": counts, "switch": sw, "mirror": mirror,
        "firewall": {"state": "live", "url": "https://192.168.1.1", "name": "sample-firewall", "version": "OPNsense (demo)",
                     "os": "demo data", "mem_used_pct": 31.5, "pinned": True,
                     "wan": {"address": "203.0.113.1", "status": "Online", "delay": "8.1 ms", "loss": "0.0 %"}},
        "services": [
            {"id": "ids", "name": "Intrusion detection", "engine": "Suricata", "icon": "siren", "state": "live",
             "mode": "Alert only (IDS)", "detail": "Sample rule sets on WAN and LAN"},
            {"id": "dns", "name": "DNS filtering", "engine": "Unbound DNSBL", "icon": "shield-ban", "state": "live",
             "mode": "148,200 domains", "detail": "21,987 queries · 1,904 blocked since start", "top": BLOCKED_DOMAINS},
            {"id": "crowdsec", "name": "Community blocklist", "engine": "CrowdSec", "icon": "users", "state": "live",
             "mode": "Firewall bouncer", "detail": "Shares and receives attacker IPs worldwide"},
            {"id": "quarantine", "name": "Quarantine", "engine": "Sentinel Home → firewall", "icon": "ban", "state": "live",
             "mode": "You approve every block", "detail": "0 device(s) quarantined · auto-expire · gateway and this machine protected"},
        ],
    }
