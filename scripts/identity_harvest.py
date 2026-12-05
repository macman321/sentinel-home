#!/usr/bin/env python3
"""Local identity harvest: mDNS/Bonjour, SSDP/UPnP, NetBIOS.

Collects the names devices broadcast about themselves on the LAN, e.g.
"Alex's phone", "Living Room TV", "Kitchen Speaker". It reads only plaintext
discovery protocols that devices publish to everyone on the network.
It never decrypts anything and never reads content.

Runs only when discovery.enabled and discovery.identity are true, never in demo mode.
Writes observations to <data>/identity.sqlite.
"""
from __future__ import annotations

import json
import re
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from sentinel_home import config  # noqa: E402
from zeroconf import ServiceBrowser, ServiceListener, Zeroconf, ZeroconfServiceTypes  # noqa: E402

DB = config.data_dir() / "identity.sqlite"
NOW = lambda: datetime.now(timezone.utc).isoformat()


ARP = {}


def load_arp():
    import shutil
    if not shutil.which("arp"):
        return
    out = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=20).stdout
    for ip, mac in re.findall(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)", out):
        mac = mac.lower()
        ARP[ip] = ":".join(x.zfill(2) for x in mac.split(":"))


def db():
    c = sqlite3.connect(DB, timeout=10)
    c.execute("""CREATE TABLE IF NOT EXISTS observations (
        ip TEXT, source TEXT, kind TEXT, value TEXT, detail TEXT, first_seen TEXT, last_seen TEXT,
        PRIMARY KEY (ip, source, kind, value))""")
    cols = [r[1] for r in c.execute("PRAGMA table_info(observations)")]
    if "mac" not in cols:
        c.execute("ALTER TABLE observations ADD COLUMN mac TEXT")
    return c


def record(c, ip, source, kind, value, detail=None):
    """Observations are bound to the MAC seen at that IP, so DHCP reassignment can't mislabel a device."""
    if not ip or not value:
        return
    value = str(value).strip()[:200]
    ts = NOW()
    mac = ARP.get(ip)
    c.execute("""INSERT INTO observations (ip,source,kind,value,detail,first_seen,last_seen,mac) VALUES (?,?,?,?,?,?,?,?)
        ON CONFLICT(ip,source,kind,value) DO UPDATE SET last_seen=excluded.last_seen, detail=excluded.detail,
        mac=excluded.mac, first_seen=CASE WHEN observations.mac IS NOT excluded.mac THEN excluded.first_seen ELSE observations.first_seen END""",
              (ip, source, kind, value, json.dumps(detail) if detail else None, ts, ts, mac))


# ---------------------------------------------------------------- mDNS / Bonjour
class L(ServiceListener):
    """Only record names in the callback; resolving inside it blocks zeroconf's event loop."""
    def __init__(self):
        self.names = set()

    def add_service(self, zc, type_, name):
        self.names.add((type_, name))

    update_service = add_service

    def remove_service(self, *a):
        pass


def mdns(c, seconds=8):
    zc = Zeroconf()
    try:
        types = ZeroconfServiceTypes.find(zc=zc, timeout=4)
        types = [t for t in types if (t.endswith("._tcp.local.") or t.endswith("._udp.local.")) and "._sub." not in t]
        lst = L()
        browsers = []
        for t in types:
            try:
                browsers.append(ServiceBrowser(zc, t, lst))
            except Exception:
                pass
        time.sleep(seconds)
        for b in browsers:
            b.cancel()
        found = []
        for type_, name in sorted(lst.names):
            try:
                info = zc.get_service_info(type_, name, timeout=1500)
            except Exception:
                info = None
            if info:
                found.append((type_, name, info))
        n = 0
        for type_, name, info in found:
            inst = name[: -len(type_) - 1] if name.endswith(type_) else name
            props = {}
            for k, v in (info.properties or {}).items():
                try:
                    props[k.decode()] = v.decode() if isinstance(v, bytes) else v
                except Exception:
                    pass
            for ip in info.parsed_addresses():
                if ":" in ip:
                    continue
                record(c, ip, "mdns", "service", type_.rstrip("."), {"instance": inst, "port": info.port})
                record(c, ip, "mdns", "name", inst, {"service": type_})
                if info.server:
                    record(c, ip, "mdns", "hostname", info.server.rstrip(".").removesuffix(".local"))
                model = props.get("model") or props.get("md") or props.get("am") or props.get("deviceid") and None
                if model:
                    record(c, ip, "mdns", "model", model, {"service": type_})
                for key in ("fn", "n", "name"):
                    if props.get(key):
                        record(c, ip, "mdns", "name", props[key], {"service": type_, "txt": key})
                n += 1
        return n, len(types)
    finally:
        zc.close()


# ---------------------------------------------------------------- SSDP / UPnP
def ssdp(c, seconds=4):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.5)
    s.sendto(msg, ("239.255.255.250", 1900))
    locs, end = {}, time.time() + seconds
    while time.time() < end:
        try:
            data, (ip, _) = s.recvfrom(4096)
        except socket.timeout:
            continue
        h = {k.lower(): v.strip() for k, v in re.findall(r"^([^:\r\n]+):(.*)$", data.decode(errors="ignore"), re.M)}
        if h.get("server"):
            record(c, ip, "ssdp", "server", h["server"])
        if h.get("location"):
            locs.setdefault(ip, h["location"])
    for ip, url in locs.items():
        # Only fetch a description from the device that announced it, over plain http(s), on the home network:
        # a device must not be able to make this machine fetch some other address.
        u = urllib.parse.urlparse(url)
        if u.scheme not in ("http", "https") or u.hostname != ip or not config.in_lan(ip):
            continue
        try:
            xml = urllib.request.urlopen(url, timeout=3).read(65536).decode(errors="ignore")
        except Exception:
            continue
        for tag, kind in (("friendlyName", "name"), ("modelName", "model"), ("manufacturer", "manufacturer"),
                          ("modelNumber", "model_number")):
            m = re.search(rf"<{tag}>([^<]+)</{tag}>", xml)
            if m:
                record(c, ip, "upnp", kind, m.group(1))
    return len(locs)


# ---------------------------------------------------------------- NetBIOS (Windows / Samba)
def netbios(c, ips):
    n = 0
    import ipaddress
    import shutil
    if not shutil.which("smbutil"):   # macOS only; skipped elsewhere
        return 0
    for ip in ips:
        try:
            ip = str(ipaddress.ip_address(ip))
            out = subprocess.run(["smbutil", "status", ip], capture_output=True, text=True, timeout=3).stdout
        except Exception:
            continue
        for key, kind in (("Server", "netbios_name"), ("Workgroup", "workgroup")):
            m = re.search(rf"^{key}:\s*(\S+)", out, re.M)
            if m:
                record(c, ip, "netbios", kind, m.group(1)); n += 1
    return n


def main():
    d = config.get()["discovery"]
    if config.demo() or not (d["enabled"] and d["identity"]):
        print("Identity harvest is off (discovery.enabled and discovery.identity) and never runs in demo mode.")
        return 0
    load_arp()
    c = db()
    live = []
    try:
        dev = sqlite3.connect(config.data_dir() / "devices.sqlite")
        live = [r[0] for r in dev.execute("SELECT ip FROM devices WHERE status='active'")]
    except Exception:
        pass
    m, t = mdns(c)
    u = ssdp(c)
    nb = netbios(c, live)
    c.commit()
    print(f"{NOW()} identity harvest: mdns {m} records / {t} service types, upnp {u} devices, netbios {nb}")


if __name__ == "__main__":
    sys.exit(main())
