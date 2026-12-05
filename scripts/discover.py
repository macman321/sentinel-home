#!/usr/bin/env python3
"""Find active devices on your own home network and keep the device database up to date.

Runs an nmap ping sweep (`nmap -sn`) of the subnets listed in network.subnets, then reads this machine's
ARP table. It only runs when discovery.enabled is true, and never in demo mode. Only scan networks you own.
"""

import ipaddress
import re
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from sentinel_home import config  # noqa: E402

DATA_DIR = config.data_dir()
DB_PATH = DATA_DIR / "devices.sqlite"
OUI_FILE = DATA_DIR / "ieee-oui.txt"


def ensure_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS devices (
            ip TEXT PRIMARY KEY,
            mac TEXT,
            hostname TEXT,
            vendor TEXT,
            first_seen TEXT,
            last_seen TEXT,
            status TEXT,
            notes TEXT
        )
        """
    )
    conn.commit()
    return conn


def targets():
    """IPv4 subnets from network.subnets. Anything larger than a /20 is refused: this is a home tool."""
    out = []
    for s in config.get()["network"]["subnets"]:
        n = ipaddress.ip_network(str(s), strict=False)
        if n.version == 4 and n.prefixlen >= 20:
            out.append(str(n))
        elif n.version == 4:
            print(f"Skipping {n}: larger than a /20. Sentinel Home only sweeps home-sized subnets.")
    return out


def nmap_discovery():
    """Ping sweep of the configured subnets; parse IP/MAC/vendor. Arguments are a list, never a shell string."""
    nets = targets()
    if not nets or not shutil.which("nmap"):
        return []
    result = subprocess.run(
        ["nmap", "-sn", *nets],
        capture_output=True,
        text=True,
        timeout=600,
    )
    return parse_nmap(result.stdout)


def parse_nmap(text):
    hosts = []
    current = None
    for line in text.splitlines():
        m = re.search(r"Nmap scan report for ([^\s(]+)(?: \(([^)]+)\))?", line)
        if m:
            ip = m.group(1)
            hostname = m.group(2)
            current = {"ip": ip, "hostname": hostname, "mac": None, "vendor": None}
            hosts.append(current)
            continue
        m = re.search(r"MAC Address: ([0-9A-Fa-f:]{17}) \(([^)]+)\)", line)
        if m and current:
            current["mac"] = m.group(1)
            current["vendor"] = m.group(2)
    return hosts


def arp_discovery():
    """Read this machine's ARP table (IP to MAC). Works with the macOS and Linux `arp -a` formats."""
    if not shutil.which("arp"):
        return {}
    result = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=60)
    entries = {}
    for line in result.stdout.splitlines():
        m = re.search(
            r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)\s+(?:\[\w+\]\s+)?on\s+(\S+)",
            line,
        )
        if m:
            entries[m.group(1)] = {"mac": normalize_mac(m.group(2)), "interface": m.group(3)}
    return entries


def normalize_mac(mac):
    return ":".join(p.zfill(2) for p in mac.lower().split(":")) if mac else mac


def enrich_with_arp(hosts, arp_table):
    """Merge ARP table data into discovered hosts; add ARP-only hosts nmap missed (no root = no ARP ping)."""
    known = {h["ip"] for h in hosts}
    for ip, a in arp_table.items():
        if ip in known or not config.in_lan(ip) or ip.endswith(".255") or a["mac"] == "ff:ff:ff:ff:ff:ff":
            continue
        hosts.append({"ip": ip, "mac": a["mac"], "hostname": None, "vendor": None})
    for h in hosts:
        if h.get("mac"):
            h["mac"] = normalize_mac(h["mac"])
        arp = arp_table.get(h["ip"], {})
        if not h.get("mac"):
            h["mac"] = arp.get("mac")
        if not h.get("vendor") and h.get("mac"):
            h["vendor"] = lookup_vendor(h["mac"])
        h["interface"] = arp.get("interface", "unknown")
    return hosts


MANUF_FILE = DATA_DIR / "manuf.txt"  # Wireshark manuf: current IEEE MA-L/MA-M/MA-S registry
_MANUF = None


def _load_manuf():
    global _MANUF
    _MANUF = {24: {}, 28: {}, 36: {}}
    if MANUF_FILE.exists():
        for line in MANUF_FILE.read_text(errors="ignore").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            pre, bits = parts[0], 24
            if "/" in pre:
                pre, b = pre.split("/"); bits = int(b)
            hexs = pre.replace(":", "").replace("-", "").upper()
            name = (parts[2] if len(parts) > 2 and parts[2].strip() else parts[1]).strip()
            if bits in _MANUF:
                _MANUF[bits][hexs[: bits // 4]] = name
    elif OUI_FILE.exists():
        for line in OUI_FILE.read_text(errors="ignore").splitlines():
            if "\t" in line:
                k, v = line.split("\t", 1); _MANUF[24][k.upper()] = v.strip()


def lookup_vendor(mac: str) -> str:
    """MAC vendor lookup, longest-prefix match (36 → 28 → 24 bit)."""
    if not mac or mac == "unknown":
        return "unknown"
    if _MANUF is None:
        _load_manuf()
    h = "".join(p.zfill(2) for p in mac.split(":")).upper()
    if len(h) != 12:
        return "unknown"
    if int(h[:2], 16) & 0x02:
        return "unknown"  # locally administered / randomized
    for bits in (36, 28, 24):
        v = _MANUF[bits].get(h[: bits // 4])
        if v:
            return v
    return "unknown"


def update_database(hosts):
    conn = ensure_db()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    new_devices = []
    changed = []

    for h in hosts:
        ip = h["ip"]
        mac = h.get("mac")
        vendor = h.get("vendor")

        cur = conn.execute("SELECT * FROM devices WHERE ip = ?", (ip,)).fetchone()
        if cur is None:
            new_devices.append(h)
            conn.execute(
                """
                INSERT INTO devices (ip, mac, hostname, vendor, first_seen, last_seen, status, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ip, mac, h.get("hostname"), vendor, now, now, "active", ""),
            )
        else:
            old_mac = cur[1]
            if mac and old_mac and mac.lower() != old_mac.lower():
                changed.append({"ip": ip, "old_mac": old_mac, "new_mac": mac})
                note = f"MAC changed from {old_mac} to {mac}"
            else:
                note = cur[7] or ""
            conn.execute(
                """
                UPDATE devices
                SET mac = ?, hostname = ?, vendor = ?, last_seen = ?, status = 'active', notes = ?
                WHERE ip = ?
                """,
                (mac, h.get("hostname"), vendor, now, note, ip),
            )

    seen_ips = {h["ip"] for h in hosts}
    if seen_ips:
        placeholders = ",".join("?" * len(seen_ips))
        conn.execute(
            f"UPDATE devices SET status = 'inactive' WHERE ip NOT IN ({placeholders})",
            tuple(seen_ips),
        )
    else:
        conn.execute("UPDATE devices SET status = 'inactive'")

    conn.commit()
    conn.close()
    return new_devices, changed


def print_report(hosts, new_devices, changed):
    print(f"\n=== Home network discovery report ({datetime.now(timezone.utc).isoformat(timespec='seconds')}) ===\n")
    print(f"Active hosts found: {len(hosts)}\n")
    for h in hosts:
        mac = h.get("mac") or "unknown"
        vendor = h.get("vendor") or "unknown"
        host = h.get("hostname") or "unknown"
        iface = h.get("interface", "unknown")
        print(f"  {h['ip']:16} {mac:18} {vendor:24} {iface:8} {host}")

    if new_devices:
        print("\nNew devices since last scan:")
        for d in new_devices:
            print(f"  - {d['ip']} ({d.get('hostname', 'unknown')})")
    else:
        print("\nNo new devices since last scan.")

    if changed:
        print("\nMAC address changes detected:")
        for c in changed:
            print(f"  - {c['ip']}: {c['old_mac']} → {c['new_mac']}")


def main():
    if config.demo():
        print("Demo mode: discovery never runs.")
        return
    if not config.get()["discovery"]["enabled"]:
        print("Discovery is off. Set discovery.enabled to true in sentinel.config.yaml to use it.")
        return
    if not shutil.which("nmap"):
        print("Discovery needs nmap. Install it (macOS: brew install nmap, Debian/Ubuntu: sudo apt install nmap).")
        return
    print(f"Sweeping {', '.join(targets())} with nmap (a few minutes)...")
    hosts = nmap_discovery()
    arp_table = arp_discovery()
    hosts = enrich_with_arp(hosts, arp_table)
    new_devices, changed = update_database(hosts)
    print_report(hosts, new_devices, changed)


if __name__ == "__main__":
    main()
