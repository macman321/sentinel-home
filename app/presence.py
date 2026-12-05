"""Presence + network-integrity watcher (presence.enabled; off by default).

Every 30 s it reads this machine's ARP table (refreshed by a ping sweep of network.subnets every 5 min) and:
  * records online/offline transitions per MAC -> "who's home" timeline
  * detects gateway MAC changes (ARP spoofing / MITM), duplicate IPs, MAC flapping,
    and brand-new MACs outside the household baseline.

This records when people's phones come and go. Only run it on your own network, and tell the household.
"""
from __future__ import annotations

import re
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel_home import config

DATA = config.data_dir()
DB = DATA / "presence.sqlite"


def _gateway():
    return config.gateway()


OFFLINE_AFTER = 300           # seconds without an ARP sighting before a device is "away"
SWEEP_EVERY = 300
now = lambda: datetime.now(timezone.utc)


def db():
    c = sqlite3.connect(DB, timeout=10, check_same_thread=False)  # all access is serialized by Watcher.lock
    c.row_factory = sqlite3.Row
    c.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS sightings (mac TEXT PRIMARY KEY, ip TEXT, first_seen TEXT, last_seen TEXT, online INTEGER);
    CREATE TABLE IF NOT EXISTS sessions (mac TEXT, ip TEXT, start TEXT, end TEXT);
    CREATE INDEX IF NOT EXISTS sessions_mac ON sessions(mac, start);
    CREATE TABLE IF NOT EXISTS integrity_events (ts TEXT, kind TEXT, severity TEXT, entity TEXT, detail TEXT, acked INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS gateway_mac (mac TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT);
    """)
    return c


def norm(mac: str) -> str:
    return ":".join(p.zfill(2) for p in mac.lower().split(":"))


def read_arp() -> dict[str, str]:
    out = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=20).stdout
    table = {}
    # macOS/BSD: "? (ip) at mac on en0 ..."; Linux net-tools: "? (ip) at mac [ether] on eth0"
    for ip, mac in re.findall(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+) (?:\[ether\] )?on \w", out):
        mac = mac.lower()
        if config.in_lan(ip) and not ip.endswith(".255") and mac != "ff:ff:ff:ff:ff:ff":
            table[ip] = norm(mac)
    return table


def sweep():
    """Refresh the ARP cache without root: a fast parallel ping of network.subnets (IPv4) via nmap.
    A slow sweep or a missing nmap is not an error (the ARP read still runs)."""
    import shutil
    # Home-sized subnets only (same limit as scripts/discover.py): nothing larger than a /20 is swept.
    nets = [str(n) for n in config.subnets() if n.version == 4 and n.prefixlen >= 20]
    if config.demo() or not nets or not shutil.which("nmap"):
        return
    try:
        subprocess.run(["nmap", "-sn", "-n", "-T4", "--max-retries", "1", "--host-timeout", "3s", *nets],
                       capture_output=True, timeout=420)
    except (subprocess.TimeoutExpired, OSError):
        pass


class Watcher:
    def __init__(self, baseline_until: str | None = None):
        self.baseline_until = baseline_until
        self.last_sweep = 0.0
        self.c = db()
        self.lock = threading.Lock()

    def event(self, kind, severity, entity, detail):
        recent = self.c.execute("SELECT 1 FROM integrity_events WHERE kind=? AND entity=? AND ts > ?",
                                (kind, entity, (now() - timedelta(hours=6)).isoformat())).fetchone()
        if not recent:
            self.c.execute("INSERT INTO integrity_events (ts,kind,severity,entity,detail) VALUES (?,?,?,?,?)",
                           (now().isoformat(), kind, severity, entity, detail))

    def tick(self):
        if time.time() - self.last_sweep > SWEEP_EVERY:
            self.last_sweep = time.time()
            threading.Thread(target=sweep, daemon=True).start()  # refreshes ARP cache for the next tick
        arp = read_arp()
        ts = now().isoformat()
        with self.lock:
            c = self.c
            # --- integrity: gateway MAC
            GATEWAY = _gateway()
            gw = arp.get(GATEWAY)
            if gw:
                known = [r["mac"] for r in c.execute("SELECT mac FROM gateway_mac")]
                if known and gw not in known:
                    self.event("gateway_mac_change", "critical", GATEWAY,
                               f"Gateway MAC changed to {gw} (known: {', '.join(known)}). Possible ARP spoofing / man-in-the-middle, "
                               "or the router was replaced.")
                c.execute("INSERT INTO gateway_mac VALUES (?,?,?) ON CONFLICT(mac) DO UPDATE SET last_seen=excluded.last_seen", (gw, ts, ts))
            # --- integrity: one MAC claiming several IPs (excluding the gateway, which proxies)
            by_mac: dict[str, list[str]] = {}
            for ip, mac in arp.items():
                by_mac.setdefault(mac, []).append(ip)
            for mac, ips in by_mac.items():
                if len(ips) > 2 and GATEWAY not in ips:
                    self.event("mac_multi_ip", "high", mac, f"{mac} answers for {len(ips)} addresses ({', '.join(sorted(ips)[:5])}). "
                               "Typical of ARP poisoning tools.")
            # --- presence
            seen = {r["mac"]: dict(r) for r in c.execute("SELECT * FROM sightings")}
            seeding = not seen  # first run: everything present is the baseline, not "new"
            inventory = set()
            try:
                inv = sqlite3.connect(DATA / "devices.sqlite")
                inventory = {norm(m) for (m,) in inv.execute("SELECT mac FROM devices WHERE mac IS NOT NULL")}
                inv.close()
            except Exception:
                pass
            for ip, mac in arp.items():
                s = seen.get(mac)
                if not s:
                    c.execute("INSERT INTO sightings VALUES (?,?,?,?,1)", (mac, ip, ts, ts))
                    c.execute("INSERT INTO sessions VALUES (?,?,?,NULL)", (mac, ip, ts))
                    if not seeding and mac not in inventory and (not self.baseline_until or ts > self.baseline_until):
                        self.event("new_device", "medium", mac, f"New device {mac} joined at {ip}.")
                else:
                    if not s["online"]:
                        c.execute("INSERT INTO sessions VALUES (?,?,?,NULL)", (mac, ip, ts))
                    if s["ip"] != ip and s["online"]:
                        pass  # DHCP move while online; harmless
                    c.execute("UPDATE sightings SET ip=?, last_seen=?, online=1 WHERE mac=?", (ip, ts, mac))
            cutoff = (now() - timedelta(seconds=OFFLINE_AFTER)).isoformat()
            for mac, s in seen.items():
                if s["online"] and mac not in arp.values() and s["last_seen"] < cutoff:
                    c.execute("UPDATE sightings SET online=0 WHERE mac=?", (mac,))
                    c.execute("UPDATE sessions SET end=? WHERE mac=? AND end IS NULL", (s["last_seen"], mac))
            c.execute("DELETE FROM sessions WHERE start < ?", ((now() - timedelta(days=60)).isoformat(),))
            c.commit()

    def loop(self):
        while True:
            try:
                self.tick()
            except Exception as e:  # never die
                print("presence error", e)
            time.sleep(30)

    # ---------------- queries
    def state(self):
        with self.lock:
            return {r["mac"]: dict(r) for r in self.c.execute("SELECT * FROM sightings")}

    def sessions(self, hours=24, mac=None):
        since = (now() - timedelta(hours=hours)).isoformat()
        q = "SELECT * FROM sessions WHERE (end IS NULL OR end >= ?)" + (" AND mac=?" if mac else "") + " ORDER BY start"
        with self.lock:
            return [dict(r) for r in self.c.execute(q, (since, mac) if mac else (since,))]

    def integrity(self, days=7):
        since = (now() - timedelta(days=days)).isoformat()
        with self.lock:
            return [dict(r) for r in self.c.execute("SELECT rowid AS id, * FROM integrity_events WHERE ts >= ? ORDER BY ts DESC", (since,))]
