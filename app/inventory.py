"""Device inventory from an OPNsense firewall (opnsense.enabled + opnsense.inventory).

Every SYNC_EVERY seconds: OPNsense DHCP leases (MAC, IP, hostname) + ARP table (who is on the LAN right now)
are merged into devices.sqlite. More reliable than a ping sweep because the firewall sees every device.

A device is 'active' when the firewall has it in ARP on the LAN interface; rows not seen there go 'inactive'.
Addresses outside network.subnets are ignored.
"""
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from ingest import opnsense  # noqa: E402
from sentinel_home import config  # noqa: E402

DB = config.data_dir() / "devices.sqlite"
SYNC_EVERY = 120
_state = {"ts": None, "ok": None, "active": 0, "leases": 0, "error": None}


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _lan(ip):
    return bool(ip) and config.in_lan(ip) and not ip.endswith(".255")


def _lan_if():
    return str(config.get()["opnsense"]["lan_interface"] or "LAN").upper()


def fetch(fw):
    leases = (fw.get("dnsmasq/leases/search").get("data") or {}).get("rows") or []
    arp = fw.get("diagnostics/interface/get_arp").get("data") or []
    if not isinstance(arp, list):
        arp = arp.get("rows", [])
    return leases, arp


def merge(leases, arp, conn, now=None):
    """Pure-ish merge so it can be unit-tested with a temp DB. Returns (active_count, new_ips)."""
    now = now or _now()
    by_ip = {}
    for l in leases:
        ip, mac = l.get("address"), (l.get("hwaddr") or "").lower()
        if _lan(ip) and mac:
            hn = (l.get("hostname") or "").strip()
            by_ip[ip] = {"mac": mac, "hostname": hn if hn and hn != "*" else None, "vendor": l.get("mac_info") or None}
    live = set()
    for a in arp:
        ip, mac = a.get("ip"), (a.get("mac") or "").lower()
        if (a.get("intf_description") or "").upper() != _lan_if() or not _lan(ip) or not mac or a.get("expired"):
            continue
        live.add(ip)
        e = by_ip.setdefault(ip, {"mac": mac, "hostname": None, "vendor": a.get("manufacturer") or None})
        e["mac"] = mac
        if not e.get("hostname") and a.get("hostname") and a["hostname"] != "*":
            e["hostname"] = a["hostname"].split(".")[0] or None
    new = []
    for ip, e in by_ip.items():
        cur = conn.execute("SELECT mac, hostname, vendor, notes FROM devices WHERE ip=?", (ip,)).fetchone()
        status = "active" if ip in live else "inactive"
        if cur is None:
            if status == "active":
                # Same device on a new address: carry its history (first_seen, notes) and retire the old row,
                # so a DHCP move doesn't look like a brand-new device.
                prev = conn.execute("SELECT MIN(first_seen), MAX(notes) FROM devices WHERE lower(mac)=? AND ip<>?", (e["mac"], ip)).fetchone()
                first = prev[0] if prev and prev[0] else now
                if prev and prev[0]:
                    conn.execute("DELETE FROM devices WHERE lower(mac)=? AND ip<>? AND ip NOT IN (%s)" % ",".join("?" * len(live)),
                                 (e["mac"], ip, *live))
                else:
                    new.append(ip)
                conn.execute("INSERT INTO devices (ip, mac, hostname, vendor, first_seen, last_seen, status, notes) VALUES (?,?,?,?,?,?,?,?)",
                             (ip, e["mac"], e["hostname"], e["vendor"], first, now, status, (prev[1] if prev else "") or ""))
            continue
        old_mac, notes = cur[0], cur[3] or ""
        if old_mac and old_mac.lower() != e["mac"]:
            notes = f"Address moved from {old_mac} to {e['mac']}"
        conn.execute("UPDATE devices SET mac=?, hostname=COALESCE(?, hostname), vendor=COALESCE(?, vendor), notes=?"
                     + (", last_seen=?, status='active'" if status == "active" else "") + " WHERE ip=?",
                     (e["mac"], e["hostname"], e["vendor"], notes, *((now,) if status == "active" else ()), ip))
    # Anything not live on the LAN right now is inactive.
    if live:
        q = ",".join("?" * len(live))
        conn.execute(f"UPDATE devices SET status='inactive' WHERE status='active' AND ip NOT IN ({q})", tuple(live))
    conn.commit()
    return len(live), new


def sync_once(fw=None):
    fw = fw or opnsense.OPNsense(timeout=20)
    try:
        leases, arp = fetch(fw)
        if not arp:
            raise RuntimeError("firewall returned an empty ARP table")
        with sqlite3.connect(DB, timeout=30) as conn:
            active, new = merge(leases, arp, conn)
        _state.update(ts=time.time(), ok=True, active=active, leases=len(leases), error=None, new=new)
    except Exception as e:  # keep the last good inventory; surface the error on Integrations
        _state.update(ts=time.time(), ok=False, error=f"{type(e).__name__}: {e}"[:200])
    return dict(_state)


def loop():
    fw = opnsense.OPNsense(timeout=20)
    while True:
        sync_once(fw)
        time.sleep(SYNC_EVERY)


def status():
    return dict(_state)


def start():
    threading.Thread(target=loop, daemon=True, name="inventory").start()
