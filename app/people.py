"""Household people registry + device ownership.

Ownership evidence, strongest first:
  1. claim        a person tapped "This is my device" or ran the Wi-Fi off/on claim (presence-verified)
  2. assigned     the dashboard owner assigned the device on the People page
  3. name         the device announces an owner name ("Sam's HomePod", "Alexs-MBP"), mapped through aliases
  4. suggested    co-presence: the device's arrivals/departures track a person's known device (not applied until confirmed)

Privacy: identity comes only from what devices announce on the LAN and when they join/leave. It is off
unless presence.enabled is true, and everyone in the household should know it is running.

The roster comes from presence.people in the config file (name, aliases, role).
"""
import json
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel_home import config

BASE = Path(__file__).resolve().parent.parent
DB = config.data_dir() / "people.sqlite"


def roster_from_config():
    """[(name, [aliases], role)] from presence.people."""
    out = []
    for p in config.get()["presence"]["people"] or []:
        name = str(p["name"]).strip()
        al = [re.sub(r"[^a-z]", "", str(a).lower()) for a in (p.get("aliases") or [])]
        out.append((name, [a for a in al if a], str(p.get("role") or "household")))
    return out


COLORS = ["#2ee6d6", "#ff7ab6", "#4f8cff", "#ffb547", "#9d7bff", "#3ddc97"]


def db():
    c = sqlite3.connect(DB, timeout=20)
    c.row_factory = sqlite3.Row
    c.executescript("""
      CREATE TABLE IF NOT EXISTS people (name TEXT PRIMARY KEY, aliases TEXT, role TEXT, color TEXT, created TEXT);
      CREATE TABLE IF NOT EXISTS ownership (mac TEXT PRIMARY KEY, person TEXT, method TEXT, ts TEXT, note TEXT);
      CREATE TABLE IF NOT EXISTS claims (id INTEGER PRIMARY KEY, person TEXT, started REAL, expires REAL,
                                         baseline TEXT, status TEXT, result TEXT);
    """)
    # Keep the roster in step with the config: add new people, refresh aliases/roles. People removed from the
    # config are dropped from the roster (their device assignments stay in `ownership` until reassigned).
    now = datetime.now(timezone.utc).isoformat()
    roster = roster_from_config()
    have = {r["name"] for r in c.execute("SELECT name FROM people")}
    for i, (n, al, role) in enumerate(roster):
        if n in have:
            c.execute("UPDATE people SET aliases=?, role=? WHERE name=?", (json.dumps(al), role, n))
        else:
            c.execute("INSERT INTO people VALUES (?,?,?,?,?)", (n, json.dumps(al), role, COLORS[i % len(COLORS)], now))
    for n in have - {r[0] for r in roster}:
        c.execute("DELETE FROM people WHERE name=?", (n,))
    c.commit()
    return c


def people():
    with db() as c:
        return [{**dict(r), "aliases": json.loads(r["aliases"] or "[]")} for r in c.execute("SELECT * FROM people ORDER BY rowid")]


def canonical(name):
    """An alias or possessive form ('sams', "Sam's") -> the roster name ('Sam'). Unknown names pass through title-cased."""
    if not name:
        return None
    k = re.sub(r"[^a-z]", "", name.lower())
    for p in people():
        if k == p["name"].lower() or k in p["aliases"]:
            return p["name"]
    return name[:1].upper() + name[1:]


def ownership():
    with db() as c:
        return {r["mac"]: dict(r) for r in c.execute("SELECT * FROM ownership")}


def assign(mac, person, method="assigned", note=""):
    mac = mac.lower()
    with db() as c:
        if person:
            c.execute("INSERT INTO ownership VALUES (?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET person=excluded.person, "
                      "method=excluded.method, ts=excluded.ts, note=excluded.note",
                      (mac, person, method, datetime.now(timezone.utc).isoformat(), note))
        else:
            c.execute("DELETE FROM ownership WHERE mac=?", (mac,))
        c.commit()


def name_owner(*texts):
    """Find a household member in announced names/hostnames: "Alexs-MBP", "sam's Echo Show", "Sams-HomePod-2"."""
    al = [(p["name"], {p["name"].lower(), *p["aliases"]}) for p in people()]
    for t in texts:
        if not t:
            continue
        for tok in re.split(r"[^a-z']+", t.lower().replace("’", "'")):
            tok = tok.strip("'")
            # "alexs" / "alex's": try the token, then with a possessive s stripped
            cands = {tok, tok[:-2] if tok.endswith("'s") else tok, tok[:-1] if tok.endswith("s") and len(tok) > 3 else tok}
            for name, keys in al:
                if cands & keys:
                    return name
    return None


def owner_of(d, own=None):
    """(person, method) for a device dict from load_devices()."""
    own = own if own is not None else ownership()
    o = own.get((d.get("mac") or "").lower())
    if o:
        return o["person"], o["method"]
    note = (d.get("notes") or "").strip()
    m = re.match(r"^(?:owner|person)\s*[:=]\s*([A-Za-z][\w .'-]{0,30})", note, re.I)
    if m:
        return canonical(m.group(1).strip()), "assigned"
    idn = d.get("identity") or {}
    n = name_owner(idn.get("owner"), idn.get("name"), d.get("hostname"), d.get("name"))
    if n:
        return n, "name"
    return (canonical(idn["owner"]), "name") if idn.get("owner") else (None, None)


def remember_names(devs):
    """Pin name-derived owners to the MAC, so ownership survives the device going to sleep or changing address."""
    own = ownership()
    for d in devs:
        mac = (d.get("mac") or "").lower()
        if not mac or mac in own:
            continue
        p, m = owner_of(d, own)
        if p and m == "name":
            assign(mac, p, "name", note=(d.get("hostname") or d.get("name") or "")[:60])


# ---------------------------------------------------------------- claim my device (Wi-Fi off/on)
CLAIM_WINDOW = 120
DEVICES_DB = config.data_dir() / "devices.sqlite"


def _skip_ips():
    """Infrastructure never offered as "my device": the gateway, this machine and network.known_devices."""
    return config.protected_ips() | set(config.known_devices())
_watchers = {}


def _ping(ip):
    import subprocess
    try:
        import sys
        wait = ["-W", "700"] if sys.platform == "darwin" else ["-W", "1"]  # macOS: milliseconds, Linux: seconds
        return subprocess.run(["ping", "-c", "1", *wait, "-n", "-q", str(ip)], capture_output=True, timeout=3).returncode == 0
    except Exception:
        return False


def _claim_watch(cid, ips, until):
    """Apple devices rejoining a known network usually skip DHCP (they just re-check the router), so the claim
    watches reachability: the device that answers, goes silent >= 4 s, then answers again is the one toggled."""
    from concurrent.futures import ThreadPoolExecutor
    st = {ip: {"up": 0, "down_since": None, "gap": None, "back": None} for ip in ips}
    with ThreadPoolExecutor(max_workers=32) as pool:
        while time.time() < until and _watchers.get(cid):
            t0 = time.time()
            for ip, ok in zip(ips, pool.map(_ping, ips)):
                s = st[ip]
                if ok:
                    if s["down_since"] and s["up"] >= 1 and t0 - s["down_since"] >= 4:
                        s["gap"], s["back"] = round(t0 - s["down_since"]), t0
                    s["up"] += 1
                    s["down_since"] = None
                elif s["up"] and not s["down_since"]:
                    s["down_since"] = t0
            hits = [(ip, s) for ip, s in st.items() if s["back"]]
            if hits:
                with db() as c:
                    c.execute("UPDATE claims SET result=? WHERE id=? AND status='waiting'",
                              (json.dumps({"ping": [{"ip": ip, "gap": s["gap"], "ts": s["back"]} for ip, s in hits]}), cid))
                    c.commit()
            time.sleep(max(0, 1.5 - (time.time() - t0)))
    _watchers.pop(cid, None)


def _active_ips():
    try:
        with sqlite3.connect(DEVICES_DB, timeout=10) as c:
            return {r[0]: (r[1] or "").lower() for r in c.execute("SELECT ip, mac FROM devices WHERE status='active'") if r[0] not in _skip_ips()}
    except sqlite3.Error:
        return {}


def claim_start(person, arp_now):
    """Snapshot who is on the LAN now and watch for the device that drops off Wi-Fi and rejoins inside the window."""
    import threading
    for k in list(_watchers):
        _watchers[k] = False
    with db() as c:
        c.execute("UPDATE claims SET status='cancelled' WHERE status='waiting'")
        cur = c.execute("INSERT INTO claims (person, started, expires, baseline, status) VALUES (?,?,?,?, 'waiting')",
                        (person, time.time(), time.time() + CLAIM_WINDOW, json.dumps(sorted(arp_now))))
        c.commit()
        cid = cur.lastrowid
    ips = sorted(_active_ips())
    _watchers[cid] = True
    threading.Thread(target=_claim_watch, args=(cid, ips, time.time() + CLAIM_WINDOW), daemon=True, name=f"claim-{cid}").start()
    return cid


def claim_check(cid, dhcp_events):
    """A device that rejoined during the claim: seen by reachability (went silent >= 4 s, came back) or by a fresh
    DHCP exchange. Both are offered; the person confirms which one they toggled."""
    with db() as c:
        r = c.execute("SELECT * FROM claims WHERE id=?", (cid,)).fetchone()
        if not r:
            return {"status": "missing"}
        if r["status"] != "waiting":
            return {"status": r["status"], "result": json.loads(r["result"] or "null")}
        found = {}
        ips = _active_ips()
        for p in (json.loads(r["result"] or "{}") or {}).get("ping", []):
            mac = ips.get(p["ip"])
            if mac:
                found[mac] = {"mac": mac, "ts": p["ts"], "how": f"off Wi-Fi {p['gap']} s, then back"}
        for ts, mac, ev in dhcp_events:
            if ts >= r["started"] + 3 and ev in ("DHCPDISCOVER", "DHCPREQUEST", "DHCPACK") and mac not in found:
                found[mac] = {"mac": mac, "ts": ts, "how": "requested an address"}
        elapsed = time.time() - r["started"]
        # Give a few seconds after the first hit so a second candidate can show up before we ask to pick.
        if found and (elapsed > 25 and time.time() - min(f["ts"] for f in found.values()) > 4 or time.time() > r["expires"]):
            res = sorted(found.values(), key=lambda f: f["ts"])
            _watchers[cid] = False
            c.execute("UPDATE claims SET status='matched', result=? WHERE id=?", (json.dumps(res), cid))
            c.commit()
            return {"status": "matched", "result": res, "person": r["person"]}
        if time.time() > r["expires"]:
            _watchers[cid] = False
            c.execute("UPDATE claims SET status='expired' WHERE id=?", (cid,))
            c.commit()
            return {"status": "expired"}
        return {"status": "waiting", "remaining": round(r["expires"] - time.time()), "seen": len(found)}


# ---------------------------------------------------------------- co-presence suggestions
def _intervals(sessions, start, end):
    out = []
    for s in sessions:
        a = max(start, datetime.fromisoformat(s["start"]).timestamp())
        b = min(end, datetime.fromisoformat(s["end"]).timestamp() if s["end"] else end)
        if b > a:
            out.append((a, b))
    return out


def _overlap(a, b):
    i = j = 0
    tot = 0.0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if hi > lo:
            tot += hi - lo
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tot


def _transitions(iv, horizon):
    """Arrival/departure times, ignoring blips shorter than 10 min (phones nap on Wi-Fi)."""
    ts = []
    for a, b in iv:
        if b - a >= 600:
            ts.append(a)
            if b < horizon - 60:
                ts.append(b)
    return ts


def suggestions(sessions_by_mac, owned, candidates, days=7):
    """For each unowned personal device, score each person by how well its comings/goings line up with that
    person's owned devices. Returns {mac: [{"person", "score", "overlap", "matched", "events"}]}."""
    end = time.time()
    start = end - days * 86400
    ivs = {m: _intervals(s, start, end) for m, s in sessions_by_mac.items()}
    person_devs = {}
    for mac, person in owned.items():
        if ivs.get(mac):
            person_devs.setdefault(person, []).append(mac)
    out = {}
    for mac in candidates:
        a = ivs.get(mac) or []
        ta = _transitions(a, end)
        dur_a = sum(b - x for x, b in a)
        if dur_a < 3600 or len(ta) < 2:
            continue
        res = []
        for person, macs in person_devs.items():
            best = None
            for pm in macs:
                b = ivs[pm]
                tb = _transitions(b, end)
                if not tb:
                    continue
                matched = sum(1 for t in ta if any(abs(t - u) <= 900 for u in tb))
                ov = _overlap(a, b) / max(dur_a, 1)
                score = 0.6 * (matched / len(ta)) + 0.4 * ov
                if not best or score > best["score"]:
                    best = {"person": person, "score": round(score, 2), "overlap": round(ov, 2), "matched": matched,
                            "events": len(ta), "via": pm}
            if best:
                res.append(best)
        res.sort(key=lambda r: -r["score"])
        if res and res[0]["score"] >= 0.55 and res[0]["matched"] >= 3 and (len(res) == 1 or res[0]["score"] - res[1]["score"] >= 0.12):
            out[mac] = res[:3]
    return out
