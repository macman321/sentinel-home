"""Read-side analytics over telemetry.sqlite (firewall syslog / NetFlow / Zeek data) + the response engine.

Everything here is read-only against telemetry.sqlite except the separate actions DB.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

from sentinel_home import config

ROOT = Path(__file__).resolve().parent.parent
DATA = config.data_dir()
TELEMETRY = Path(os.environ.get("SENTINEL_TELEMETRY_DB", DATA / "telemetry.sqlite"))
ACTIONS = Path(os.environ.get("SENTINEL_ACTIONS_DB", DATA / "actions.sqlite"))
MAX_QUARANTINE = int(config.get()["automation"]["max_quarantine"])


def protected():
    """Hosts that can never be quarantined: the gateway, this machine, network.protected_ips."""
    return config.protected_ips()


def ro():
    if not TELEMETRY.exists():
        return None
    c = sqlite3.connect(f"file:{TELEMETRY}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def _q(sql, args=()):
    c = ro()
    if c is None:
        return []
    try:
        return [dict(r) for r in c.execute(sql, args)]
    except sqlite3.OperationalError:
        return []
    finally:
        c.close()


def available():
    r = _q("SELECT (SELECT count(*) FROM dns_queries) d, (SELECT count(*) FROM fw_events) f, "
           "(SELECT count(*) FROM ids_alerts) i, (SELECT count(*) FROM flows_minute) n, (SELECT count(*) FROM dhcp_leases) h")
    return r[0] if r else {"d": 0, "f": 0, "i": 0, "n": 0, "h": 0}


# ------------------------------------------------------------------ DNS analytics
def _entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def _base(qname):
    parts = qname.rstrip(".").lower().split(".")
    two = {"co.uk", "com.au", "co.jp", "com.br", "co.in"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


TRACKERS = re.compile(r"(doubleclick|googlesyndication|google-analytics|app-measurement|scorecardresearch|facebook\.net|"
                      r"crashlytics|branch\.io|adjust\.com|appsflyer|amplitude|mixpanel|segment\.io|hotjar|criteo|taboola|outbrain|"
                      r"adnxs|rubiconproject|pubmatic|moatads|samsungads|device-metrics-us|amazon-adsystem)", re.I)


def dns_summary(hours=24, names=None):
    since = time.time() - hours * 3600
    rows = _q("SELECT ts, client_ip, qname, qtype, rcode, blocked FROM dns_queries WHERE ts >= ? AND (kind IS NULL OR kind='query')",
              (since,))
    names = names or {}
    total = len(rows)
    blocked = sum(1 for r in rows if r["blocked"])
    by_client = Counter(r["client_ip"] for r in rows)
    by_domain = Counter(_base(r["qname"]) for r in rows if r["qname"])
    blocked_dom = Counter(_base(r["qname"]) for r in rows if r["blocked"] and r["qname"])
    nx = sum(1 for r in rows if (r["rcode"] or "").upper() == "NXDOMAIN")
    trackers = Counter(_base(r["qname"]) for r in rows if r["qname"] and TRACKERS.search(r["qname"]))
    # first-seen domains: base domains whose first appearance in the whole table is inside the window
    first = _q("SELECT qname, MIN(ts) f, client_ip FROM dns_queries GROUP BY qname HAVING f >= ? ORDER BY f DESC LIMIT 400", (since,))
    nod = {}
    for r in first:
        b = _base(r["qname"])
        nod.setdefault(b, {"domain": b, "first": r["f"], "client": r["client_ip"], "client_name": names.get(r["client_ip"])})
    # suspicious: high-entropy labels (DGA-ish) and many unique subdomains under one base (tunnelling-ish)
    subs = defaultdict(set)
    sus = []
    for r in rows:
        q = (r["qname"] or "").rstrip(".").lower()
        if not q:
            continue
        b = _base(q)
        label = q[: -len(b)].rstrip(".")
        subs[(r["client_ip"], b)].add(label)
        first_label = q.split(".")[0]
        if len(first_label) >= 12 and _entropy(first_label) >= 3.7 and not TRACKERS.search(q):
            sus.append({"kind": "high-entropy", "qname": q, "client": r["client_ip"], "score": round(_entropy(first_label), 2), "ts": r["ts"]})
    for (cl, b), labels in subs.items():
        if len(labels) >= 100:
            sus.append({"kind": "tunnelling", "qname": b, "client": cl, "score": len(labels), "ts": since})
    seen = set(); uniq = []
    for s in sorted(sus, key=lambda x: -x["score"]):
        k = (s["kind"], s["qname"])
        if k not in seen:
            seen.add(k); s["client_name"] = names.get(s["client"]); uniq.append(s)
    # hourly volume
    bucket = defaultdict(lambda: [0, 0])
    for r in rows:
        h = int(r["ts"] // 3600 * 3600)
        bucket[h][0] += 1
        bucket[h][1] += 1 if r["blocked"] else 0
    series = [{"t": k, "q": v[0], "b": v[1]} for k, v in sorted(bucket.items())]
    return {
        "hours": hours, "total": total, "blocked": blocked, "nxdomain": nx,
        "clients": [{"ip": ip, "name": names.get(ip), "n": n} for ip, n in by_client.most_common(15)],
        "top": [{"domain": d, "n": n, "tracker": bool(TRACKERS.search(d))} for d, n in by_domain.most_common(20)],
        "blocked_top": [{"domain": d, "n": n} for d, n in blocked_dom.most_common(10)],
        "trackers": [{"domain": d, "n": n} for d, n in trackers.most_common(10)],
        "tracker_share": round(100 * sum(trackers.values()) / total, 1) if total else 0,
        "new_domains": sorted(nod.values(), key=lambda x: -x["first"])[:40],
        "suspicious": uniq[:25], "series": series,
    }


# ------------------------------------------------------------------ alerts from telemetry
def _iso(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if isinstance(ts, (int, float)) else ts


def _suppressions():
    """Accepted IDS signatures (data/ids_suppress.json): sid -> (allowed source set or None for any, reason)."""
    import json
    p = DATA / "ids_suppress.json"
    try:
        cfg = json.loads(p.read_text())
    except (OSError, ValueError):
        return {}
    out = {}
    for r in cfg.get("rules", []):
        src = r.get("sources", "any")
        out[int(r["sid"])] = (None if src == "any" else set(cfg.get(src, []) if isinstance(src, str) else src), r.get("reason", ""))
    return out


def _intel_accepts():
    """Accepted threat-intel contacts (data/intel_accept.json): list of (network, allowed LAN IPs or None, reason)."""
    import ipaddress, json
    p = DATA / "intel_accept.json"
    try:
        cfg = json.loads(p.read_text())
    except (OSError, ValueError):
        return []
    out = []
    for r in cfg.get("rules", []):
        try:
            net = ipaddress.ip_network(r["cidr"], strict=False)
        except (KeyError, ValueError):
            continue
        loc = r.get("local", "any")
        out.append((net, None if loc == "any" else set(loc), r.get("reason", "")))
    return out


def _intel_accepted(rules, remote, local):
    import ipaddress
    try:
        ip = ipaddress.ip_address(remote)
    except ValueError:
        return None
    for net, locs, reason in rules:
        if ip in net and (locs is None or local in locs):
            return reason
    return None


def telemetry_findings(names=None):
    names = names or {}
    out = []
    day = time.time() - 86400
    sup = _suppressions()
    # One finding per signature (not per src/dst pair): 10 destinations of the same alert is one issue, not ten.
    for r in _q("SELECT sid, msg, category, severity, MAX(action) action, MAX(ts) ts, COUNT(*) n, "
                "COUNT(DISTINCT dst) dests, GROUP_CONCAT(DISTINCT src) srcs, MAX(dport) dport FROM ids_alerts "
                "WHERE ts >= ? GROUP BY sid ORDER BY ts DESC LIMIT 100", (day,)):
        sev = {1: "high", 2: "medium", 3: "low"}.get(r["severity"], "low")
        blocked = (r["action"] or "").lower() in ("blocked", "drop", "reject")
        srcs = [s for s in (r["srcs"] or "").split(",") if s]
        local = next((s for s in srcs if config.is_home_addr(s)), srcs[0] if srcs else "")
        who = ", ".join(names.get(s, s) for s in srcs[:3])
        action = "Blocked by IPS." if blocked else "Alert only. Consider enabling drop for this rule."
        rule = sup.get(r["sid"])
        if rule and (rule[0] is None or all(s in rule[0] for s in srcs)):
            # Accepted by the owner (ids_suppress.json): keep it visible, but it no longer costs posture points.
            sev, action = "info", f"Accepted: {rule[1]}."
        out.append({"id": f"ids-{r['sid']}", "severity": sev, "category": "Intrusion",
                    "title": r["msg"] or f"Suricata SID {r['sid']}", "entity": local,
                    "detail": f"{who} → {r['dests']} destination(s) · {r['category'] or ''} · {r['n']}× in 24 h",
                    "action": action,
                    "since": _iso(r["ts"]), "source": "suricata"})
    hits = _q("SELECT indicator, kind, feed, detail, local_ip, remote_ip, MAX(ts) ts, SUM(count) n FROM intel_hits "
              "WHERE ts >= ? GROUP BY indicator, local_ip ORDER BY ts DESC LIMIT 500", (day,))
    # A hit with a LAN party = one of our devices talked to a known-bad host: critical.
    accepts = _intel_accepts()
    for r in [h for h in hits if config.is_home_addr(h["local_ip"] or "")][:100]:
        sev = "critical" if r["feed"] in ("feodo", "spamhaus_drop") else "high"
        action = "Quarantine the device and investigate."
        ok = _intel_accepted(accepts, r["remote_ip"] or r["indicator"], r["local_ip"])
        if ok is not None:
            # Investigated and accepted for this device only (intel_accept.json): stays visible, costs no points.
            sev, action = "info", f"Accepted: {ok}."
        out.append({"id": f"ti-{r['indicator']}-{r['local_ip']}", "severity": sev,
                    "category": "Threat intel", "title": f"Contact with known-malicious {r['kind'] or 'indicator'}",
                    "entity": r["local_ip"], "detail": f"{names.get(r['local_ip'], r['local_ip'])} → {r['indicator']} ({r['feed']}) · {r['n']}×",
                    "action": action, "since": _iso(r["ts"]), "source": "intel"})
    # No LAN party = internet scanners knocking on the firewall's public IP and being dropped. Expected once the
    # firewall holds the public address; one informational line, never a score hit.
    probes = [h for h in hits if not config.is_home_addr(h["local_ip"] or "")]
    if probes:
        feeds = sorted({h["feed"] for h in probes if h["feed"]})
        out.append({"id": "ti-inbound-probes", "severity": "info", "category": "Threat intel",
                    "title": f"Firewall blocked {sum(h['n'] or 0 for h in probes):,} probes from {len({h['indicator'] for h in probes})} known-malicious hosts",
                    "entity": "WAN", "detail": f"Inbound only, all dropped at the firewall · {', '.join(feeds)} · last 24 h",
                    "action": "No action needed. This is the internet scanning your public IP; the firewall's default-deny rules handle it.",
                    "since": _iso(max(h["ts"] for h in probes)), "source": "intel"})
    return out


def device_traffic(ip, hours=24):
    since_min = int((time.time() - hours * 3600) // 60)
    rows = _q("SELECT minute, dst, dport, proto, bytes, packets FROM flows_minute WHERE src=? AND minute>=?", (ip, since_min))
    rows += [{**r, "dst": r["src"], "_in": True} for r in _q(
        "SELECT minute, src, dport, proto, bytes, packets FROM flows_minute WHERE dst=? AND minute>=?", (ip, since_min))]
    series = defaultdict(lambda: [0, 0])
    dests = Counter(); ports = Counter()
    for r in rows:
        series[r["minute"] // 5 * 5][1 if r.get("_in") else 0] += r["bytes"]
        dests[r["dst"]] += r["bytes"]; ports[(r["proto"], r["dport"])] += r["bytes"]
    dns = _q("SELECT qname, COUNT(*) n FROM dns_queries WHERE client_ip=? AND ts>=? GROUP BY qname ORDER BY n DESC LIMIT 15",
             (ip, time.time() - hours * 3600))
    return {"series": [{"t": k * 60, "out": v[0], "in": v[1]} for k, v in sorted(series.items())],
            "top_dests": [{"ip": d, "bytes": b} for d, b in dests.most_common(12)],
            "top_ports": [{"proto": p, "port": n, "bytes": b} for (p, n), b in ports.most_common(8)],
            "dns": dns, "has_data": bool(rows or dns)}


# ------------------------------------------------------------------ response engine
_alock = threading.Lock()


def adb():
    c = sqlite3.connect(ACTIONS, timeout=10, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.executescript("""
    CREATE TABLE IF NOT EXISTS actions (
      id INTEGER PRIMARY KEY, created REAL, kind TEXT, target TEXT, reason TEXT, source TEXT,
      state TEXT, ttl_s INTEGER, decided REAL, decided_by TEXT, applied REAL, expires REAL, result TEXT, dry_run INTEGER);
    CREATE TABLE IF NOT EXISTS audit (ts REAL, action_id INTEGER, event TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS rules (
      id INTEGER PRIMARY KEY, name TEXT, enabled INTEGER, trigger TEXT, scope TEXT, action TEXT, mode TEXT, ttl_s INTEGER);
    """)
    if not c.execute("SELECT 1 FROM rules").fetchone():
        defaults = [
            ("Known C2 contact", 1, "intel:feodo|spamhaus_drop", "any device", "quarantine", "approve", 3600),
            ("New device joins", 1, "presence:new_device", "any device", "notify", "auto", 0),
            ("Gateway identity changes", 1, "integrity:gateway_mac_change", "network", "notify", "auto", 0),
            ("IPS high-severity alert", 1, "suricata:severity=1", "any device", "quarantine", "approve", 3600),
            ("DNS tunnelling suspect", 1, "dns:tunnelling", "any device", "block_domain", "approve", 86400),
        ]
        c.executemany("INSERT INTO rules (name, enabled, trigger, scope, action, mode, ttl_s) VALUES (?,?,?,?,?,?,?)", defaults)
        c.commit()
    return c


def _audit(c, aid, event, detail=""):
    c.execute("INSERT INTO audit VALUES (?,?,?,?)", (time.time(), aid, event, detail))


def propose(kind, target, reason, source="analyst", ttl_s=3600):
    if kind not in ("quarantine", "block_ip", "block_domain"):
        raise ValueError("unsupported action")
    if kind == "quarantine" and target in protected():
        raise ValueError(f"{target} is a protected host (the gateway, this machine, or listed in network.protected_ips)")
    target = str(target).strip()
    if kind in ("quarantine", "block_ip"):
        import ipaddress
        try:
            target = str(ipaddress.ip_address(target))
        except ValueError:
            raise ValueError("target must be an IP address") from None
    elif not re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}", target):
        raise ValueError("target must be a domain name")
    ttl_s = max(0, min(int(ttl_s), 30 * 86400))
    with _alock:
        c = adb()
        dup = c.execute("SELECT id FROM actions WHERE kind=? AND target=? AND state IN ('pending','active')", (kind, target)).fetchone()
        if dup:
            return dup["id"]
        cur = c.execute("INSERT INTO actions (created, kind, target, reason, source, state, ttl_s, dry_run) VALUES (?,?,?,?,?,?,?,1)",
                        (time.time(), kind, target, reason, source, "pending", int(ttl_s)))
        _audit(c, cur.lastrowid, "proposed", reason)
        c.commit()
        return cur.lastrowid


def decide(aid, approve, who="owner"):
    sys.path.insert(0, str(ROOT))
    with _alock:
        c = adb()
        a = c.execute("SELECT * FROM actions WHERE id=?", (aid,)).fetchone()
        if not a or a["state"] != "pending":
            raise ValueError("action is not pending")
        if not approve:
            c.execute("UPDATE actions SET state='rejected', decided=?, decided_by=? WHERE id=?", (time.time(), who, aid))
            _audit(c, aid, "rejected", who); c.commit()
            return {"state": "rejected"}
        if a["kind"] == "quarantine":
            active = c.execute("SELECT COUNT(*) FROM actions WHERE kind='quarantine' AND state='active'").fetchone()[0]
            if active >= MAX_QUARANTINE:
                raise ValueError(f"already {active} devices quarantined (limit {MAX_QUARANTINE})")
        result, dry = {"ok": False, "note": "not executed"}, 1
        try:
            from ingest import opnsense
            cli = opnsense.OPNsense()
            live = cli.configured
            if a["kind"] == "quarantine":
                result = cli.quarantine(a["target"], dry_run=not live)
            elif a["kind"] == "block_ip":
                result = cli.alias_add(a["target"], dry_run=not live)
            else:
                result = {"ok": False, "note": "domain blocks are recorded only: add the domain to your DNS blocklist by hand", "dry_run": True}
            dry = 0 if live and result.get("ok") else 1
        except Exception as e:
            result = {"ok": False, "error": str(e)}
        now = time.time()
        c.execute("UPDATE actions SET state='active', decided=?, decided_by=?, applied=?, expires=?, result=?, dry_run=? WHERE id=?",
                  (now, who, now, now + a["ttl_s"] if a["ttl_s"] else None, json.dumps(result, default=str)[:2000], dry, aid))
        _audit(c, aid, "approved" + (" (dry-run)" if dry else ""), json.dumps(result, default=str)[:500]); c.commit()
        return {"state": "active", "dry_run": bool(dry), "result": result}


def release(aid, who="owner", reason="manual release"):
    sys.path.insert(0, str(ROOT))
    with _alock:
        c = adb()
        a = c.execute("SELECT * FROM actions WHERE id=?", (aid,)).fetchone()
        if not a or a["state"] != "active":
            raise ValueError("action is not active")
        res = {}
        try:
            from ingest import opnsense
            cli = opnsense.OPNsense()
            if a["kind"] in ("quarantine", "block_ip") and not a["dry_run"]:
                res = cli.alias_delete(a["target"], dry_run=not cli.configured)
        except Exception as e:
            res = {"error": str(e)}
        c.execute("UPDATE actions SET state='released' WHERE id=?", (aid,))
        _audit(c, aid, "released", f"{who}: {reason} {json.dumps(res, default=str)[:300]}"); c.commit()
        return {"state": "released"}


def expire_loop():
    while True:
        try:
            c = adb()
            due = [r["id"] for r in c.execute("SELECT id FROM actions WHERE state='active' AND expires IS NOT NULL AND expires < ?", (time.time(),))]
            c.close()
            for aid in due:
                release(aid, who="sentinel", reason="TTL expired")
        except Exception as e:
            print("expire error", e, file=sys.stderr)
        time.sleep(30)


def actions_state():
    c = adb()
    acts = [dict(r) for r in c.execute("SELECT * FROM actions ORDER BY created DESC LIMIT 200")]
    audit = [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY ts DESC LIMIT 100")]
    rules = [dict(r) for r in c.execute("SELECT * FROM rules ORDER BY id")]
    c.close()
    return {"actions": acts, "audit": audit, "rules": rules, "protected": sorted(protected()), "max_quarantine": MAX_QUARANTINE}


def set_rule(rid, enabled=None, mode=None):
    with _alock:
        c = adb()
        if enabled is not None:
            c.execute("UPDATE rules SET enabled=? WHERE id=?", (1 if enabled else 0, rid))
        if mode in ("approve", "auto", "off"):
            if mode == "auto":
                r = c.execute("SELECT action FROM rules WHERE id=?", (rid,)).fetchone()
                if r and r["action"] != "notify":
                    raise ValueError("rules that change the firewall always need your approval; only notifications can be automatic")
            c.execute("UPDATE rules SET mode=? WHERE id=?", (mode, rid))
        c.commit()
