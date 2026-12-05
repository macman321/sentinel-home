#!/usr/bin/env python3
"""Sentinel Home: home network security dashboard (multi-page Flask app).

Importing this module starts nothing: no threads, no probes, no network access. `start_background()`
(called by `python -m sentinel_home run`) starts the collectors that the config file enables. In demo
mode no collector touches the network or this machine; pages are fed from made-up data.
"""

import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

BASE = Path(__file__).resolve().parent
for _p in (str(BASE), str(BASE.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import bcrypt  # noqa: E402
from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for  # noqa: E402
from flask_limiter import Limiter  # noqa: E402
from flask_limiter.util import get_remote_address  # noqa: E402
from flask_sock import Sock  # noqa: E402

from sentinel_home import __version__, config  # noqa: E402

cfg = config.get()
DEMO = config.demo()
DATA_DIR = config.data_dir()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "devices.sqlite"
CAPTURES = DATA_DIR / "captures"

if DEMO:
    from sentinel_home import demo  # noqa: E402
    demo.seed(DATA_DIR)

import identity  # noqa: E402
import intel  # noqa: E402
import presence  # noqa: E402
import connections  # noqa: E402
import security  # noqa: E402
import telemetry  # noqa: E402
import home_traffic  # noqa: E402
import inventory  # noqa: E402
import people as household  # noqa: E402
from traffic import traffic_monitor  # noqa: E402

intel.configure()


class NotSetUp(RuntimeError):
    """No dashboard password has been set yet."""


def load_auth():
    """Password hash + session secret from <data>/auth.json (written by the setup command, mode 0600).
    There is no default password: without this file the dashboard refuses to start."""
    p = config.auth_file()
    try:
        a = json.loads(p.read_text())
        if not str(a["password_hash"]).startswith("$2") or len(str(a["secret_key"])) < 32:
            raise ValueError
        return a
    except (OSError, ValueError, KeyError, TypeError):
        raise NotSetUp("No dashboard password is set. Run ./setup.sh (or: python -m sentinel_home setup) "
                       "to choose one, then start again.") from None


_auth = load_auth()
SESSION_HOURS = float(cfg["server"]["session_hours"])

app = Flask(__name__)
app.secret_key = _auth["secret_key"]
app.config.update(
    SESSION_COOKIE_NAME="sentinel_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=bool(cfg["server"]["behind_https"]),   # set server.behind_https when served over HTTPS
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_HOURS),
    MAX_CONTENT_LENGTH=64 * 1024,
    TEMPLATES_AUTO_RELOAD=False,
)
limiter = Limiter(get_remote_address, app=app, default_limits=["600 per minute"], storage_uri="memory://")
sock = Sock(app)


# ---------------------------------------------------------------- storage
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("""CREATE TABLE IF NOT EXISTS devices (
            ip TEXT PRIMARY KEY, mac TEXT, hostname TEXT, vendor TEXT,
            first_seen TEXT, last_seen TEXT, status TEXT, notes TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS health_samples (
            ts TEXT, target TEXT, kind TEXT, ok INTEGER, avg_ms REAL, loss REAL)""")
        c.execute("CREATE INDEX IF NOT EXISTS hs_ts ON health_samples(ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS scans (
            ip TEXT, ts TEXT, ports TEXT, raw_summary TEXT)""")
        c.execute("CREATE INDEX IF NOT EXISTS scans_ip ON scans(ip, ts)")
        c.execute("""CREATE TABLE IF NOT EXISTS posture_history (
            ts TEXT PRIMARY KEY, score INTEGER, grade TEXT, penalty INTEGER, findings TEXT)""")


def sustained_failures(minutes=None):
    """{"ping:<host>"|"dns:<server>": True} for probes that failed in every sample of the last N minutes
    (and have at least 3 samples there, so a fresh restart can't fire on one bad probe)."""
    minutes = minutes or intel.SUSTAIN_MIN
    since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    out = {}
    with db() as c:
        for r in c.execute("SELECT kind, target, COUNT(*) n, SUM(ok) good FROM health_samples WHERE ts >= ? "
                           "GROUP BY kind, target", (since,)):
            if r["n"] >= 3 and not r["good"]:
                out[f"{r['kind']}:{r['target']}"] = True
    return out


def record_posture():
    """Snapshot the score every 5 min (bucketed) for the 7-day trend; keeps 90 days."""
    try:
        devs = load_devices()
        fnds = all_findings(devs)
        p = intel.posture_score(devs, fnds)
        now = datetime.now(timezone.utc)
        bucket = now.replace(minute=now.minute - now.minute % 5, second=0, microsecond=0).isoformat()
        with db() as c:
            c.execute("INSERT OR REPLACE INTO posture_history VALUES (?,?,?,?,?)",
                      (bucket, p["score"], p["grade"], p["penalty"],
                       json.dumps([[b["title"], b["points"]] for b in p["breakdown"]])))
            c.execute("DELETE FROM posture_history WHERE ts < ?", ((now - timedelta(days=90)).isoformat(),))
    except Exception as e:  # never let scoring break the health loop
        app.logger.warning("record_posture failed: %s", type(e).__name__)


init_db()


def load_devices():
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM devices")]
        scans = {}
        for r in c.execute("SELECT ip, ts, ports FROM scans ORDER BY ts"):
            scans[r["ip"]] = {"ts": r["ts"], "ports": json.loads(r["ports"])}
    profs = identity.all_profiles({d["ip"]: d["mac"] for d in rows if d.get("mac")})
    devs = [intel.enrich(d, scans.get(d["ip"]), profs.get(d["ip"])) for d in rows]
    devs.sort(key=lambda d: (d["status"] != "active", not d["infrastructure"], -d["risk"], d["ip"]))
    return devs


# ---------------------------------------------------------------- health collector
_health_latest = {}
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,252}$")


def _resolve_target(host):
    host = config.gateway() if host == "gateway" else str(host or "")
    return host if host and _HOST_RE.match(host) else None


def health_targets():
    """(ping targets, dns servers) from the config, with "gateway" resolved to network.gateway."""
    h = cfg["health"]
    pings = [(_resolve_target(t.get("host")), str(t.get("label") or t.get("host"))) for t in h["ping_targets"] or []]
    dns = []
    for s in h["dns_servers"] or []:
        raw = str(s.get("server") or "system")
        srv = None if raw == "system" else _resolve_target(raw)
        if srv is None and raw != "system":
            continue
        dns.append((srv, str(s.get("label") or raw)))
    return [(h_, l) for h_, l in pings if h_], dns


def run_health():
    """One round of probes: ping each target, resolve one name through each DNS server.
    Arguments are passed as a list (never through a shell) and hosts are checked against a strict pattern."""
    targets, servers = health_targets()
    ping = []
    for host, label in targets:
        try:
            r = subprocess.run(["ping", "-c", "5", "-i", "0.2", "-q", host], capture_output=True, text=True, timeout=15)
            loss = re.search(r"([\d.]+)% packet loss", r.stdout)
            avg = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms", r.stdout)
            ping.append({"host": host, "label": label, "reachable": r.returncode == 0,
                         "loss": float(loss.group(1)) if loss else 100.0,
                         "avg_ms": float(avg.group(1)) if avg else None,
                         "jitter_ms": float(avg.group(2)) if avg else None})
        except Exception:
            ping.append({"host": host, "label": label, "reachable": False, "loss": 100.0, "avg_ms": None})
    dns = []
    name = str(cfg["health"]["dns_test_name"] or "example.com")
    name = name if _HOST_RE.match(name) else "example.com"
    have_dig = bool(shutil.which("dig"))
    for server, label in servers:
        t0 = time.time()
        try:
            if have_dig:
                cmd = ["dig", "+time=2", "+tries=1", name] + ([f"@{server}"] if server else [])
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
                qt = re.search(r"Query time: (\d+) msec", r.stdout)
                dns.append({"server": server or "system", "label": label,
                            "success": "ANSWER SECTION" in r.stdout,
                            "ms": int(qt.group(1)) if qt else round((time.time() - t0) * 1000)})
            elif server is None:   # no dig: the system resolver can still be timed
                import socket
                socket.getaddrinfo(name, 80)
                dns.append({"server": "system", "label": label, "success": True, "ms": round((time.time() - t0) * 1000)})
        except Exception:
            dns.append({"server": server or "system", "label": label, "success": False, "ms": None})
    ts = datetime.now(timezone.utc).isoformat()
    with db() as c:
        c.executemany("INSERT INTO health_samples VALUES (?,?,?,?,?,?)",
                      [(ts, p["host"], "ping", int(p["reachable"]), p["avg_ms"], p["loss"]) for p in ping] +
                      [(ts, d["server"], "dns", int(d["success"]), d["ms"], None) for d in dns])
        c.execute("DELETE FROM health_samples WHERE ts < ?", ((datetime.now(timezone.utc) - timedelta(days=30)).isoformat(),))
    _health_latest.update({"ping": ping, "dns": dns, "timestamp": ts})


def health_loop():
    n = 0
    while True:
        try:
            if DEMO:
                demo.health_tick(DB_PATH, _health_latest)
            else:
                run_health()
        except Exception as e:  # keep collector alive
            app.logger.warning("health probe failed: %s", type(e).__name__)
        if n % 5 == 0:
            record_posture()
        n += 1
        time.sleep(max(15, int(cfg["health"]["interval_seconds"])))


def posture_loop():
    """Health probes are off: still record the posture trend."""
    while True:
        record_posture()
        time.sleep(300)


def identity_loop():
    script = BASE.parent / "scripts" / "identity_harvest.py"
    while True:
        try:
            subprocess.run([sys.executable, str(script)], capture_output=True, timeout=180)
        except Exception as e:
            app.logger.warning("identity harvest failed: %s", type(e).__name__)
        time.sleep(600)


def discovery_loop():
    script = BASE.parent / "scripts" / "discover.py"
    every = max(5, int(cfg["discovery"]["interval_minutes"])) * 60
    while True:
        try:
            with open(DATA_DIR / "discover.log", "a") as log:
                subprocess.run([sys.executable, str(script)], stdout=log, stderr=subprocess.STDOUT, timeout=900)
        except Exception as e:
            app.logger.warning("discovery failed: %s", type(e).__name__)
        time.sleep(every)


watcher = presence.Watcher(cfg["network"]["baseline_until"])
_started = {"v": False}


def start_background():
    """Start the collectors the config enables. Called once by the runner; never at import."""
    if _started["v"]:
        return
    _started["v"] = True

    def bg(fn, name):
        threading.Thread(target=fn, daemon=True, name=name).start()

    if DEMO:
        demo.start(DATA_DIR)
        traffic_monitor.start()             # DemoTrafficMonitor: synthetic numbers only
        bg(health_loop, "demo-health")
        return
    if cfg["local_sensor"]["enabled"]:
        traffic_monitor.start()
        if cfg["local_sensor"]["connections"]:
            bg(connections.loop, "connections")
    bg(health_loop if cfg["health"]["enabled"] else posture_loop, "health")
    if cfg["discovery"]["enabled"]:
        bg(discovery_loop, "discovery")
        if cfg["discovery"]["identity"]:
            bg(identity_loop, "identity")
    if cfg["presence"]["enabled"]:
        bg(watcher.loop, "presence")
    if cfg["opnsense"]["enabled"]:
        if cfg["opnsense"]["inventory"]:
            inventory.start()
        if cfg["opnsense"]["live_traffic"]:
            home_traffic.start()
    if cfg["automation"]["enabled"]:
        bg(telemetry.expire_loop, "action-expiry")


# ---------------------------------------------------------------- process traffic (this machine)
_proc = {"ts": 0, "rows": [], "note": None}


def process_traffic():
    """Per-application throughput. Uses macOS `nettop`; other systems have no unprivileged equivalent."""
    if DEMO:
        return demo.processes()
    if not (cfg["local_sensor"]["enabled"] and cfg["local_sensor"]["process_traffic"]):
        _proc["note"] = "Per-app traffic is off (local_sensor.process_traffic)."
        return []
    if not shutil.which("nettop"):
        _proc["note"] = "Per-app traffic needs the macOS nettop tool, which this system does not have."
        return []
    if time.time() - _proc["ts"] < 4:
        return _proc["rows"]
    try:
        out = subprocess.run(["nettop", "-P", "-L", "2", "-s", "2", "-d", "-x", "-J", "bytes_in,bytes_out"],
                             capture_output=True, text=True, timeout=10).stdout
        blocks = out.split(",bytes_in,bytes_out,")
        agg = {}
        for line in blocks[-1].strip().splitlines():
            parts = line.strip().strip(",").split(",")
            if len(parts) < 3:
                continue
            name = parts[0].rsplit(".", 1)[0]
            a = agg.setdefault(name, {"process": name, "in_bps": 0.0, "out_bps": 0.0, "instances": 0})
            a["in_bps"] += int(parts[1] or 0) * 8 / 2
            a["out_bps"] += int(parts[2] or 0) * 8 / 2
            a["instances"] += 1
        rows = [r for r in agg.values() if r["in_bps"] + r["out_bps"] > 0]
        rows.sort(key=lambda r: -(r["in_bps"] + r["out_bps"]))
        _proc.update(ts=time.time(), rows=rows[:12], note=None)
    except Exception as e:
        app.logger.warning("nettop failed: %s", type(e).__name__)
    return _proc["rows"]


# ---------------------------------------------------------------- port scans (discovery.port_scan opt-in)
_scan_jobs = {}


def scan_job(ip):
    _scan_jobs[ip] = {"state": "running", "started": time.time()}
    try:
        ip = str(ipaddress.ip_address(ip))   # validated again here: only a literal address reaches nmap
        r = subprocess.run(["nmap", "-sT", "-sV", "--version-light", "-T4", "--top-ports", "200", "-Pn", "-oX", "-", ip],
                           capture_output=True, text=True, timeout=300)
        ports = intel.parse_nmap_xml(r.stdout)
        with db() as c:
            c.execute("INSERT INTO scans VALUES (?,?,?,?)",
                      (ip, datetime.now(timezone.utc).isoformat(), json.dumps(ports), f"{len(ports)} open"))
        _scan_jobs[ip] = {"state": "done", "ports": len(ports)}
    except Exception as e:
        _scan_jobs[ip] = {"state": "error", "error": type(e).__name__}


# ---------------------------------------------------------------- security
# CSP, Permissions-Policy, COOP, HSTS and the optional Cloudflare Access JWT gate live in security.py.
security.install(app, cfg)

CSRF_MSG = "Your session's security token is missing or out of date. Reload the page and try again."


def _session_ok():
    return bool(session.get("authenticated")) and time.time() <= session.get("expires", 0)


def csrf_valid():
    """Per-session token, sent by the page as the X-CSRF-Token header (or a `csrf` form field)."""
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf")
    return security.csrf_ok(session, sent)


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not _session_ok():
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "auth"}), 401
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper


@app.before_request
def _csrf_everywhere():
    """No state-changing request gets through without the session's CSRF token, on every route, even one
    that forgets @login_required. /login checks its own form token inside the view."""
    if request.method in ("GET", "HEAD", "OPTIONS") or request.endpoint in ("login", "static"):
        return None
    if not csrf_valid():
        if request.path.startswith("/api/"):
            return jsonify({"error": CSRF_MSG}), 403
        abort(403)
    return None


def _error_page(code, title, text):
    return render_template("error.html", code=code, title=title, text=text), code


@app.errorhandler(400)
def _bad_request(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "That request was not understood."}), 400
    return _error_page(400, "Bad request", "That request was not understood.")


@app.errorhandler(403)
def _forbidden(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "forbidden"}), 403
    return _error_page(403, "Not allowed", "That request was refused. Reload the page and try again.")


@app.errorhandler(404)
def _not_found(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "not found"}), 404
    return _error_page(404, "Page not found", "There is nothing at this address.")


@app.errorhandler(429)
def _too_many(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Too many requests. Wait a minute and try again."}), 429
    return _error_page(429, "Too many attempts", "Wait a minute, then try again.")


@app.errorhandler(500)
def _server_error(_e):
    # Never show a traceback or raw error to the browser; details go to the server log only.
    if request.path.startswith("/api/"):
        return jsonify({"error": "Something went wrong on the server. Check the dashboard log."}), 500
    return _error_page(500, "Something went wrong", "The dashboard hit an error. Details are in its log, not shown here.")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: str(cfg["auth"]["login_rate_limit"]), methods=["POST"])
def login():
    error = None
    if request.method == "POST":
        if not security.csrf_ok(session, request.form.get("csrf")):
            app.logger.warning("login: missing/invalid CSRF token")
            error = "Session expired - please try again"
        elif bcrypt.checkpw(request.form.get("password", "").encode()[:72], _auth["password_hash"].encode()):
            session.clear()
            session.permanent = True
            session.update(authenticated=True, expires=time.time() + SESSION_HOURS * 3600)
            security.csrf_token(session)
            nxt = request.args.get("next") or ""
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith(("//", "/\\")) else url_for("overview"))
        else:
            app.logger.warning("login: wrong password")
            error = "Invalid credentials"
    return (render_template("login.html", error=error, csrf=security.csrf_token(session), demo=DEMO,
                            cf_access=bool(cfg["auth"]["cloudflare_access"]["enabled"])),
            400 if error and error.startswith("Session") else 401 if error else 200)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- pages
PAGES = [
    ("overview", "/", "Overview", "layout-dashboard"),
    ("network", "/network", "Network Map", "waypoints"),
    ("devices", "/devices", "Devices", "monitor"),
    ("people", "/people", "People & Places", "users"),
    ("presence", "/presence", "Who's Home", "house"),
    ("threats", "/threats", "Threats", "shield-alert"),
    ("perimeter", "/perimeter", "Perimeter", "brick-wall"),
    ("inside", "/inside", "Inside the house", "scan-eye"),
    ("automation", "/automation", "Automation", "zap"),
    ("connections", "/connections", "Connections", "globe"),
    ("dns", "/dns", "DNS Intelligence", "search-code"),
    ("traffic", "/traffic", "Traffic", "activity"),
    ("health", "/health", "Health", "heart-pulse"),
    ("forensics", "/forensics", "Forensics", "file-search"),
    ("integrations", "/integrations", "Integrations", "plug"),
]
LOCKED = []

on = config.enabled   # True for everything in demo mode


def have_inventory():
    """Is anything filling the device list?"""
    return on("discovery") or (on("opnsense") and bool(cfg["opnsense"]["inventory"]))


def _empty(title, shows, turn_on, extra=""):
    return {"title": title, "shows": shows, "turn_on": turn_on, "extra": extra}


INVENTORY_HELP = [("discovery", "finds devices with a ping sweep of your subnet"),
                  ("opnsense", "reads the device list from an OPNsense firewall")]


def empty_state(name):
    """What a page shows when its data source is off: what it would show and which config section turns it
    on. Returns None when the page has something to work with."""
    if name in ("network", "devices", "device") and not have_inventory():
        return _empty("No device list yet",
                      "A live map of your network: gateway, access points and every device, grouped by type."
                      if name == "network" else
                      "Every device on your network: name, type, manufacturer, risk and when it was first and last seen.",
                      INVENTORY_HELP)
    if name in ("people", "presence") and not on("presence"):
        return _empty("Presence is off",
                      "Which devices belong to whom and who is home, from when phones and laptops join and leave the network."
                      if name == "people" else
                      "A timeline of when each personal device was on the network, and who is home right now.",
                      [("presence", "also needs discovery or opnsense for the device list")],
                      "This follows people's devices. Only turn it on for your own household, and tell them.")
    if name == "perimeter" and not on("opnsense"):
        return _empty("No firewall connected",
                      "Your firewall's health, its security engines (intrusion detection, DNS filtering) and what they blocked today.",
                      [("opnsense", "an OPNsense firewall with an API key")])
    if name == "inside" and not on("zeek"):
        return _empty("The mirror-port sensor is off",
                      "Device-to-device traffic inside your home that never crosses the firewall, plus TLS fingerprints per device.",
                      [("zeek", "needs Zeek and a switch mirror port")],
                      "This inspects household traffic metadata. Only use it on your own network, and tell the household.")
    if name == "automation" and not on("automation"):
        return _empty("Response actions are off",
                      "A queue of proposed blocks and quarantines. Nothing changes on the firewall until you approve it here.",
                      [("automation", "and opnsense, to actually enforce an approved action")])
    if name == "dns" and not on("syslog"):
        return _empty("No DNS log yet",
                      "Which names your devices look up: top domains, trackers, blocked and newly seen domains.",
                      [("syslog", "your firewall sends its DNS query log to this machine")])
    if name == "health" and not on("health"):
        return _empty("Health probes are off",
                      "Ping and DNS response times to your gateway and the internet, with a 30-day history.",
                      [("health", "pings your gateway and two public DNS servers once a minute")])
    if name == "forensics" and not on("packet_capture"):
        return _empty("Packet capture is off",
                      "Saved packet captures you can open in Wireshark, and a button to record 60 seconds.",
                      [("packet_capture", "needs tcpdump and capture permission")],
                      "Packet capture records household traffic. Only use it on your own network, and tell the household.")
    local = cfg["local_sensor"]["enabled"]
    if name == "connections" and not on("zeek") and not (local and cfg["local_sensor"]["connections"]):
        return _empty("No connection data yet",
                      "Where on the internet your devices are talking to, on a globe, with the network and country of each endpoint.",
                      [("local_sensor", "this computer's own connections"),
                       ("zeek", "every device in the house; needs Zeek and a switch mirror port")])
    if name == "traffic" and not local and not (on("opnsense") and cfg["opnsense"]["live_traffic"]):
        return _empty("No traffic data yet",
                      "Live download and upload speed, the busiest apps or devices, and traffic history.",
                      [("local_sensor", "this computer's own traffic"),
                       ("opnsense", "the whole home, read from an OPNsense firewall")])
    return None


def page_notes(name):
    """Short hints (plain text + the config section) for pages that work but would show more."""
    notes = []
    if DEMO:
        return notes
    if name == "overview":
        if not have_inventory():
            notes.append(("No devices are listed yet. To fill the device list, turn on", "discovery", "(or opnsense)."))
        if not on("health"):
            notes.append(("Health probes are off, so latency is empty. Turn on", "health", ""))
        if not cfg["local_sensor"]["enabled"]:
            notes.append(("The local sensor is off, so throughput is empty. Turn on", "local_sensor", ""))
    if name == "connections":
        if not on("zeek"):
            notes.append(("Showing this machine's own connections. The whole-home view needs", "zeek", ""))
        if not on("threat_intel"):
            notes.append(("Countries, networks and threat matches need", "threat_intel",
                          "Without it endpoints are listed but not placed on the globe."))
    if name == "traffic" and not (on("opnsense") and cfg["opnsense"]["live_traffic"]):
        notes.append(("Showing this machine's own traffic. The whole-home view needs", "opnsense", "and history needs netflow."))
    if name == "threats" and not any(on(s) for s in ("syslog", "zeek", "threat_intel", "presence")):
        notes.append(("Findings come from the device list and health probes only. For intrusion alerts, known-bad "
                      "contacts and new-device alerts turn on", "syslog", ", threat_intel and presence."))
    if name == "people" and not cfg["presence"]["people"]:
        notes.append(("No household members are listed. Add names under", "presence.people", ""))
    return notes


def sensor_ip():
    """This machine's address on the home network (for the map's "sensor" marker). Read locally."""
    if DEMO:
        return "192.168.1.10"
    return next((i for i in sorted(config.local_ips()) if config.in_lan(i)), "")


def page(name, **ctx):
    net = cfg["network"]
    features = {k: on(k) for k, _n, _a, _b in config.INTEGRATIONS}
    port_scan = bool(cfg["discovery"]["port_scan"]) and not DEMO
    tiles = bool(cfg["map_tiles"]["enabled"]) and not DEMO
    return render_template(
        f"{name}.html", page=name, pages=PAGES, locked=LOCKED, demo=DEMO, version=__version__,
        csrf=security.csrf_token(session), empty=empty_state(name), notes=page_notes(name),
        net_label=f"{net['label']} · {', '.join(str(s) for s in net['subnets'])}",
        sensor_label=(f"this machine · {traffic_monitor.interface or 'auto'}"
                      if DEMO or cfg["local_sensor"]["enabled"] else "local sensor off"),
        map_tiles=tiles, features=features, port_scan=port_scan,
        client={"demo": DEMO, "gateway": config.gateway(), "sensor_ip": sensor_ip(), "features": features,
                "port_scan": port_scan, "map_tiles": tiles,
                "local_sensor": bool(DEMO or cfg["local_sensor"]["enabled"])},
        **ctx)


@app.route("/")
@login_required
def overview():
    return page("overview")


@app.route("/network")
@login_required
def network():
    return page("network")


@app.route("/devices")
@login_required
def devices():
    return page("devices")


@app.route("/devices/<ip>")
@login_required
def device_detail(ip):
    if not intel.valid_lan_ip(ip):
        abort(404)
    return page("device", ip=str(ipaddress.ip_address(ip)), active_nav="devices")


@app.route("/people")
@login_required
def people():
    return page("people")


@app.route("/presence")
@login_required
def presence_page():
    return page("presence")


@app.route("/threats")
@login_required
def threats():
    return page("threats")


@app.route("/dns")
@login_required
def dns_page():
    return page("dns")


@app.route("/automation")
@login_required
def automation_page():
    return page("automation")


@app.route("/connections")
@login_required
def connections_page():
    return page("connections")


@app.route("/traffic")
@login_required
def traffic():
    return page("traffic")


@app.route("/health")
@login_required
def health():
    return page("health")


@app.route("/integrations")
@login_required
def integrations():
    return page("integrations")


@app.route("/perimeter")
@login_required
def perimeter_page():
    return page("perimeter")


@app.route("/inside")
@login_required
def inside_page():
    return page("inside")


@app.route("/forensics")
@login_required
def forensics():
    return page("forensics")


# ---------------------------------------------------------------- helpers for routes
def _hours(default, most):
    """?hours= as a bounded int; junk input falls back to the default instead of raising."""
    try:
        return max(1, min(int(request.args.get("hours", default)), most))
    except (TypeError, ValueError):
        return default


def _body():
    b = request.get_json(silent=True)
    return b if isinstance(b, dict) else {}


def _off(section, what):
    return jsonify({"error": f"{what} is off. Turn on '{section}' in sentinel.config.yaml to use it."}), 409


def _demo_refuse(what):
    return jsonify({"error": f"Demo mode: {what} is switched off. Nothing on your network is touched."}), 409


def _mac_names(devs):
    return {d["mac"].lower(): d["name"] for d in devs if d.get("mac")}


def _names():
    return {d["ip"]: d["name"] for d in load_devices()}


# ---------------------------------------------------------------- APIs
@app.route("/api/perimeter")
@login_required
def api_perimeter():
    import perimeter
    return jsonify(perimeter.snapshot(force=request.args.get("refresh") == "1"))


@app.route("/api/inside")
@login_required
def api_inside():
    import inside
    devs = load_devices()
    return jsonify(inside.snapshot(_hours(24, 24 * 7), {d["ip"]: d["name"] for d in devs}, _mac_names(devs)))


@app.route("/api/devices/<ip>/inside")
@login_required
def api_device_inside(ip):
    import inside
    if not intel.valid_lan_ip(ip):
        abort(404)
    return jsonify(inside.device(ip, _hours(24, 24 * 7), _names()))


@app.route("/api/inside/extract", methods=["POST"])
@login_required
@limiter.limit("6 per minute")
def api_inside_extract():
    """Carve one device's packets out of the rolling capture buffer into <data>/captures/ (listed on Forensics)."""
    if DEMO:
        return _demo_refuse("packet extraction")
    if not on("packet_capture"):
        return _off("packet_capture", "Packet capture")
    body = _body()
    try:
        ip = str(ipaddress.ip_address(str(body.get("ip", ""))))
        minutes = max(1.0, min(float(body.get("minutes", 15)), 24 * 60))
        until = float(body.get("until") or time.time())
    except (TypeError, ValueError):
        return jsonify({"error": "bad request"}), 400
    sys.path.insert(0, str(BASE.parent / "scripts"))
    import pcap_ring
    path, err = pcap_ring.extract(ip, until - minutes * 60, until)
    if not path:
        return jsonify({"error": err}), 404
    return jsonify({"file": Path(path).name, "size": Path(path).stat().st_size})


@app.route("/api/overview")
@login_required
def api_overview():
    devs = load_devices()
    fnds = all_findings(devs)
    active = [d for d in devs if d["status"] == "active"]
    types = {}
    for d in active:
        types[d["type_label"]] = types.get(d["type_label"], 0) + 1
    ping = {p["host"]: p for p in _health_latest.get("ping", [])}
    inet = _resolve_target(cfg["health"]["internet_target"])
    return jsonify({
        "posture": intel.posture_score(devs, fnds),
        "devices": {"active": len(active), "total": len(devs), "by_type": types,
                    "high_risk": sum(1 for d in active if d["risk_level"] == "high"),
                    "unidentified": sum(1 for d in active if d["type"] == "unknown")},
        "findings": {"open": len([f for f in fnds if f["severity"] != "info"]),
                     "by_severity": {s: sum(1 for f in fnds if f["severity"] == s) for s in ("critical", "high", "medium", "low", "info")},
                     "top": fnds[:5]},
        "health": {"gateway_ms": (ping.get(config.gateway()) or {}).get("avg_ms"),
                   "internet_ms": (ping.get(inet) or {}).get("avg_ms"),
                   "loss": max([p.get("loss") or 0 for p in ping.values()] or [0]),
                   "dns_ok": all(d["success"] for d in _health_latest.get("dns", [])) if _health_latest else None,
                   "ts": _health_latest.get("timestamp")},
        "recent": sorted(active, key=lambda d: d.get("first_seen") or "", reverse=True)[:5],
        "sensor": {"interface": traffic_monitor.interface, "coverage": "this machine"},
    })


@app.route("/api/devices")
@login_required
def api_devices():
    devs = load_devices()
    return jsonify({"devices": devs, "count": len(devs), "active": sum(1 for d in devs if d["status"] == "active"),
                    "protected": sorted(config.protected_ips())})


@app.route("/api/devices/<ip>")
@login_required
def api_device(ip):
    if not intel.valid_lan_ip(ip):
        abort(404)
    d = next((x for x in load_devices() if x["ip"] == ip), None)
    if not d:
        abort(404)
    with db() as c:
        d["scan_history"] = [dict(r) for r in c.execute("SELECT ts, raw_summary FROM scans WHERE ip=? ORDER BY ts DESC LIMIT 10", (ip,))]
    d["scan_job"] = _scan_jobs.get(ip)
    d["protected"] = ip in config.protected_ips()
    return jsonify(d)


@app.route("/api/devices/<ip>/scan", methods=["POST"])
@login_required
@limiter.limit("6 per minute")
def api_scan(ip):
    if not intel.valid_lan_ip(ip):
        abort(404)
    if DEMO:
        return _demo_refuse("port scanning")
    if not cfg["discovery"]["port_scan"]:
        return jsonify({"error": "Port scans are off. Set discovery.port_scan to true in sentinel.config.yaml to allow them."}), 409
    if not shutil.which("nmap"):
        return jsonify({"error": "Port scans need nmap, which is not installed on this machine."}), 409
    if (_scan_jobs.get(ip) or {}).get("state") == "running":
        return jsonify({"state": "running"})
    threading.Thread(target=scan_job, args=(ip,), daemon=True).start()
    return jsonify({"state": "started"})


@app.route("/api/devices/<ip>/label", methods=["POST"])
@login_required
def api_label(ip):
    if not intel.valid_lan_ip(ip):
        abort(404)
    note = str(_body().get("notes", ""))[:200]
    with db() as c:
        c.execute("UPDATE devices SET notes=? WHERE ip=?", (note, ip))
    return jsonify({"ok": True})


@app.route("/api/people")
@login_required
def api_people():
    all_devs = load_devices()
    devs = [d for d in all_devs if d["status"] == "active"]
    household.remember_names(devs)
    own = household.ownership()
    roster = household.people()
    people = {p["name"]: [] for p in roster}
    rooms, ecos = {}, {}
    # Owned devices stay on their person's card while asleep/away (last 30 days), shown as offline.
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    for d in all_devs:
        if d["status"] != "active" and (d.get("mac") or "").lower() in own and (d.get("last_seen") or "") >= cutoff[:19]:
            d["owner"], d["owner_method"] = own[d["mac"].lower()]["person"], own[d["mac"].lower()]["method"]
            people.setdefault(d["owner"], []).append(d)
    for d in devs:
        idn = d.get("identity") or {}
        person, method = household.owner_of(d, own)
        d["owner"], d["owner_method"] = person, method
        if person:
            people.setdefault(person, []).append(d)
        if idn.get("room"):
            rooms.setdefault(idn["room"], []).append(d)
        for e in idn.get("ecosystems", []):
            ecos[e] = ecos.get(e, 0) + 1
    unassigned = [d for d in devs if (d["personal"] or d["type"] in ("watch", "tablet")) and not d.get("owner")]
    # co-presence suggestions for unowned personal devices (7 days of join/leave history)
    by_mac = {}
    for s_ in watcher.sessions(24 * 7):
        by_mac.setdefault(s_["mac"], []).append(s_)
    owned = {d["mac"]: d["owner"] for d in devs if d.get("owner") and d.get("mac") and d["personal"]}
    sugg = household.suggestions(by_mac, owned, [d["mac"] for d in unassigned if d.get("mac")])
    for d in unassigned:
        d["suggest"] = sugg.get(d.get("mac"))
    return jsonify({"roster": roster, "people": people, "rooms": rooms, "ecosystems": ecos, "unassigned_personal": unassigned,
                    "named": sum(1 for d in devs if (d.get("identity") or {}).get("name")), "total": len(devs),
                    "inventory": demo.inventory_status() if DEMO else inventory.status()})


_MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


@app.route("/api/people/assign", methods=["POST"])
@login_required
def api_people_assign():
    if not on("presence"):
        return _off("presence", "Presence")
    j = _body()
    mac, person = str(j.get("mac") or "").lower(), j.get("person") or None
    if not _MAC_RE.fullmatch(mac):
        abort(400)
    if person and person not in {p["name"] for p in household.people()}:
        abort(400)
    household.assign(mac, person, j.get("method") if j.get("method") in ("assigned", "claim", "suggested") else "assigned")
    return jsonify({"ok": True})


@app.route("/api/people/claim", methods=["POST"])
@login_required
@limiter.limit("6 per minute")
def api_people_claim():
    if DEMO:
        return _demo_refuse("the Wi-Fi off/on device claim")
    if not on("presence"):
        return _off("presence", "Presence")
    person = _body().get("person")
    if person not in {p["name"] for p in household.people()}:
        abort(400)
    live = [d["mac"] for d in load_devices() if d["status"] == "active" and d.get("mac")]
    return jsonify({"id": household.claim_start(person, live), "window": household.CLAIM_WINDOW})


@app.route("/api/people/claim/<int:cid>")
@login_required
def api_people_claim_check(cid):
    ev = [(r["ts"], r["mac"], r["event"]) for r in telemetry._q("SELECT ts, mac, event FROM dhcp_leases WHERE ts > ? ORDER BY ts",
                                                            (time.time() - household.CLAIM_WINDOW - 30,))]
    res = household.claim_check(cid, ev)
    if res.get("status") == "matched":
        devs = {d.get("mac"): d for d in load_devices()}
        res["devices"] = [{"mac": m["mac"], "name": (devs.get(m["mac"]) or {}).get("name") or m["mac"], "how": m.get("how"),
                           "ip": (devs.get(m["mac"]) or {}).get("ip"), "type": (devs.get(m["mac"]) or {}).get("type_label")}
                          for m in res["result"]]
    return jsonify(res)


def all_findings(devs=None):
    devs = devs if devs is not None else load_devices()
    f = intel.findings(devs, _health_latest or None, sustained_failures())
    f += telemetry.telemetry_findings({d["ip"]: d["name"] for d in devs})
    names = {d.get("mac"): d["name"] for d in devs if d.get("mac")}
    if on("presence"):
        for e in watcher.integrity(days=7):
            if e["acked"]:
                continue
            ent = e["entity"]
            f.append({"id": f"int-{e['id']}", "severity": e["severity"], "category": "Integrity" if e["kind"] != "new_device" else "Asset",
                      "title": {"gateway_mac_change": "Gateway identity changed", "mac_multi_ip": "One device claiming many addresses",
                                "new_device": f"New device joined: {names.get(ent, ent)}"}.get(e["kind"], e["kind"]),
                      "entity": ent, "detail": e["detail"], "since": e["ts"],
                      "action": "Check your router's client list. If you don't recognise it, block it on the router or firewall."})
    f += firewall_watch_findings()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    f.sort(key=lambda x: order[x["severity"]])
    return f


def firewall_watch_findings():
    """What scripts/fw_watch.py last reported (firewall_watch integration). A stale file is ignored."""
    if not on("firewall_watch"):
        return []
    try:
        st = json.loads((DATA_DIR / "fw_watch.json").read_text())
        if time.time() - float(st.get("ts") or 0) > 600 or st.get("level") in (None, "ok"):
            return []
        problems = [str(p)[:200] for p in (st.get("problems") or [])][:5]
    except (OSError, ValueError, TypeError):
        return []
    return [{"id": "fw-watch", "severity": "high" if st.get("level") == "down" else "medium", "category": "Availability",
             "title": "Firewall needs attention", "entity": "firewall",
             "detail": "; ".join(problems) or "The firewall check reported a problem.",
             "since": datetime.fromtimestamp(float(st["ts"]), tz=timezone.utc).isoformat(),
             "action": "Check the firewall and its cables, then the Perimeter page."}]


@app.route("/api/findings")
@login_required
def api_findings():
    return jsonify({"findings": all_findings()})


@app.route("/api/posture/history")
@login_required
def api_posture_history():
    try:
        days = max(1, min(int(request.args.get("days", 7)), 90))
    except (TypeError, ValueError):
        days = 7
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT ts, score, grade, penalty, findings FROM posture_history "
                                           "WHERE ts >= ? ORDER BY ts", (since,))]
    # Change log: only points where the score moved, with what appeared/cleared.
    changes, prev = [], None
    for r in rows:
        cur = {t: p for t, p in json.loads(r.pop("findings") or "[]")}
        if prev is not None and r["score"] != prev[0]:
            changes.append({"ts": r["ts"], "from": prev[0], "to": r["score"],
                            "added": [t for t in cur if t not in prev[1]],
                            "cleared": [t for t in prev[1] if t not in cur]})
        prev = (r["score"], cur)
    return jsonify({"points": rows, "changes": changes[-20:][::-1], "sustain_min": intel.SUSTAIN_MIN})


def _person_of(d):
    return household.owner_of(d)[0]


@app.route("/tiles/dark/<int:z>/<int:x>/<int:y>.jpg")
@login_required
@limiter.limit("3000 per minute")
def dark_tile(z, x, y):
    if DEMO or not cfg["map_tiles"]["enabled"]:
        abort(404)
    import maptiles
    try:
        data = maptiles.tile(z, x, y)
    except ValueError:
        abort(404)
    except Exception as e:
        app.logger.warning("dark tile %s/%s/%s: %s", z, x, y, type(e).__name__)
        abort(502)
    resp = app.response_class(data, mimetype="image/jpeg")
    resp.headers["Cache-Control"] = "private, max-age=604800"
    return resp


@app.route("/api/connections")
@login_required
def api_connections():
    scope = request.args.get("scope", "home")
    hours = _hours(24, 24 * 7)
    if DEMO:
        if scope == "mac":
            return jsonify(demo.connections_mac())
        devs = load_devices()
        return jsonify(connections.home_snapshot(hours, {d["ip"]: d["name"] for d in devs}, _mac_names(devs)))
    if connections.ti is None:
        connections.reload_intel()
    if scope == "mac" or not on("zeek"):
        out = connections.snapshot()
        out["local_only"] = not on("zeek")
        return jsonify(out)
    devs = load_devices()
    return jsonify(connections.home_snapshot(hours, {d["ip"]: d["name"] for d in devs}, _mac_names(devs)))


def _ingest_status():
    p = DATA_DIR / "ingest_status.json"
    try:
        st = json.loads(p.read_text())
        st["_age"] = time.time() - p.stat().st_mtime
        return st
    except Exception:
        return None


ICONS = {"health": "heart-pulse", "local_sensor": "activity", "discovery": "radar", "presence": "house",
         "opnsense": "brick-wall", "syslog": "inbox", "netflow": "waypoints", "zeek": "scan-eye",
         "packet_capture": "hard-drive", "threat_intel": "shield-alert", "map_tiles": "map",
         "automation": "zap", "firewall_watch": "eye", "firewall_backup": "save"}
GROUPS = {"health": "This machine", "local_sensor": "This machine", "discovery": "Your network", "presence": "Your network",
          "opnsense": "Firewall", "syslog": "Firewall", "netflow": "Firewall", "firewall_watch": "Firewall",
          "firewall_backup": "Firewall", "zeek": "Mirror port", "packet_capture": "Mirror port",
          "threat_intel": "Lookups", "map_tiles": "Lookups", "automation": "Response"}


def _integration_live(section, st, alive):
    """(state, detail) for an integration that is switched on: 'live', or 'pending' with the one thing missing."""
    src = (st or {}).get("sources") or {}

    def feed(*keys):
        n = 0
        for k in keys:
            c = (src.get(k) or {}).get("counters") or {}
            n += c.get("parsed") or c.get("rows") or c.get("records") or 0
        return n if alive else 0

    if section == "health":
        return ("live", "ICMP + DNS every %s s" % cfg["health"]["interval_seconds"]) if _health_latest else ("pending", "waiting for the first probe")
    if section == "local_sensor":
        return "live", f"{traffic_monitor.interface or 'interface'} throughput" + (", connections" if cfg["local_sensor"]["connections"] else "")
    if section == "discovery":
        if not shutil.which("nmap"):
            return "pending", "install nmap, then restart"
        with db() as c:
            n = c.execute("SELECT count(*) FROM devices").fetchone()[0]
        return ("live", f"{n} devices found") if n else ("pending", "the first sweep has not finished yet")
    if section == "presence":
        return ("live", "ARP every 30 s · gateway MAC watch") if have_inventory() else ("pending", "also turn on discovery or opnsense")
    if section in ("opnsense", "firewall_watch", "firewall_backup", "automation"):
        if section == "automation" and not cfg["opnsense"]["enabled"]:
            return "warn", "approvals are dry runs until opnsense is on"
        if not cfg["opnsense"]["enabled"]:
            return "pending", "also turn on opnsense"
        from ingest import opnsense as onx
        cli = onx.OPNsense()
        if not cli.configured:
            return "pending", cli.why_not()
        if section == "opnsense":
            inv = inventory.status()
            if inv.get("ok") is False:
                return "warn", "the firewall is not answering (%s)" % str(inv.get("error") or "")[:120]
            return "live", cli.base_url + (" · certificate pinned" if cli.fingerprint else "")
        return "live", "configured"
    if section == "syslog":
        n = feed("filterlog", "unbound", "suricata", "dhcp", "switch")
        return ("live", f"{n:,} log lines parsed") if n else ("pending", "listening on port %s: point your firewall's remote logging at this machine" % cfg["syslog"]["port"])
    if section == "netflow":
        n = feed("netflow")
        if not shutil.which(str(cfg["netflow"]["goflow2_path"])):
            return "pending", "the goflow2 program was not found (README: NetFlow)"
        return ("live", f"{n:,} flow records") if n else ("pending", "waiting for the firewall's NetFlow export")
    if section in ("zeek", "packet_capture"):
        import inside
        sen = inside.sensor()
        if section == "zeek":
            return ("live", f"{sen['iface']} · Zeek running") if sen["zeek"]["running"] else ("pending", "Zeek is not writing logs yet (installed? allowed to capture?)")
        ring = sen["ring"]
        return ("live", f"{ring['files']} files · {ring['bytes'] / 1e9:.2f} GB") if ring["running"] else ("pending", "the capture is not running yet (tcpdump installed? capture permission?)")
    if section == "threat_intel":
        try:
            from ingest import intel as ti
            cnt = ti.summary().get("counts") or {}
            n = (cnt.get("ip_indicators") or 0) + (cnt.get("cidr_ranges") or 0) + (cnt.get("domain_indicators") or 0)
        except Exception:
            n = 0
        return ("live", f"{n:,} indicators loaded") if n else ("pending", "the first download has not finished yet")
    if section == "map_tiles":
        return "live", "dark map tiles fetched on demand and cached"
    return "live", ""


@app.route("/api/integrations")
@login_required
def api_integrations():
    st = _ingest_status() or {}
    alive = st.get("_age", 1e9) < 30
    items = []
    for section, name, adds, needs in config.INTEGRATIONS:
        it = {"id": section, "group": GROUPS[section], "name": name, "icon": ICONS[section], "adds": adds,
              "needs": needs, "section": section, "sensitive": section in config.SENSITIVE}
        if DEMO:
            it.update(state="demo", detail=adds, hint="Demo data. Nothing is connected.")
        elif not cfg[section]["enabled"]:
            it.update(state="off", detail=adds,
                      hint=f"To turn on: set {section}.enabled to true in sentinel.config.yaml. Needs: {needs}")
        else:
            try:
                state, detail = _integration_live(section, st, alive)
            except Exception as e:
                state, detail = "warn", "status check failed (%s)" % type(e).__name__
            it.update(state=state, detail=adds if state != "live" else (detail or adds),
                      hint=f"Still needed: {detail}" if state in ("pending", "warn") and detail else "")
        items.append(it)
    return jsonify({"items": items, "ingest_alive": alive, "demo": DEMO})


@app.route("/api/dns")
@login_required
def api_dns():
    out = telemetry.dns_summary(_hours(24, 24 * 14), _names())
    out["available"] = telemetry.available()
    return jsonify(out)


@app.route("/api/devices/<ip>/traffic")
@login_required
def api_device_traffic(ip):
    if not intel.valid_lan_ip(ip):
        abort(404)
    return jsonify(telemetry.device_traffic(ip, _hours(24, 24 * 14)))


@app.route("/api/actions")
@login_required
def api_actions():
    st = telemetry.actions_state()
    names = _names()
    for a_ in st["actions"]:
        a_["target_name"] = names.get(a_["target"])
    try:
        from ingest import opnsense
        st["enforcement_live"] = opnsense.OPNsense().configured
    except Exception:
        st["enforcement_live"] = False
    return jsonify(st)


@app.route("/api/actions/propose", methods=["POST"])
@login_required
@limiter.limit("20 per minute")
def api_propose():
    if not on("automation"):
        return _off("automation", "Response actions")
    b = _body()
    target = str(b.get("target", ""))[:255]
    kind = b.get("kind")
    if kind == "quarantine" and not intel.valid_lan_ip(target):
        return jsonify({"error": "quarantine target must be a device on your network"}), 400
    try:
        aid = telemetry.propose(kind, target, str(b.get("reason", "manual"))[:300], "owner", int(b.get("ttl_s", 3600)))
    except (ValueError, TypeError) as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"id": aid})


@app.route("/api/actions/<int:aid>/<verb>", methods=["POST"])
@login_required
@limiter.limit("30 per minute")
def api_action_verb(aid, verb):
    """Approve / reject / release. This is the only path that can change the firewall, and it only runs
    when the signed-in owner presses the button."""
    if not on("automation"):
        return _off("automation", "Response actions")
    try:
        if verb == "approve":
            return jsonify(telemetry.decide(aid, True))
        if verb == "reject":
            return jsonify(telemetry.decide(aid, False))
        if verb == "release":
            return jsonify(telemetry.release(aid))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    abort(404)


@app.route("/api/rules/<int:rid>", methods=["POST"])
@login_required
def api_rule(rid):
    if not on("automation"):
        return _off("automation", "Response actions")
    b = _body()
    try:
        telemetry.set_rule(rid, b.get("enabled"), b.get("mode"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True})


@app.route("/api/presence")
@login_required
def api_presence():
    hours = _hours(24, 24 * 14)
    devs = load_devices()
    by_mac = {d["mac"]: d for d in devs if d.get("mac")}
    state = watcher.state()
    sess = watcher.sessions(hours)
    rows = {}
    for s_ in sess:
        d = by_mac.get(s_["mac"])
        if not d or d.get("infrastructure"):
            continue
        rows.setdefault(s_["mac"], {"mac": s_["mac"], "ip": d["ip"], "name": d["name"], "type": d["type"], "icon": d["icon"],
                                     "type_label": d["type_label"], "personal": d["personal"], "person": _person_of(d),
                                     "online": bool((state.get(s_["mac"]) or {}).get("online")), "sessions": []})["sessions"].append(
            {"start": s_["start"], "end": s_["end"]})
    people = {}
    for r in rows.values():
        if r["person"]:
            p = people.setdefault(r["person"], {"person": r["person"], "devices": [], "home": False, "since": None})
            p["devices"].append(r["name"])
            if r["online"] and r["personal"]:
                p["home"] = True
                st = max((x["start"] for x in r["sessions"] if x["end"] is None), default=None)
                p["since"] = min(filter(None, [p["since"], st])) if p["since"] else st
    tracked = sorted(rows.values(), key=lambda r: (not r["personal"], not r["person"], r["name"]))
    return jsonify({"hours": hours, "people": list(people.values()), "devices": tracked,
                    "online_personal": sum(1 for r in rows.values() if r["online"] and r["personal"]),
                    "since_start": min((x["start"] for x in sess), default=None)})


@app.route("/api/health")
@login_required
def api_health():
    hours = _hours(24, 720)
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    with db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT ts, target, kind, ok, avg_ms, loss FROM health_samples WHERE ts >= ? ORDER BY ts", (since,))]
    series = {}
    for r in rows:
        series.setdefault(f"{r['kind']}:{r['target']}", []).append(r)
    inet = _resolve_target(cfg["health"]["internet_target"])
    up = [r["ok"] for r in rows if r["kind"] == "ping" and r["target"] == inet]
    targets, _dns = health_targets()
    return jsonify({"latest": _health_latest, "series": series, "internet_target": inet,
                    "labels": {h: l for h, l in targets},
                    "uptime_pct": round(100 * sum(up) / len(up), 2) if up else None, "samples": len(up)})


@app.route("/api/health/run", methods=["POST"])
@login_required
@limiter.limit("4 per minute")
def api_health_run():
    if DEMO:
        demo.health_tick(DB_PATH, _health_latest)
        return jsonify(_health_latest)
    if not on("health"):
        return _off("health", "Health probes")
    run_health()
    return jsonify(_health_latest)


@app.route("/api/traffic/processes")
@login_required
def api_processes():
    return jsonify({"rows": process_traffic(), "host": config.host_label(), "note": None if DEMO else _proc.get("note")})


@app.route("/api/traffic/home")
@login_required
def api_traffic_home():
    """Whole-home traffic: live WAN rate series + per-device live rates (firewall) + NetFlow history."""
    hours = _hours(6, 24 * 7)
    devs = load_devices()
    names, macs = {d["ip"]: d["name"] for d in devs}, _mac_names(devs)
    home_traffic.set_inventory(devs)
    hist = home_traffic.history_minutes(hours, names, macs)
    if DEMO:
        return jsonify({"live": demo.home_live(), "devices_live": demo.home_devices_live(names), "history": hist,
                        "status": {"error": None, "iface": "demo0", "points": 300, "top_error": None, "top_age_s": 4.0}})
    if not (on("opnsense") and cfg["opnsense"]["live_traffic"]):
        return jsonify({"live": [], "devices_live": {"ts": 0, "age_s": None, "error": None, "rows": []}, "history": hist,
                        "status": {"error": "Whole-home traffic needs the opnsense integration (opnsense.enabled).",
                                   "iface": None, "points": 0, "top_error": None, "top_age_s": None, "off": True}})
    return jsonify({"live": home_traffic.history(), "devices_live": home_traffic.devices_live(names, macs),
                    "history": hist, "status": home_traffic.status()})


@app.route("/api/traffic/home/latest")
@login_required
def api_traffic_home_latest():
    if DEMO:
        return jsonify({"point": demo.home_live()[-1], "status": {"error": None}})
    return jsonify({"point": home_traffic.latest(), "status": home_traffic.status()})


@app.route("/api/traffic/history")
@login_required
def api_traffic_history():
    return jsonify({"interface": traffic_monitor.interface, "points": [
        {"t": s.timestamp, "rx": s.rx_bytes * 8, "tx": s.tx_bytes * 8} for s in traffic_monitor.get_history()]})


@app.route("/api/discover", methods=["POST"])
@login_required
@limiter.limit("2 per minute")
def api_discover():
    if DEMO:
        return _demo_refuse("network discovery")
    if not cfg["discovery"]["enabled"]:
        return _off("discovery", "Device discovery")
    if not shutil.which("nmap"):
        return jsonify({"error": "Discovery needs nmap, which is not installed on this machine."}), 409
    script = BASE.parent / "scripts" / "discover.py"
    with open(DATA_DIR / "discover.log", "a") as log:
        subprocess.Popen([sys.executable, str(script)], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    return jsonify({"status": "started"})


def _capture_iface():
    return str(cfg["packet_capture"]["interface"] or "") or traffic_monitor.interface


def _can_capture():
    """Can this user capture packets without root? macOS: readable /dev/bpf0. Linux: tcpdump present
    (it also needs the cap_net_raw capability or a capture group; see README)."""
    if not shutil.which("tcpdump"):
        return False
    if sys.platform == "darwin":
        return os.access("/dev/bpf0", os.R_OK)
    return True


@app.route("/api/captures")
@login_required
def api_captures():
    if not CAPTURES.is_dir():
        return jsonify({"captures": [], "can_capture": (not DEMO) and _can_capture()})
    files = [{"name": f.name, "size": f.stat().st_size,
              "mtime": datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc).isoformat()}
             for f in CAPTURES.iterdir() if f.is_file() and not f.name.startswith(".")]
    files.sort(key=lambda x: x["mtime"], reverse=True)
    return jsonify({"captures": files, "can_capture": True if DEMO else _can_capture()})


@app.route("/api/capture", methods=["POST"])
@login_required
@limiter.limit("2 per minute")
def api_capture():
    if DEMO:
        return _demo_refuse("packet capture")
    if not on("packet_capture"):
        return _off("packet_capture", "Packet capture")
    if not _can_capture():
        return jsonify({"error": "This user may not capture packets on this machine (README: packet capture permission)."}), 409
    iface = _capture_iface()
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,32}", iface or ""):
        return jsonify({"error": "Set packet_capture.interface in sentinel.config.yaml."}), 409
    CAPTURES.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = CAPTURES / f"capture-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.pcap"
    subprocess.Popen(["tcpdump", "-i", iface, "-nn", "-w", str(path), "-G", "60", "-W", "1"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return jsonify({"status": "started", "file": path.name, "duration": 60})


@sock.route("/ws/traffic")
def ws_traffic(ws):
    if not security.ws_origin_ok(request.headers.get("Origin")):
        app.logger.warning("ws/traffic: rejected Origin")
        ws.close()
        return
    if not _session_ok():
        ws.close()
        return
    q = []
    cb = q.append
    traffic_monitor.add_callback(cb)
    try:
        while True:
            while q:
                s = q.pop(0)
                ws.send(json.dumps({"t": s.timestamp, "rx": s.rx_bytes * 8, "tx": s.tx_bytes * 8,
                                    "rxp": s.rx_packets, "txp": s.tx_packets}))
            time.sleep(0.25)
    except Exception as e:
        app.logger.info("ws/traffic ended: %s", type(e).__name__)
    finally:
        traffic_monitor.remove_callback(cb)


if __name__ == "__main__":
    print("Start the dashboard with:  python -m sentinel_home run   (or ./run.sh)")
