"""Firewall watch: one authenticated OPNsense API read per minute (interfaces + gateways).

Backs off when the firewall does not answer, needs two misses in a row before calling it down, and writes the
current state to <data>/fw_watch.json; the dashboard turns a problem into a finding on the Threats page.
Runs only when firewall_watch.enabled and opnsense.enabled are true. Read-only: it never changes the firewall.
"""
import ipaddress
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sentinel_home import config  # noqa: E402
from ingest import opnsense  # noqa: E402

STATE = config.data_dir() / "fw_watch.json"
TELEMETRY = config.data_dir() / "telemetry.sqlite"
EVERY = 60          # seconds between checks while healthy
MAX_BACKOFF = 300   # never wait longer than this between checks
LOG_STALE = 600     # firewall logs older than this: the syslog feed has stopped


def log(m):
    print(time.strftime("%Y-%m-%dT%H:%M:%S"), "fw-watch", m, flush=True)


def logs_age():
    try:
        with sqlite3.connect(f"file:{TELEMETRY}?mode=ro", uri=True, timeout=5) as db:
            ts = db.execute("select max(ts) from fw_events").fetchone()[0]
        return time.time() - ts if ts else None
    except Exception:
        return None


def check(fw, syslog_on=None):
    """Return (level, problems, facts). level: ok | warn | down."""
    try:
        ri, rg = fw.interfaces_overview(details=False), fw.gateways_status()
    except Exception as e:
        return "down", [f"firewall API not answering ({type(e).__name__})"], {}
    if not (ri.get("ok") and rg.get("ok")):
        return "down", [f"firewall API not answering (HTTP {ri.get('status') or rg.get('status')})"], {}
    ifaces = (ri.get("data") or {}).get("rows", [])
    gws = (rg.get("data") or {}).get("items", [])
    wan = next((i for i in ifaces if i.get("description") == "WAN"), {})
    lan = next((i for i in ifaces if i.get("description") == "LAN"), {})
    addr = (wan.get("addr4") or "").split("/")[0]
    gw = next((g for g in gws if str(g.get("name", "")).startswith("WAN") and "6" not in str(g.get("name", ""))), {})
    facts = {"wan": wan.get("status"), "lan": lan.get("status"), "wan_has_address": bool(addr),
             "gateway": gw.get("status_translated")}
    problems = []
    if wan.get("status") != "up":
        problems.append("the firewall's WAN port is down (check the cable to your modem)")
    if lan.get("status") != "up":
        problems.append("the firewall's LAN port is down (check the cable to your switch or access point)")
    if not addr:
        problems.append("the WAN port has no internet address")
    elif ipaddress.ip_address(addr).is_private:
        problems.append("the WAN port has a private address: the modem is doing its own NAT (double NAT)")
    if gw and gw.get("status_translated") != "Online":
        problems.append(f"the internet gateway is {gw.get('status_translated')}")
    if syslog_on is None:
        syslog_on = bool(config.get()["syslog"]["enabled"])
    age = logs_age() if syslog_on else None
    facts["logs_age_s"] = round(age) if age is not None else None
    if not problems and age is not None and age > LOG_STALE:
        return "warn", [f"no firewall log lines have arrived for {round(age / 60)} min (is remote logging still pointed at this machine?)"], facts
    return ("down" if problems else "ok"), problems, facts


def main():
    if config.demo() or not (config.get()["firewall_watch"]["enabled"] and config.get()["opnsense"]["enabled"]):
        log("off: needs firewall_watch.enabled and opnsense.enabled (and never runs in demo mode)")
        return
    fw = opnsense.OPNsense(timeout=10)
    if not fw.configured:
        log("not started: " + fw.why_not())
        return
    reported, misses, wait = None, 0, EVERY
    log("watching the firewall through its API every %ds" % EVERY)
    while True:
        level, problems, facts = check(fw)
        misses = misses + 1 if level == "down" else 0
        # one bad read can be a blip; only report "down" after two in a row
        shown = level if level != "down" or misses >= 2 or reported == "down" else reported
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps({"ts": time.time(), "level": shown or "ok", "problems": problems if shown == level else [],
                                     "facts": facts}))
        if shown != reported and shown is not None:
            log(f"{reported} -> {shown}: {'; '.join(problems) or 'healthy'}")
            reported = shown
        api_down = level == "down" and not facts
        wait = min(wait * 2, MAX_BACKOFF) if api_down else EVERY
        time.sleep(wait)


if __name__ == "__main__":
    main()
