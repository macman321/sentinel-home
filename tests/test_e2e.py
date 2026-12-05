import asyncio
import json
import os
import socket
import subprocess
import sys
import time

import fixtures as F
from ingest.status import Status
from ingest.store import Store
from ingest.syslog_server import SyslogIngest, make_intel_matcher

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeIntel:
    @staticmethod
    def ip_intel(ip):
        return [{"feed": "feodo", "kind": "ip", "detail": "test C2"}] if ip == "203.0.113.211" else []

    @staticmethod
    def domain_intel(name):
        return [{"feed": "threatfox", "kind": "domain", "indicator": "evil.example",
                 "detail": "test"}] if name and name.endswith("evil.example") else []


def test_e2e_udp_and_tcp_syslog_to_sqlite(tmp_path):
    store = Store(str(tmp_path / "t.sqlite"))
    status = Status(str(tmp_path / "status.json"))

    async def scenario():
        srv = SyslogIngest(store, status, "127.0.0.1", 0, flush_interval=0.2,
                           intel_matcher=make_intel_matcher(store, status, FakeIntel))
        await srv.start()
        port = srv.bound_port
        assert port
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        lines = [F.FW_V4_TCP, F.FW_V4_UDP, F.FW_V4_ICMP, F.FW_V6, F.UNBOUND_Q, F.UNBOUND_R,
                 F.UNBOUND_BLOCK, F.SURI_ALERT, F.SURI_EVE, F.DNSMASQ_VENDOR, F.DNSMASQ_OPTS,
                 F.DNSMASQ_ACK, F.KEA_ALLOC, F.UNKNOWN]
        for l in lines:
            udp.sendto(l.encode(), ("127.0.0.1", port))
        udp.close()
        # TCP, octet-counted + LF framed, in one connection
        r, w = await asyncio.open_connection("127.0.0.1", port)
        q = ("<30>1 2026-10-25T21:15:09-04:00 fw unbound 1 - - [1:0] info: 192.168.1.77 "
             "c2.evil.example. A IN").encode()
        w.write(b"%d %s" % (len(q), q) + F.SURI_DROP.encode() + b"\n")
        await w.drain()
        w.close()
        for _ in range(50):
            await asyncio.sleep(0.1)
            if store.count("dns_queries") >= 4 and store.count("ids_alerts") >= 3:
                break
        await srv.stop()

    asyncio.run(scenario())
    assert store.count("fw_events") == 4
    assert store.count("dns_queries") == 4
    assert store.count("ids_alerts") == 3
    assert store.count("dhcp_leases") == 2
    ack = store.query("SELECT * FROM dhcp_leases WHERE server='dnsmasq'")[0]
    assert ack["hostname"] == "Alexs-Pixel" and ack["vendor_class"] == "android-dhcp-14"
    assert ack["host"] == "fw.home.arpa"
    fw = store.query("SELECT * FROM fw_events WHERE ipver=6")[0]
    assert fw["dst"] == "2606:4700::1111" and fw["dport"] == 443
    hits = store.query("SELECT * FROM intel_hits ORDER BY indicator")
    assert {h["indicator"] for h in hits} == {"203.0.113.211", "evil.example"}
    assert [h["local_ip"] for h in hits if h["indicator"] == "203.0.113.211"] == ["192.168.1.60"]
    snap = status.snapshot()
    assert snap["sources"]["syslog"]["counters"]["unknown"] == 1
    assert snap["sources"]["unknown_programs"]["counters"]["configd.py"] == 1
    assert snap["sources"]["filterlog"]["counters"]["parsed"] == 4
    assert snap["sources"]["dhcp"]["counters"]["skipped"] == 2
    store.close()


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    t = socket.socket()
    try:
        t.bind(("127.0.0.1", p))
    finally:
        t.close()
    return p


def test_e2e_python_m_ingest_process(tmp_path):
    """Run the real `python -m ingest` and feed it syslog + a goflow2 file."""
    port = _free_port()
    db = tmp_path / "telemetry.sqlite"
    flows = tmp_path / "goflow2.jsonl"
    status = tmp_path / "status.json"
    # The fixture's timestamps are fixed; move them to "now" so the hourly prune keeps the record.
    rec = json.loads(F.GOFLOW2)
    now_ns = int(time.time() * 1e9)
    rec.update(time_received_ns=now_ns, time_flow_start_ns=now_ns - 10_000_000_000, time_flow_end_ns=now_ns - 1_000_000_000)
    flows.write_text(json.dumps(rec) + "\n")
    env = dict(os.environ, SENTINEL_DATA=str(tmp_path), SENTINEL_CONFIG=str(tmp_path / "none.yaml"))
    p = subprocess.Popen([sys.executable, "-m", "ingest", "--syslog-host", "127.0.0.1",
                          "--syslog-port", str(port), "--db", str(db), "--flows-file", str(flows),
                          "--status-file", str(status), "--syslog", "--netflow", "--no-zeek", "--no-intel-refresh",
                          "--status-interval", "0.5"], cwd=ROOT, env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not status.exists():
            time.sleep(0.1)
        assert status.exists(), p.stdout.read1(4000) if p.poll() is not None else "no status file"
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(F.FW_V4_TCP.encode(), ("127.0.0.1", port))
        u.sendto(F.DNSMASQ_ACK_PLAIN.encode(), ("127.0.0.1", port))
        u.close()
        import sqlite3
        ok = False
        while time.time() < deadline:
            time.sleep(0.3)
            c = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
            n_fw = c.execute("select count(*) from fw_events").fetchone()[0]
            n_dh = c.execute("select count(*) from dhcp_leases").fetchone()[0]
            n_fl = c.execute("select coalesce(sum(bytes),0) from flows_minute").fetchone()[0]
            c.close()
            if n_fw == 1 and n_dh == 1 and n_fl == 15000:
                ok = True
                break
        assert ok, (n_fw, n_dh, n_fl)
        time.sleep(0.7)
        st = json.loads(status.read_text())
        assert st["sources"]["filterlog"]["counters"]["parsed"] == 1
        assert st["sources"]["netflow"]["counters"]["records"] == 1
    finally:
        p.terminate()
        out = p.communicate(timeout=10)[0].decode()
    assert p.returncode == 0, out
    assert "Traceback" not in out, out
