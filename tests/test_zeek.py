"""Zeek mirror-port pipeline: log tailer -> zeek_* tables, fingerprint inventory, rotation, pcap ring pruning."""
import json
import os
import sys
import time

import pytest

from ingest import zeek
from ingest.status import Status
from ingest.store import Store

T0 = 1793242750.0

CONN = {"ts": T0, "uid": "C1", "id.orig_h": "192.168.1.50", "id.orig_p": 50000, "id.resp_h": "9.9.9.9",
        "id.resp_p": 443, "proto": "tcp", "service": "ssl", "duration": 1.5, "orig_bytes": 900, "resp_bytes": 5000,
        "conn_state": "SF", "local_orig": True, "local_resp": False, "history": "ShADadFf", "orig_pkts": 9,
        "resp_pkts": 8, "orig_l2_addr": "aa:bb:cc:00:00:01", "resp_l2_addr": "02:00:00:00:00:01",
        "ja4t": "64240_2-1-3-1-1-4_1460_8"}
SSL = {"ts": T0 + 0.1, "uid": "C1", "id.orig_h": "192.168.1.50", "id.orig_p": 50000, "id.resp_h": "9.9.9.9",
       "id.resp_p": 443, "version": "TLSv13", "cipher": "TLS_AES_128_GCM_SHA256", "server_name": "example.com",
       "established": True, "ja4": "t13d1516h2_8daaf6152771_02713d6af862", "ja4s": "t130200_1301_234ea6891581"}
DNS = {"ts": T0 + 0.2, "uid": "D1", "id.orig_h": "192.168.1.50", "id.resp_h": "8.8.8.8", "id.resp_p": 53,
       "proto": "udp", "query": "example.com", "qtype_name": "A", "rcode_name": "NOERROR",
       "answers": ["9.9.9.9"], "rtt": 0.01}
HTTP = {"ts": T0 + 0.3, "uid": "H1", "id.orig_h": "192.168.1.60", "id.resp_h": "192.0.2.4", "id.resp_p": 80,
        "method": "GET", "host": "camera.example", "uri": "/fw.bin", "status_code": 200,
        "user_agent": "curl/8.0", "ja4h": "ge11nn020000_abc_000000000000_000000000000",
        "resp_mime_types": ["application/octet-stream"]}
NOTICE = {"ts": T0 + 1, "uid": "C9", "note": "SSL::Invalid_Server_Cert", "msg": "self signed",
          "src": "192.168.1.70", "dst": "192.168.1.1", "p": 443}
STATS = {"ts": T0 + 2, "mem": 110, "pkts_proc": 500, "pkts_dropped": 0, "pkts_link": 500}


def _w(spool, log, *recs, mode="a"):
    with open(os.path.join(spool, log + ".log"), mode) as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")


@pytest.fixture
def env(tmp_path):
    spool, offs = tmp_path / "spool", tmp_path / "offs"
    spool.mkdir()
    store = Store(str(tmp_path / "t.sqlite"))
    st = Status()
    yield str(spool), str(offs), store, st
    store.close()


def test_ingest_all_logs_and_fingerprints(env):
    spool, offs, store, st = env
    _w(spool, "conn", CONN)
    _w(spool, "ssl", SSL, dict(SSL, ts=T0 + 5, uid="C2"))
    _w(spool, "dns", DNS)
    _w(spool, "http", HTTP)
    _w(spool, "notice", NOTICE)
    _w(spool, "stats", STATS)
    t = zeek.ZeekTailer(store, st, spool, offs)
    assert t.poll() == 7
    assert store.count("zeek_conn") == 1 and store.count("zeek_tls") == 2 and store.count("zeek_dns") == 1
    assert store.count("zeek_http") == 1 and store.count("zeek_notice") == 1
    c = store.query("SELECT * FROM zeek_conn")[0]
    assert c["orig_mac"] == "aa:bb:cc:00:00:01" and c["local_orig"] == 1 and c["ja4t"].startswith("64240")
    fps = {(r["kind"], r["host"]): r for r in store.query("SELECT * FROM zeek_fp")}
    ja4 = fps[("ja4", "192.168.1.50")]
    assert ja4["count"] == 2 and ja4["first_ts"] == T0 + 0.1 and ja4["last_ts"] == T0 + 5
    assert ja4["mac"] == "aa:bb:cc:00:00:01"           # joined from conn via uid
    assert ja4["label"] is None                        # no mapping file is shipped: labels are optional
    assert ja4["sample"] == "example.com"
    assert ("ja4h", "192.168.1.60") in fps and ("ja4t", "192.168.1.50") in fps
    assert st.snapshot()["info"]["zeek_stats"]["pkts_proc"] == 500
    # nothing new -> nothing written; offsets persisted
    assert t.poll() == 0
    t2 = zeek.ZeekTailer(store, st, spool, offs)
    assert t2.poll() == 0 and store.count("zeek_tls") == 2


def test_rotation_is_followed_without_loss(env):
    spool, offs, store, st = env
    t = zeek.ZeekTailer(store, st, spool, offs)
    _w(spool, "ssl", SSL)
    t.poll()
    _w(spool, "ssl", dict(SSL, uid="late"))          # written just before rotation
    os.rename(os.path.join(spool, "ssl.log"), os.path.join(spool, "ssl.rotated"))
    _w(spool, "ssl", dict(SSL, uid="new"), mode="w")  # Zeek reopens a fresh ssl.log
    t.poll()
    t.poll()
    assert sorted(r["uid"] for r in store.query("SELECT uid FROM zeek_tls")) == ["C1", "late", "new"]
    fp = store.query("SELECT count FROM zeek_fp WHERE kind='ja4'")[0]
    assert fp["count"] == 3


def test_partial_lines_and_header_lines_ignored(env):
    spool, offs, store, st = env
    t = zeek.ZeekTailer(store, st, spool, offs)
    with open(os.path.join(spool, "dns.log"), "w") as f:
        f.write("#separator \\x09\n" + json.dumps(DNS)[:40])
    assert t.poll() == 0
    with open(os.path.join(spool, "dns.log"), "a") as f:
        f.write(json.dumps(DNS)[40:] + "\n")
    assert t.poll() == 1 and store.count("zeek_dns") == 1


def test_intel_matcher_ip_and_domain(env):
    spool, offs, store, st = env

    class FakeIntel:
        @staticmethod
        def ip_intel(ip):
            return [{"kind": "ip", "feed": "feodo", "detail": "c2"}] if ip == "9.9.9.9" else []

        @staticmethod
        def domain_intel(d):
            return [{"kind": "domain", "feed": "urlhaus", "detail": "malware"}] if d == "example.com" else []
    m = zeek.make_zeek_intel_matcher(store, st, FakeIntel)
    t = zeek.ZeekTailer(store, st, spool, offs, intel_matcher=m)
    _w(spool, "conn", CONN)
    _w(spool, "dns", DNS)
    _w(spool, "ssl", SSL)
    t.poll()
    hits = {(r["indicator"], r["source"]): r for r in store.query("SELECT * FROM intel_hits")}
    assert ("9.9.9.9", "zeek") in hits and hits[("9.9.9.9", "zeek")]["local_ip"] == "192.168.1.50"
    # DNS + SNI sightings of the same domain dedupe into one row per device/day (count=2)
    assert hits[("example.com", "zeek-dns")]["count"] == 2


def test_prune_retention(env):
    spool, offs, store, st = env
    t = zeek.ZeekTailer(store, st, spool, offs)
    _w(spool, "conn", CONN, dict(CONN, uid="old", ts=T0 - 30 * 86400))
    t.poll()
    out = zeek.prune(store, now=T0 + 60)
    assert out["zeek_conn"] == 1 and store.count("zeek_conn") == 1


def test_pcap_ring_prune(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
    import pcap_ring
    monkeypatch.setattr(pcap_ring, "RING", str(tmp_path))
    now = time.time()
    for h in (30, 25, 2, 1, 0):
        t = now - h * 3600
        p = tmp_path / ("ring-%s.pcap" % time.strftime("%Y%m%d-%H%M%S", time.localtime(t)))
        p.write_bytes(b"x" * 1000)
        os.utime(p, (t + 299, t + 299))
    keep, removed = pcap_ring.prune(now=now, hours=24, max_bytes=1e9)
    assert len(removed) == 2 and len(keep) == 3
    keep, removed = pcap_ring.prune(now=now, hours=24, max_bytes=1500)  # byte cap: oldest go first
    assert len(keep) == 1 and keep[0]["start"] >= now - 60


def test_pcap_ring_two_streams_keep_each_live_file(tmp_path, monkeypatch):
    import pcap_ring
    monkeypatch.setattr(pcap_ring, "RING", str(tmp_path))
    now = time.time()
    for s, h in (("full", 26), ("enc", 26), ("full", 0.05), ("enc", 30)):  # enc stream stalled 30 h ago
        t = now - h * 3600
        p = tmp_path / ("ring-%s-%s.pcap" % (s, time.strftime("%Y%m%d-%H%M%S", time.localtime(t))))
        p.write_bytes(b"x" * 10)
        os.utime(p, (t + 299, t + 299))
    keep, removed = pcap_ring.prune(now=now, hours=24, max_bytes=1e9)
    names = sorted(f["stream"] for f in keep)
    assert names == ["enc", "full"] and len(removed) == 2   # the live file of each stream survives


def test_pcap_ring_keeps_min_free_on_shared_container(tmp_path, monkeypatch):
    """The capture disk may be shared with other things: prune oldest until the free-space floor is met."""
    import pcap_ring
    monkeypatch.setattr(pcap_ring, "RING", str(tmp_path))
    now = time.time()
    for h in (3, 2, 1, 0):
        t = now - h * 3600
        p = tmp_path / ("ring-full-%s.pcap" % time.strftime("%Y%m%d-%H%M%S", time.localtime(t)))
        p.write_bytes(b"x" * 100)
        os.utime(p, (t + 299, t + 299))
    keep, removed = pcap_ring.prune(now=now, hours=24, max_bytes=1e9, min_free=1000, free=850)
    assert len(removed) == 2 and len(keep) == 2          # 850 + 2*100 >= 1000
    keep, removed = pcap_ring.prune(now=now, hours=24, max_bytes=1e9, min_free=1e12, free=0)
    assert len(keep) == 1                                 # never deletes the file being written


def test_pcap_ring_refuses_unmounted_volume(monkeypatch, tmp_path):
    import pcap_ring
    monkeypatch.setattr(pcap_ring, "VOLUME", str(tmp_path / "Capture Disk"))
    assert pcap_ring.volume_ok() is False
