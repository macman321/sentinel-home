import json
import os
import time

import fixtures as F
from ingest.netflow import Aggregator, FileTailer, NetflowTailer, flow_key
from ingest.status import Status
from ingest.store import Store


def test_flow_key_and_aggregate():
    rec = json.loads(F.GOFLOW2)
    k = flow_key(rec)
    assert k == (1792986615 // 60 * 60, "192.168.1.50", "8.8.8.8", 443, "tcp")
    a = Aggregator()
    a.add(rec)
    a.add(rec)
    rev = dict(rec, src_addr="8.8.8.8", dst_addr="192.168.1.50", src_port=443, dst_port=51234)
    a.add(rev)
    agg = a.take()
    assert agg[k] == [30000, 20, 2]
    assert agg[(k[0], "8.8.8.8", "192.168.1.50", 443, "tcp")] == [15000, 10, 1]


def test_sampling_rate_scales():
    rec = dict(json.loads(F.GOFLOW2), sampling_rate=10)
    a = Aggregator()
    a.add(rec)
    assert list(a.take().values())[0] == [150000, 100, 1]


def test_tailer_rotation_and_truncation(tmp_path):
    p = tmp_path / "f.jsonl"
    off = tmp_path / "f.offset"
    p.write_text("a\nb\npart")
    t = FileTailer(str(p), str(off))
    assert t.read_lines() == [b"a", b"b"]
    with open(p, "a") as f:
        f.write("ial\nc\n")
    assert t.read_lines() == [b"partial", b"c"]
    t.save_offset()
    # rotation: move away, new file appears
    with open(p, "a") as f:
        f.write("d\n")
    os.rename(p, tmp_path / "f.jsonl.1")
    p.write_text("e\n")
    assert t.read_lines() == [b"d", b"e"]
    # truncation in place
    p.write_text("")
    t.read_lines()
    p.write_text("f\n")
    assert t.read_lines() == [b"f"]
    t.save_offset()
    t.close()
    # restart resumes from the persisted offset (no double count)
    with open(p, "a") as f:
        f.write("g\n")
    t2 = FileTailer(str(p), str(off))
    assert t2.read_lines() == [b"g"]


def test_netflow_tailer_to_store(tmp_path):
    store = Store(str(tmp_path / "t.sqlite"))
    st = Status()
    p = tmp_path / "goflow2.jsonl"
    p.write_text(F.GOFLOW2 + "\n" + F.GOFLOW2 + "\nnot json\n")
    nt = NetflowTailer(store, st, str(p), str(tmp_path / "o"))
    assert nt.poll() == 2
    with open(p, "a") as f:
        f.write(F.GOFLOW2 + "\n")
    assert nt.poll() == 1
    rows = store.query("SELECT * FROM flows_minute")
    assert len(rows) == 1 and rows[0]["bytes"] == 45000 and rows[0]["flows"] == 3
    assert st.counter("netflow", "bad_json") == 1


def test_store_prune(tmp_path):
    s = Store(str(tmp_path / "t.sqlite"))
    now = time.time()
    s.insert_many("fw_events", [{"ts": now - 15 * 86400}, {"ts": now - 13 * 86400}])
    s.insert_many("dns_queries", [{"ts": now - 15 * 86400}])
    s.insert_many("ids_alerts", [{"ts": now - 89 * 86400}, {"ts": now - 91 * 86400}])
    s.upsert_flows({(int(now - 31 * 86400), "a", "b", 1, "tcp"): [1, 1, 1],
                    (int(now - 29 * 86400), "a", "b", 1, "tcp"): [1, 1, 1]})
    res = s.prune(now)
    assert res["fw_events"] == 1 and res["dns_queries"] == 1
    assert res["ids_alerts"] == 1 and res["flows_minute"] == 1
    assert s.count("fw_events") == 1 and s.count("flows_minute") == 1
    assert s.query("PRAGMA journal_mode")[0]["journal_mode"] == "wal"


def test_intel_hit_dedupe(tmp_path):
    s = Store(str(tmp_path / "t.sqlite"))
    for _ in range(3):
        s.add_intel_hit("192.0.2.4", "ip", "feodo", "x", local_ip="192.168.1.5")
    r = s.query("SELECT * FROM intel_hits")
    assert len(r) == 1 and r[0]["count"] == 3


def test_opnsense_zero_out_counters_use_in_fields():
    """OPNsense ng_netflow: goflow2 reports bytes=0 (zero OUT_BYTES overwrite IN_BYTES); mapped in_bytes wins."""
    a = Aggregator()
    a.add({"type": "NETFLOW_V9", "time_received_ns": 1793243000_000_000_000, "src_addr": "203.0.113.219",
           "dst_addr": "192.168.1.101", "proto": "TCP", "src_port": 443, "dst_port": 49503,
           "bytes": 0, "packets": 0, "in_bytes": 104, "in_packets": 2})
    a.add({"type": "NETFLOW_V9", "time_received_ns": 1793243000_000_000_000, "src_addr": "203.0.113.219",
           "dst_addr": "192.168.1.101", "proto": "TCP", "src_port": 443, "dst_port": 49504,
           "bytes": 500, "packets": 3})                     # other exporters: plain bytes still work
    (k, v), = a.take().items()
    assert v == [604, 5, 2]
