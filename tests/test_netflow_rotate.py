"""goflow2.jsonl rotation: bounded disk use, no lost or double-counted flows across a rotation."""
import json
import os
import signal

from ingest import netflow
from ingest.netflow import NetflowTailer, rotate
from ingest.status import Status
from ingest.store import Store


def rec(i):
    return json.dumps({"type": "NETFLOW_V9", "time_received_ns": 1793243000_000_000_000 + i * 1_000_000_000,
                       "src_addr": "192.168.1.50", "dst_addr": "1.1.1.%d" % (i % 250 + 1), "proto": "TCP",
                       "src_port": 50000, "dst_port": 443, "bytes": 100, "packets": 1}) + "\n"


class FakeGoflow:
    """Stands in for goflow2: appends to its open handle; reopens the path on SIGHUP."""

    def __init__(self, path):
        self.path = path
        self.f = open(path, "a")
        self.i = 0

    def write(self, n):
        for _ in range(n):
            self.f.write(rec(self.i))
            self.i += 1
        self.f.flush()

    def kill(self, pid, sig):
        assert sig == signal.SIGHUP
        self.f.close()
        self.f = open(self.path, "a")


def test_rotate_shifts_and_caps(tmp_path):
    p = str(tmp_path / "goflow2.jsonl")
    sent = []
    for gen in range(5):
        with open(p, "w") as f:
            f.write("gen%d\n" % gen)
        rotate(p, keep=3, pids=[123], kill=lambda pid, sig: sent.append((pid, sig)))
    names = sorted(os.listdir(tmp_path))
    assert names == ["goflow2.jsonl.1", "goflow2.jsonl.2", "goflow2.jsonl.3"]
    assert open(p + ".1").read() == "gen4\n" and open(p + ".3").read() == "gen2\n"
    assert sent == [(123, signal.SIGHUP)] * 5


def test_tailer_rotates_without_losing_lines(tmp_path, monkeypatch):
    p = str(tmp_path / "goflow2.jsonl")
    gf = FakeGoflow(p)
    store, st = Store(str(tmp_path / "t.sqlite")), Status()
    t = NetflowTailer(store, st, p, p + ".offset", rotate_bytes=2000, rotate_keep=2)
    monkeypatch.setattr(netflow, "goflow2_pids", lambda path: [999])
    real_rotate = netflow.rotate

    def rotate_with_race(path, keep, **kw):
        out = real_rotate(path, keep, pids=[], **kw)  # renamed, writer not yet HUPed ...
        gf.write(7)                                   # ... so these lines land in the renamed file
        gf.kill(999, signal.SIGHUP)
        return out
    monkeypatch.setattr(netflow, "rotate", rotate_with_race)

    for round_ in range(8):
        gf.write(25)
        t.poll()                 # poll() itself rotates once the file is big and fully read
        t.last_rotate_check = 0  # don't wait 30 s between checks in the test
    gf.write(3)
    for _ in range(3):
        t.poll()
    total = gf.i                 # every line the writer produced, including the in-race ones
    assert st.counter("netflow", "rotations") >= 3
    assert st.counter("netflow", "records") == total            # every line counted exactly once
    flows = store.query("SELECT sum(flows) n FROM flows_minute")[0]["n"]
    assert flows == total
    assert len([n for n in os.listdir(tmp_path) if n.startswith("goflow2.jsonl.")
                and n.rsplit(".", 1)[1].isdigit()]) <= 2         # keep cap honoured
    store.close()


def test_no_rotation_until_caught_up(tmp_path, monkeypatch):
    p = str(tmp_path / "goflow2.jsonl")
    gf = FakeGoflow(p)
    gf.write(100)
    store, st = Store(str(tmp_path / "t.sqlite")), Status()
    t = NetflowTailer(store, st, p, None, rotate_bytes=100, rotate_keep=1)
    monkeypatch.setattr(netflow, "goflow2_pids", lambda path: [])
    assert t.maybe_rotate() is False           # big, but not read yet
    t.poll()
    t.last_rotate_check = 0
    assert t.maybe_rotate() is True
    store.close()
