"""Tail goflow2 JSON-lines output and roll it up into flows_minute.

goflow2 (a third-party binary you install yourself, see README) writes one JSON object per flow, e.g.
  {"type":"NETFLOW_V9","time_flow_start_ns":...,"bytes":15000,"packets":10,
   "src_addr":"192.168.1.50","dst_addr":"8.8.8.8","proto":"TCP",
   "src_port":51234,"dst_port":443,...}
(field names checked against goflow2 v2.2.7 output on 2026-10-25).

Rotation-safe: we track the inode and offset. If the file is replaced (new inode)
or truncated (size < offset), we finish the old handle and reopen from 0. The
offset is persisted in data/goflow2.offset so restarts don't double count.

Aggregation key: (minute, src, dst, dport, proto). For flows where the source
port looks like the service port (sport < 1024 and dport >= 1024, e.g. a
server's reply), dport is set to the sport, so both directions roll up under the
service port. Minute = floor(time_flow_start or time_received).
"""
import glob
import json
import os
import signal
import subprocess
import time

# goflow2 JSON-lines rotation. goflow2 reopens -transport.file on SIGHUP (verified with v2.2.7),
# so we rename the live file to <path>.1 (shifting .1 -> .2 ...), HUP it, and keep ROTATE_KEEP
# old files. Disk use is bounded at roughly (ROTATE_KEEP + 1) x ROTATE_BYTES (default ~2 GB).
ROTATE_BYTES = int(float(os.environ.get("SENTINEL_FLOWS_ROTATE_MB", 500)) * 1e6)
ROTATE_KEEP = int(os.environ.get("SENTINEL_FLOWS_ROTATE_KEEP", 3))


def goflow2_pids(path):
    """PIDs of goflow2 processes writing to `path` (matched on their -transport.file argument)."""
    r = subprocess.run(["pgrep", "-f", "transport.file=" + path], capture_output=True, text=True)
    return [int(x) for x in r.stdout.split() if x.strip().isdigit() and int(x) != os.getpid()]


def rotate(path, keep=ROTATE_KEEP, pids=None, kill=os.kill):
    """Shift <path>.N, rename <path> -> <path>.1, SIGHUP the writer. Returns the list of deleted files."""
    deleted = []
    olds = sorted(glob.glob(glob.escape(path) + ".[0-9]*"),
                  key=lambda p: int(p.rsplit(".", 1)[1]) if p.rsplit(".", 1)[1].isdigit() else 0, reverse=True)
    for old in olds:
        suffix = old.rsplit(".", 1)[1]
        if not suffix.isdigit():
            continue
        n = int(suffix)
        if n >= keep:
            os.remove(old)
            deleted.append(old)
        else:
            os.replace(old, "%s.%d" % (path, n + 1))
    if keep > 0:
        os.replace(path, path + ".1")
    else:
        os.remove(path)
        deleted.append(path)
    for pid in (goflow2_pids(path) if pids is None else pids):
        try:
            kill(pid, signal.SIGHUP)
        except ProcessLookupError:
            pass
    return deleted


def _minute(rec):
    for k in ("time_flow_start_ns", "time_received_ns", "time_flow_end_ns"):
        v = rec.get(k)
        if v:
            return int(v // 1_000_000_000) // 60 * 60
    for k in ("time_flow_start", "time_received", "timestamp"):  # goflow2 v1 / other formats
        v = rec.get(k)
        if v:
            v = float(v)
            if v > 1e12:
                v /= 1e9 if v > 1e15 else 1e3
            return int(v) // 60 * 60
    return int(time.time()) // 60 * 60


def flow_key(rec):
    src = rec.get("src_addr") or rec.get("SrcAddr")
    dst = rec.get("dst_addr") or rec.get("DstAddr")
    if not src or not dst:
        return None
    proto = rec.get("proto", rec.get("Proto"))
    if isinstance(proto, int) or (isinstance(proto, str) and proto.isdigit()):
        from .parsers import proto_name
        proto = proto_name(int(proto))
    proto = (proto or "?").lower()
    sport = int(rec.get("src_port") or rec.get("SrcPort") or 0)
    dport = int(rec.get("dst_port") or rec.get("DstPort") or 0)
    if 0 < sport < 1024 <= dport:
        dport = sport
    return (_minute(rec), src, dst, dport, proto)


class Aggregator:
    def __init__(self):
        self.agg = {}

    def add(self, rec):
        k = flow_key(rec)
        if not k:
            return False
        sr = int(rec.get("sampling_rate") or 1) or 1
        v = self.agg.setdefault(k, [0, 0, 0])
        # in_bytes/in_packets come from ingest/data/goflow2-mapping.yaml: OPNsense's ng_netflow sends zero OUT_*
        # counters that overwrite goflow2's bytes/packets (goflow2 #524), so prefer the mapped IN_* values.
        v[0] += int(rec.get("in_bytes") or rec.get("bytes") or rec.get("Bytes") or 0) * sr
        v[1] += int(rec.get("in_packets") or rec.get("packets") or rec.get("Packets") or 0) * sr
        v[2] += 1
        return True

    def take(self):
        a, self.agg = self.agg, {}
        return a


class FileTailer:
    """Rotation-safe line tailer with a persisted offset."""

    def __init__(self, path, offset_path=None, start_at_end=False):
        self.path = path
        self.offset_path = offset_path
        self.f = None
        self.inode = None
        self.pos = 0
        self.partial = b""
        self.start_at_end = start_at_end
        self._load_offset()

    def _load_offset(self):
        if not self.offset_path:
            return
        try:
            with open(self.offset_path) as fh:
                o = json.load(fh)
            self._saved = (o.get("inode"), int(o.get("pos", 0)))
        except (OSError, ValueError):
            self._saved = None

    def save_offset(self):
        if self.offset_path and self.inode is not None:
            tmp = self.offset_path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump({"inode": self.inode, "pos": self.pos}, fh)
            os.replace(tmp, self.offset_path)

    def _open(self):
        try:
            f = open(self.path, "rb")
        except OSError:
            return False
        st = os.fstat(f.fileno())
        self.f, self.inode, self.partial = f, st.st_ino, b""
        saved = getattr(self, "_saved", None)
        if saved and saved[0] == st.st_ino and saved[1] <= st.st_size:
            self.pos = saved[1]
        elif self.start_at_end and saved is None:
            self.pos = st.st_size
        else:
            self.pos = 0
        self._saved = None
        self.f.seek(self.pos)
        return True

    def _read_all(self):
        out = []
        while True:
            chunk = self.f.read(1 << 20)
            if not chunk:
                break
            self.pos += len(chunk)
            data = self.partial + chunk
            lines = data.split(b"\n")
            self.partial = lines.pop()
            out.extend(lines)
        return out

    def read_lines(self):
        """Return new complete lines (bytes), handling rotation/truncation."""
        lines = []
        if self.f is None and not self._open():
            return lines
        lines.extend(self._read_all())
        try:
            st = os.stat(self.path)
        except OSError:
            return lines  # rotated away, new file not yet created
        if st.st_ino != self.inode:
            # rotated: drain the old handle (done above), then switch
            if self.partial.strip():
                lines.append(self.partial)
            self.f.close()
            self.f = None
            self._saved = None
            if self._open():
                lines.extend(self._read_all())
        elif st.st_size < self.pos:  # truncated in place
            self.f.seek(0)
            self.pos = 0
            self.partial = b""
            lines.extend(self._read_all())
        return lines

    def close(self):
        if self.f:
            self.f.close()
            self.f = None


class NetflowTailer:
    def __init__(self, store, status, path, offset_path=None, intel_matcher=None,
                 rotate_bytes=ROTATE_BYTES, rotate_keep=ROTATE_KEEP):
        self.store = store
        self.status = status
        self.tailer = FileTailer(path, offset_path)
        self.agg = Aggregator()
        self.intel = intel_matcher
        self.path = path
        self.rotate_bytes = rotate_bytes
        self.rotate_keep = rotate_keep
        self.last_rotate_check = 0

    def poll(self):
        """Read new lines, aggregate, upsert. Returns number of records parsed."""
        n = 0
        for line in self.tailer.read_lines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                self.status.bump("netflow", "bad_json")
                continue
            if self.agg.add(rec):
                n += 1
                if self.intel:
                    try:
                        self.intel("flows", rec)
                    except Exception as e:
                        self.status.error("intel", "flow match: %s" % e)
            else:
                self.status.bump("netflow", "skipped")
        if n:
            self.status.bump("netflow", "records", n)
            self.status.seen("netflow")
        agg = self.agg.take()
        if agg:
            try:
                self.store.upsert_flows(agg)
                self.status.bump("netflow", "rollup_rows", len(agg))
            except Exception as e:
                self.status.error("netflow", "upsert failed: %s" % e)
        self.tailer.save_offset()
        self.maybe_rotate()
        self.status.set_info("netflow_file", {"path": self.path,
                                              "exists": os.path.exists(self.path),
                                              "rotate_mb": self.rotate_bytes / 1e6, "keep": self.rotate_keep})
        return n

    def maybe_rotate(self, now=None):
        """Rotate once the live file passes rotate_bytes AND we have read all of it, so nothing is lost:
        anything goflow2 writes between the rename and the SIGHUP lands in the renamed file, which the
        tailer drains through its still-open handle when it sees the new inode."""
        now = now or time.time()
        if not self.rotate_bytes or now - self.last_rotate_check < 30:
            return False
        self.last_rotate_check = now
        try:
            st = os.stat(self.path)
        except OSError:
            return False
        t = self.tailer
        if st.st_size < self.rotate_bytes or t.inode != st.st_ino or t.pos < st.st_size:
            return False
        try:
            deleted = rotate(self.path, self.rotate_keep)
        except OSError as e:
            self.status.error("netflow", "rotate failed: %s" % e)
            return False
        self.status.bump("netflow", "rotations")
        self.status.set_info("netflow_last_rotate", {"ts": now, "size": st.st_size, "deleted": deleted})
        return True


def make_flow_intel_matcher(store, status, intel_mod=None):
    """Checks the remote end of each flow against IP indicators. Dedup happens in SQL."""
    from .syslog_server import _is_local
    if intel_mod is None:
        from . import intel as intel_mod
    cache = {}

    def match(_kind, rec):
        src, dst = rec.get("src_addr"), rec.get("dst_addr")
        for remote, local in ((dst, src), (src, dst)):
            if not remote or _is_local(remote):
                continue
            hits = cache.get(remote)
            if hits is None:
                if len(cache) > 50000:
                    cache.clear()
                hits = cache[remote] = intel_mod.ip_intel(remote)
            for h in hits:
                if h.get("kind") == "ip:port" and h.get("port") and h["port"] not in (
                        rec.get("dst_port"), rec.get("src_port")):
                    continue
                store.add_intel_hit(remote, h.get("kind"), h["feed"], h.get("detail"),
                                    local_ip=local if _is_local(local) else None,
                                    remote_ip=remote, source="netflow")
                status.bump("intel", "hits")
    return match
