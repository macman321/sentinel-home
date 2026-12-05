"""Tail Zeek JSON logs (data/zeek/spool/*.log) into telemetry.sqlite.

Zeek runs on a switch mirror port (started by `python -m sentinel_home run` when zeek.enabled) and rotates its logs hourly
into data/zeek/archive/. Each log gets its own rotation-safe FileTailer (inode + offset
persisted in data/zeek/offsets/), so restarts never double count and rotation never
drops lines.

Tables written (all ts = epoch seconds):
  zeek_conn      one row per finished connection (bytes, state, MACs, JA4T)
  zeek_dns       queries seen on the wire (incl. devices that bypass the firewall resolver)
  zeek_tls       TLS handshakes: SNI, version, JA4 / JA4S
  zeek_http      clear-text HTTP: host, URI, user agent, JA4H
  zeek_notice    Zeek notices (bad certs, scans, ...)
  zeek_software  software/version banners Zeek recognised
  zeek_fp        fingerprint inventory: (kind, fingerprint, host) -> first/last seen, count,
                 sample, label (optional JA4+ mapping). A row whose first_ts is recent is a
                 "new fingerprint on this device".

Fingerprint labels are optional: the FoxIO ja4plus-mapping.csv is NOT shipped (its licence is FoxIO's own).
If you may use it, download it yourself to <data>/ja4plus-mapping.csv and labels appear after a restart.
"""
import csv
import ipaddress
import json
import os
import time

from . import DATA_DIR, PROJECT
from .netflow import FileTailer

SPOOL = os.environ.get("SENTINEL_ZEEK_SPOOL", os.path.join(DATA_DIR, "zeek", "spool"))
OFFSETS = os.path.join(DATA_DIR, "zeek", "offsets")
MAPPING = os.path.join(DATA_DIR, "ja4plus-mapping.csv")

SCHEMA = """
CREATE TABLE IF NOT EXISTS zeek_conn (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, uid TEXT, orig_h TEXT, orig_p INTEGER,
  resp_h TEXT, resp_p INTEGER, proto TEXT, service TEXT, duration REAL,
  orig_bytes INTEGER, resp_bytes INTEGER, orig_pkts INTEGER, resp_pkts INTEGER,
  conn_state TEXT, local_orig INTEGER, local_resp INTEGER, history TEXT,
  orig_mac TEXT, resp_mac TEXT, ja4t TEXT
);
CREATE INDEX IF NOT EXISTS zconn_ts ON zeek_conn(ts);
CREATE INDEX IF NOT EXISTS zconn_orig_ts ON zeek_conn(orig_h, ts);
CREATE INDEX IF NOT EXISTS zconn_resp_ts ON zeek_conn(resp_h, ts);
CREATE INDEX IF NOT EXISTS zconn_uid ON zeek_conn(uid);

CREATE TABLE IF NOT EXISTS zeek_dns (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, uid TEXT, orig_h TEXT, resp_h TEXT, resp_p INTEGER,
  proto TEXT, query TEXT, qtype TEXT, rcode TEXT, answers TEXT, rtt REAL
);
CREATE INDEX IF NOT EXISTS zdns_ts ON zeek_dns(ts);
CREATE INDEX IF NOT EXISTS zdns_orig_ts ON zeek_dns(orig_h, ts);

CREATE TABLE IF NOT EXISTS zeek_tls (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, uid TEXT, orig_h TEXT, resp_h TEXT, resp_p INTEGER,
  sni TEXT, version TEXT, cipher TEXT, established INTEGER, ja4 TEXT, ja4s TEXT, validation TEXT
);
CREATE INDEX IF NOT EXISTS ztls_ts ON zeek_tls(ts);
CREATE INDEX IF NOT EXISTS ztls_orig_ts ON zeek_tls(orig_h, ts);
CREATE INDEX IF NOT EXISTS ztls_ja4 ON zeek_tls(ja4);

CREATE TABLE IF NOT EXISTS zeek_http (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, uid TEXT, orig_h TEXT, resp_h TEXT, resp_p INTEGER,
  method TEXT, host TEXT, uri TEXT, status INTEGER, user_agent TEXT, ja4h TEXT, mime TEXT
);
CREATE INDEX IF NOT EXISTS zhttp_ts ON zeek_http(ts);

CREATE TABLE IF NOT EXISTS zeek_notice (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, uid TEXT, note TEXT, msg TEXT, sub TEXT,
  src TEXT, dst TEXT, p INTEGER
);
CREATE INDEX IF NOT EXISTS znotice_ts ON zeek_notice(ts);

CREATE TABLE IF NOT EXISTS zeek_software (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, host TEXT, type TEXT, name TEXT, version TEXT
);
CREATE INDEX IF NOT EXISTS zsw_ts ON zeek_software(ts);

CREATE TABLE IF NOT EXISTS zeek_fp (
  kind TEXT NOT NULL, fp TEXT NOT NULL, host TEXT NOT NULL, mac TEXT,
  first_ts REAL, last_ts REAL, count INTEGER DEFAULT 0, sample TEXT, label TEXT,
  PRIMARY KEY (kind, fp, host)
);
CREATE INDEX IF NOT EXISTS zfp_first ON zeek_fp(first_ts);
CREATE INDEX IF NOT EXISTS zfp_last ON zeek_fp(last_ts);
"""

RETENTION = {
    "zeek_conn": ("ts", 7),
    "zeek_dns": ("ts", 7),
    "zeek_tls": ("ts", 30),
    "zeek_http": ("ts", 14),
    "zeek_notice": ("ts", 90),
    "zeek_software": ("ts", 90),
    "zeek_fp": ("last_ts", 180),
}

COLUMNS = {
    "zeek_conn": ["ts", "uid", "orig_h", "orig_p", "resp_h", "resp_p", "proto", "service", "duration",
                  "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state", "local_orig",
                  "local_resp", "history", "orig_mac", "resp_mac", "ja4t"],
    "zeek_dns": ["ts", "uid", "orig_h", "resp_h", "resp_p", "proto", "query", "qtype", "rcode",
                 "answers", "rtt"],
    "zeek_tls": ["ts", "uid", "orig_h", "resp_h", "resp_p", "sni", "version", "cipher", "established",
                 "ja4", "ja4s", "validation"],
    "zeek_http": ["ts", "uid", "orig_h", "resp_h", "resp_p", "method", "host", "uri", "status",
                  "user_agent", "ja4h", "mime"],
    "zeek_notice": ["ts", "uid", "note", "msg", "sub", "src", "dst", "p"],
    "zeek_software": ["ts", "host", "type", "name", "version"],
}

LOGS = ("conn", "dns", "ssl", "http", "notice", "software", "capture_loss", "stats")


def _b(v):
    return None if v is None else int(bool(v))


def _cut(s, n):
    return s if s is None or len(s) <= n else s[:n]


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return a.is_private or a.is_link_local


def load_mapping(path=MAPPING):
    """FoxIO ja4plus-mapping.csv -> {(kind, fp): label}."""
    out = {}
    try:
        with open(path, newline="") as f:
            for r in csv.DictReader(f):
                label = " / ".join(x for x in (r.get("Application"), r.get("Library"), r.get("Device"),
                                               r.get("OS")) if x)
                if not label:
                    continue
                for kind in ("ja4", "ja4s", "ja4h", "ja4x", "ja4t"):
                    fp = (r.get(kind) or "").strip()
                    if fp:
                        out.setdefault((kind, fp), label)
    except OSError:
        pass
    return out


# ---------------------------------------------------------------- record -> row
def conn_row(r):
    return {"ts": r.get("ts"), "uid": r.get("uid"), "orig_h": r.get("id.orig_h"),
            "orig_p": r.get("id.orig_p"), "resp_h": r.get("id.resp_h"), "resp_p": r.get("id.resp_p"),
            "proto": r.get("proto"), "service": r.get("service"), "duration": r.get("duration"),
            "orig_bytes": r.get("orig_bytes"), "resp_bytes": r.get("resp_bytes"),
            "orig_pkts": r.get("orig_pkts"), "resp_pkts": r.get("resp_pkts"),
            "conn_state": r.get("conn_state"), "local_orig": _b(r.get("local_orig")),
            "local_resp": _b(r.get("local_resp")), "history": r.get("history"),
            "orig_mac": r.get("orig_l2_addr"), "resp_mac": r.get("resp_l2_addr"),
            "ja4t": r.get("ja4t") or None}


def dns_row(r):
    ans = r.get("answers")
    return {"ts": r.get("ts"), "uid": r.get("uid"), "orig_h": r.get("id.orig_h"),
            "resp_h": r.get("id.resp_h"), "resp_p": r.get("id.resp_p"), "proto": r.get("proto"),
            "query": _cut(r.get("query"), 255), "qtype": r.get("qtype_name"), "rcode": r.get("rcode_name"),
            "answers": json.dumps(ans[:8]) if ans else None, "rtt": r.get("rtt")}


def tls_row(r):
    return {"ts": r.get("ts"), "uid": r.get("uid"), "orig_h": r.get("id.orig_h"),
            "resp_h": r.get("id.resp_h"), "resp_p": r.get("id.resp_p"),
            "sni": _cut(r.get("server_name"), 255), "version": r.get("version"), "cipher": r.get("cipher"),
            "established": _b(r.get("established")), "ja4": r.get("ja4") or None,
            "ja4s": r.get("ja4s") or None, "validation": r.get("validation_status")}


def http_row(r):
    return {"ts": r.get("ts"), "uid": r.get("uid"), "orig_h": r.get("id.orig_h"),
            "resp_h": r.get("id.resp_h"), "resp_p": r.get("id.resp_p"), "method": r.get("method"),
            "host": _cut(r.get("host"), 255), "uri": _cut(r.get("uri"), 512),
            "status": r.get("status_code"), "user_agent": _cut(r.get("user_agent"), 300),
            "ja4h": r.get("ja4h") or None, "mime": ",".join(r.get("resp_mime_types") or []) or None}


def notice_row(r):
    return {"ts": r.get("ts"), "uid": r.get("uid"), "note": r.get("note"), "msg": _cut(r.get("msg"), 500),
            "sub": _cut(r.get("sub"), 500), "src": r.get("src") or r.get("id.orig_h"),
            "dst": r.get("dst") or r.get("id.resp_h"), "p": r.get("p")}


def software_row(r):
    ver = r.get("unparsed_version") or ".".join(
        str(r[k]) for k in ("version.major", "version.minor", "version.minor2") if r.get(k) is not None)
    return {"ts": r.get("ts"), "host": r.get("host"), "type": r.get("software_type"),
            "name": _cut(r.get("name"), 200), "version": _cut(ver, 200)}


ROWS = {"conn": ("zeek_conn", conn_row), "dns": ("zeek_dns", dns_row), "ssl": ("zeek_tls", tls_row),
        "http": ("zeek_http", http_row), "notice": ("zeek_notice", notice_row),
        "software": ("zeek_software", software_row)}


def fingerprints(log, r, macs=None):
    """Yield (kind, fp, host, mac, sample) for the client side of a record."""
    host = r.get("id.orig_h")
    if not host:
        return
    mac = (macs or {}).get(r.get("uid"))
    if log == "ssl":
        if r.get("ja4"):
            yield "ja4", r["ja4"], host, mac, r.get("server_name")
    elif log == "http":
        if r.get("ja4h"):
            yield "ja4h", r["ja4h"], host, mac, _cut(r.get("user_agent") or r.get("host"), 200)
    elif log == "conn":
        if r.get("ja4t") and _private(host):
            yield "ja4t", r["ja4t"], host, r.get("orig_l2_addr"), "%s/%s" % (r.get("id.resp_p"), r.get("proto"))


# ---------------------------------------------------------------- store side
def init_schema(store):
    with store.lock:
        store.conn.executescript(SCHEMA)
        store.conn.commit()


def write(store, batch, fps):
    """batch: {table: [rows]}, fps: {(kind, fp, host): [mac, first, last, count, sample, label]}"""
    n = 0
    with store.lock:
        try:
            for table, rows in batch.items():
                if not rows:
                    continue
                cols = COLUMNS[table]
                store.conn.executemany(
                    "INSERT INTO %s (%s) VALUES (%s)" % (table, ",".join(cols), ",".join("?" * len(cols))),
                    [tuple(r.get(c) for c in cols) for r in rows])
                n += len(rows)
            if fps:
                store.conn.executemany(
                    "INSERT INTO zeek_fp (kind,fp,host,mac,first_ts,last_ts,count,sample,label) "
                    "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,fp,host) DO UPDATE SET "
                    "last_ts=max(last_ts, excluded.last_ts), count=count+excluded.count, "
                    "mac=coalesce(excluded.mac, mac), sample=coalesce(sample, excluded.sample), "
                    "label=coalesce(excluded.label, label)",
                    [k + tuple(v) for k, v in fps.items()])
            store.conn.commit()
        except Exception:
            store.conn.rollback()
            raise
    return n


def prune(store, now=None):
    now = now or time.time()
    out = {}
    with store.lock:
        for table, (col, days) in RETENTION.items():
            out[table] = store.conn.execute("DELETE FROM %s WHERE %s < ?" % (table, col),
                                            (now - days * 86400,)).rowcount
        store.conn.commit()
    return out


class ZeekTailer:
    def __init__(self, store, status, spool=SPOOL, offsets=OFFSETS, intel_matcher=None):
        self.store, self.status, self.spool = store, status, spool
        os.makedirs(offsets, exist_ok=True)
        self.tailers = {log: FileTailer(os.path.join(spool, log + ".log"),
                                        os.path.join(offsets, log + ".offset")) for log in LOGS}
        self.mapping = load_mapping()
        self.intel = intel_matcher
        self.macs = {}  # uid -> client MAC, from conn records (ssl/http lines carry only the uid)
        init_schema(store)

    def _label(self, kind, fp):
        return self.mapping.get((kind, fp))

    def poll(self):
        batch, fps, n = {t: [] for t, _ in ROWS.values()}, {}, 0
        for log in LOGS:  # conn first, so uid->MAC is known for ssl/http in the same pass
            t = self.tailers[log]
            for line in t.read_lines():
                line = line.strip()
                if not line or line[:1] != b"{":
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    self.status.bump("zeek", "bad_json")
                    continue
                n += 1
                self.status.bump("zeek", log)
                if log == "capture_loss":
                    self.status.set_info("zeek_capture_loss", {
                        "ts": r.get("ts"), "percent_lost": r.get("percent_lost"),
                        "gaps": r.get("gaps"), "acks": r.get("acks")})
                    continue
                if log == "stats":
                    self.status.set_info("zeek_stats", {
                        k: r.get(k) for k in ("ts", "mem", "pkts_proc", "bytes_recv", "pkts_dropped",
                                              "pkts_link", "pkt_lag", "active_tcp_conns",
                                              "active_udp_conns")})
                    continue
                if log == "conn" and r.get("orig_l2_addr"):
                    if len(self.macs) > 200000:
                        self.macs.clear()
                    self.macs[r.get("uid")] = r["orig_l2_addr"]
                table, fn = ROWS[log]
                batch[table].append(fn(r))
                for kind, fp, host, mac, sample in fingerprints(log, r, self.macs):
                    ts = r.get("ts") or time.time()
                    v = fps.get((kind, fp, host))
                    if v is None:
                        fps[(kind, fp, host)] = [mac, ts, ts, 1, sample, self._label(kind, fp)]
                    else:
                        v[0] = v[0] or mac
                        v[1], v[2], v[3] = min(v[1], ts), max(v[2], ts), v[3] + 1
                if self.intel and log in ("conn", "dns", "ssl"):
                    try:
                        self.intel(log, r)
                    except Exception as e:
                        self.status.error("intel", "zeek match: %s" % e)
        if n:
            try:
                write(self.store, batch, fps)
                self.status.bump("zeek", "rows", sum(len(v) for v in batch.values()))
                self.status.seen("zeek")
            except Exception as e:
                self.status.error("zeek", "write failed: %s" % e)
                return 0
        for t in self.tailers.values():
            t.save_offset()
        return n

    def close(self):
        for t in self.tailers.values():
            t.close()


def make_zeek_intel_matcher(store, status, intel_mod=None):
    """Remote IPs (conn) and queried / SNI domains against the threat-intel indicators."""
    from .syslog_server import _is_local
    if intel_mod is None:
        from . import intel as intel_mod
    cache = {}

    def lookup(key, fn):
        hits = cache.get(key)
        if hits is None:
            if len(cache) > 50000:
                cache.clear()
            hits = cache[key] = fn(key)
        return hits

    def match(log, r):
        o, d = r.get("id.orig_h"), r.get("id.resp_h")
        local = o if _is_local(o) else None
        if log == "conn":
            for remote in (d, o):
                if not remote or _is_local(remote):
                    continue
                for h in lookup(remote, intel_mod.ip_intel):
                    store.add_intel_hit(remote, h.get("kind"), h["feed"], h.get("detail"),
                                        local_ip=local, remote_ip=remote, source="zeek")
                    status.bump("intel", "hits")
            return
        dom = r.get("query") if log == "dns" else r.get("server_name")
        if dom and hasattr(intel_mod, "domain_intel"):
            for h in lookup("d:" + dom.lower(), lambda k: intel_mod.domain_intel(k[2:])):
                store.add_intel_hit(dom.lower(), h.get("kind"), h["feed"], h.get("detail"),
                                    local_ip=local, remote_ip=d, source="zeek-" + log)
                status.bump("intel", "hits")
    return match
