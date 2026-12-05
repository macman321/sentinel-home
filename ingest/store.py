"""SQLite (WAL) telemetry store. One writer process (python -m ingest).

Readers (the Flask app) should open it with
``sqlite3.connect("file:data/telemetry.sqlite?mode=ro", uri=True)``.
All timestamps are unix epoch seconds (REAL). flows_minute.minute is
epoch seconds floored to the minute (INTEGER).
"""
import os
import sqlite3
import threading
import time

from . import DATA_DIR

DEFAULT_PATH = os.path.join(DATA_DIR, "telemetry.sqlite")

SCHEMA = """
CREATE TABLE IF NOT EXISTS fw_events (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL, action TEXT, iface TEXT, dir TEXT, proto TEXT,
  src TEXT, sport INTEGER, dst TEXT, dport INTEGER, len INTEGER,
  rule TEXT, tracker TEXT, ipver INTEGER, reason TEXT, host TEXT
);
CREATE INDEX IF NOT EXISTS fw_ts ON fw_events(ts);
CREATE INDEX IF NOT EXISTS fw_src_ts ON fw_events(src, ts);
CREATE INDEX IF NOT EXISTS fw_dst_ts ON fw_events(dst, ts);
CREATE INDEX IF NOT EXISTS fw_action_ts ON fw_events(action, ts);

CREATE TABLE IF NOT EXISTS dns_queries (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL, client_ip TEXT, qname TEXT, qtype TEXT, rcode TEXT,
  blocked INTEGER DEFAULT 0, kind TEXT, answer TEXT, host TEXT
);
CREATE INDEX IF NOT EXISTS dns_ts ON dns_queries(ts);
CREATE INDEX IF NOT EXISTS dns_client_ts ON dns_queries(client_ip, ts);
CREATE INDEX IF NOT EXISTS dns_qname ON dns_queries(qname);

CREATE TABLE IF NOT EXISTS ids_alerts (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL, sid INTEGER, rev INTEGER, gid INTEGER, msg TEXT, category TEXT,
  severity INTEGER, src TEXT, sport INTEGER, dst TEXT, dport INTEGER,
  proto TEXT, action TEXT, raw TEXT, host TEXT
);
CREATE INDEX IF NOT EXISTS ids_ts ON ids_alerts(ts);
CREATE INDEX IF NOT EXISTS ids_sid ON ids_alerts(sid);
CREATE INDEX IF NOT EXISTS ids_src_ts ON ids_alerts(src, ts);

CREATE TABLE IF NOT EXISTS dhcp_leases (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL, mac TEXT, ip TEXT, hostname TEXT, event TEXT,
  fingerprint TEXT, vendor_class TEXT, server TEXT, iface TEXT, host TEXT
);
CREATE INDEX IF NOT EXISTS dhcp_ts ON dhcp_leases(ts);
CREATE INDEX IF NOT EXISTS dhcp_mac_ts ON dhcp_leases(mac, ts);
CREATE INDEX IF NOT EXISTS dhcp_ip_ts ON dhcp_leases(ip, ts);

CREATE TABLE IF NOT EXISTS flows_minute (
  minute INTEGER NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL,
  dport INTEGER NOT NULL, proto TEXT NOT NULL,
  bytes INTEGER DEFAULT 0, packets INTEGER DEFAULT 0, flows INTEGER DEFAULT 0,
  PRIMARY KEY (minute, src, dst, dport, proto)
);
CREATE INDEX IF NOT EXISTS flows_src_min ON flows_minute(src, minute);
CREATE INDEX IF NOT EXISTS flows_dst_min ON flows_minute(dst, minute);

-- Threat-intel matches seen in live telemetry (deduped per indicator/source/day)
CREATE TABLE IF NOT EXISTS intel_hits (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL, first_ts REAL, indicator TEXT NOT NULL, kind TEXT,
  feed TEXT NOT NULL, detail TEXT, local_ip TEXT, remote_ip TEXT,
  source TEXT, day TEXT NOT NULL, count INTEGER DEFAULT 1,
  UNIQUE (indicator, feed, local_ip, day)
);
CREATE INDEX IF NOT EXISTS intel_ts ON intel_hits(ts);
CREATE INDEX IF NOT EXISTS intel_local ON intel_hits(local_ip, ts);

CREATE TABLE IF NOT EXISTS device_events (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL, peer TEXT, app TEXT, severity INTEGER, kind TEXT, port TEXT, msg TEXT, host TEXT
);
CREATE INDEX IF NOT EXISTS devev_ts ON device_events(ts);
CREATE INDEX IF NOT EXISTS devev_kind_ts ON device_events(kind, ts);

CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""

# table -> (time column, days kept)
RETENTION = {
    "fw_events": ("ts", 14),
    "dns_queries": ("ts", 14),
    "dhcp_leases": ("ts", 90),
    "flows_minute": ("minute", 30),
    "ids_alerts": ("ts", 90),
    "intel_hits": ("ts", 90),
    "device_events": ("ts", 90),
}

COLUMNS = {
    "device_events": ["ts", "peer", "app", "severity", "kind", "port", "msg", "host"],
    "fw_events": ["ts", "action", "iface", "dir", "proto", "src", "sport", "dst", "dport",
                  "len", "rule", "tracker", "ipver", "reason", "host"],
    "dns_queries": ["ts", "client_ip", "qname", "qtype", "rcode", "blocked", "kind",
                    "answer", "host"],
    "ids_alerts": ["ts", "sid", "rev", "gid", "msg", "category", "severity", "src", "sport",
                   "dst", "dport", "proto", "action", "raw", "host"],
    "dhcp_leases": ["ts", "mac", "ip", "hostname", "event", "fingerprint", "vendor_class",
                    "server", "iface", "host"],
}


class Store:
    """Thread-safe single-connection writer."""

    def __init__(self, path=DEFAULT_PATH):
        self.path = path
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=10000")
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self.lock = threading.Lock()

    def close(self):
        with self.lock:
            self.conn.close()

    # ---------- writes ----------
    def insert_many(self, table, rows):
        """rows: list of dicts. Unknown keys ignored, missing keys NULL."""
        if not rows:
            return 0
        cols = COLUMNS[table]
        sql = "INSERT INTO %s (%s) VALUES (%s)" % (table, ",".join(cols), ",".join("?" * len(cols)))
        vals = [tuple(r.get(c) for c in cols) for r in rows]
        with self.lock:
            self.conn.executemany(sql, vals)
            self.conn.commit()
        return len(vals)

    def write_batch(self, batch):
        """batch: {table: [rows]} written in one transaction."""
        n = 0
        with self.lock:
            try:
                for table, rows in batch.items():
                    if not rows:
                        continue
                    cols = COLUMNS[table]
                    sql = "INSERT INTO %s (%s) VALUES (%s)" % (
                        table, ",".join(cols), ",".join("?" * len(cols)))
                    self.conn.executemany(sql, [tuple(r.get(c) for c in cols) for r in rows])
                    n += len(rows)
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise
        return n

    def upsert_flows(self, agg):
        """agg: {(minute, src, dst, dport, proto): [bytes, packets, flows]}"""
        if not agg:
            return 0
        sql = ("INSERT INTO flows_minute (minute,src,dst,dport,proto,bytes,packets,flows) "
               "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(minute,src,dst,dport,proto) DO UPDATE SET "
               "bytes=bytes+excluded.bytes, packets=packets+excluded.packets, "
               "flows=flows+excluded.flows")
        vals = [k + tuple(v) for k, v in agg.items()]
        with self.lock:
            self.conn.executemany(sql, vals)
            self.conn.commit()
        return len(vals)

    def add_intel_hit(self, indicator, kind, feed, detail=None, local_ip=None,
                      remote_ip=None, source=None, ts=None):
        ts = ts or time.time()
        day = time.strftime("%Y-%m-%d", time.gmtime(ts))
        with self.lock:
            self.conn.execute(
                "INSERT INTO intel_hits (ts,first_ts,indicator,kind,feed,detail,local_ip,remote_ip,"
                "source,day) VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(indicator,feed,local_ip,day) DO UPDATE SET ts=excluded.ts, "
                "count=count+1",
                (ts, ts, indicator, kind, feed, detail, local_ip or "", remote_ip, source, day))
            self.conn.commit()

    def set_meta(self, k, v):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO meta (k,v) VALUES (?,?)", (k, str(v)))
            self.conn.commit()

    def prune(self, now=None):
        now = now or time.time()
        out = {}
        with self.lock:
            for table, (col, days) in RETENTION.items():
                cur = self.conn.execute("DELETE FROM %s WHERE %s < ?" % (table, col),
                                        (now - days * 86400,))
                out[table] = cur.rowcount
            self.conn.commit()
        return out

    # ---------- reads (for tests / tools) ----------
    def query(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            names = [d[0] for d in cur.description]
            return [dict(zip(names, r)) for r in cur.fetchall()]

    def count(self, table):
        return self.query("SELECT COUNT(*) AS n FROM %s" % table)[0]["n"]
