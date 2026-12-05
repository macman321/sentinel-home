"""Shared feed-health counters, dumped to data/ingest_status.json.

Every component calls status.bump(source, key) / status.seen(source) /
status.error(source, msg). The file is rewritten atomically, so the dashboard
can read it at any time.
"""
import collections
import json
import os
import threading
import time


class Status:
    def __init__(self, path=None):
        self.path = path
        self.started = time.time()
        self._lock = threading.Lock()
        self.sources = collections.defaultdict(lambda: {"counters": collections.Counter(),
                                                        "last_seen": None, "last_error": None})
        self.info = {}
        self.errors = collections.deque(maxlen=50)
        self.unknown_samples = collections.deque(maxlen=20)

    def bump(self, source, key="count", n=1):
        with self._lock:
            self.sources[source]["counters"][key] += n

    def seen(self, source, ts=None):
        with self._lock:
            self.sources[source]["last_seen"] = ts or time.time()

    def error(self, source, msg):
        msg = str(msg)[:500]
        now = time.time()
        with self._lock:
            s = self.sources[source]
            s["counters"]["errors"] += 1
            s["last_error"] = {"ts": now, "msg": msg}
            self.errors.append({"ts": now, "source": source, "msg": msg})

    def set_info(self, key, value):
        with self._lock:
            self.info[key] = value

    def counter(self, source, key="count"):
        with self._lock:
            return self.sources[source]["counters"].get(key, 0)

    def snapshot(self):
        now = time.time()
        with self._lock:
            src = {}
            for name, s in self.sources.items():
                ls = s["last_seen"]
                src[name] = {
                    "counters": dict(s["counters"]),
                    "last_seen": ls,
                    "age_s": round(now - ls, 1) if ls else None,
                    "last_error": s["last_error"],
                }
            return {
                "updated": now,
                "started": self.started,
                "uptime_s": round(now - self.started, 1),
                "pid": os.getpid(),
                "sources": src,
                "info": json.loads(json.dumps(self.info, default=str)),
                "recent_errors": list(self.errors),
                "unknown_samples": list(self.unknown_samples),
            }

    def write(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.snapshot(), f, indent=1, default=str)
        os.replace(tmp, self.path)
