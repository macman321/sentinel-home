"""Threat-intel feeds plus free geo/ASN, downloaded into <data>/intel/ (threat_intel.enabled; off by default).

Nothing here is shipped with the project: every list and database is downloaded by YOUR installation from
its publisher, under that publisher's terms (see THIRD_PARTY.md). To use a MaxMind GeoLite2 database instead
of DB-IP, save it as <data>/intel/dbip-city-lite.mmdb (same .mmdb format) and set threat_intel.geoip: false.

Feeds (conditional GET with ETag / If-Modified-Since, refreshed daily):
  feodo      abuse.ch Feodo Tracker "recommended" botnet C2 IP list (no key)
  spamhaus   Spamhaus DROP v4 (+v6) JSON lines (no key)
  urlhaus    abuse.ch URLhaus recent malware URLs -> hostnames (NEEDS Auth-Key)
  threatfox  abuse.ch ThreatFox recent IOCs, ip:port + domain (NEEDS Auth-Key)
  dbip       DB-IP Lite country + ASN mmdb, monthly (no key, CC BY 4.0)
  iptoasn    iptoasn.com ip2asn-v4.tsv.gz, only used if the DB-IP ASN db is missing

URLhaus and ThreatFox need a free abuse.ch Auth-Key; Feodo Tracker and Spamhaus DROP do not.
Put the key in .env under the variable named by threat_intel.abusech_key_env (default
ABUSECH_AUTH_KEY). Without a key, those two feeds are skipped and reported as
"needs_auth_key" in the status file.

Lookups (safe to import from the dashboard; read-only, lazy, auto-reload on change):
    from ingest.intel import ip_intel, domain_intel, geo
"""
import bisect
import csv
import datetime as _dt
import gzip
import io
import ipaddress
import json
import os
import shutil
import threading
import time
from urllib.parse import urlsplit

from . import DATA_DIR, PROJECT

INTEL_DIR = os.path.join(DATA_DIR, "intel")
CENTROIDS = os.path.join(PROJECT, "ingest", "data", "country_centroids.json")
UA = "sentinel-home/0.1 (self-hosted home dashboard)"
DAY = 86400

FEEDS = {
    "feodo": {"url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
              "file": "feodo_ipblocklist_recommended.txt", "every": DAY},
    # Full list = recommended + older C2s still tracked (superset, small).
    "feodo_full": {"url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
                   "file": "feodo_ipblocklist.txt", "every": DAY},
    "spamhaus_drop_v4": {"url": "https://www.spamhaus.org/drop/drop_v4.json",
                         "fallback": "https://www.spamhaus.org/drop/drop.txt",
                         "file": "spamhaus_drop_v4.json", "every": DAY},
    "spamhaus_drop_v6": {"url": "https://www.spamhaus.org/drop/drop_v6.json",
                         "file": "spamhaus_drop_v6.json", "every": DAY},
    # Needs Auth-Key (abuse.ch, 2025+). The v1 API endpoints are documented on the
    # urlhaus/threatfox API pages. The response shape is UNVERIFIED without a key.
    "urlhaus": {"url": "https://urlhaus-api.abuse.ch/v1/urls/recent/", "method": "GET",
                "file": "urlhaus_recent.json", "every": DAY, "auth": True},
    "threatfox": {"url": "https://threatfox-api.abuse.ch/api/v1/", "method": "POST",
                  "body": {"query": "get_iocs", "days": 7},
                  "file": "threatfox_recent.json", "every": DAY, "auth": True},
}


# --------------------------------------------------------------------------
# download plumbing
# --------------------------------------------------------------------------
def _meta_path():
    return os.path.join(INTEL_DIR, "meta.json")


def load_meta():
    try:
        with open(_meta_path()) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_meta(meta):
    os.makedirs(INTEL_DIR, exist_ok=True)
    tmp = _meta_path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
    os.replace(tmp, _meta_path())


def abusech_key():
    from sentinel_home import config
    return config.secret(config.get()["threat_intel"]["abusech_key_env"])


def fetch(url, dest, meta_entry, method="GET", body=None, headers=None, timeout=60):
    """Conditional download into dest (atomic). Returns (status, http_code).

    status: 'updated' | 'not_modified' | 'error:<msg>'
    """
    import requests
    h = {"User-Agent": UA}
    h.update(headers or {})
    if os.path.exists(dest):
        if meta_entry.get("etag"):
            h["If-None-Match"] = meta_entry["etag"]
        if meta_entry.get("last_modified"):
            h["If-Modified-Since"] = meta_entry["last_modified"]
    try:
        if method == "POST":
            r = requests.post(url, json=body, headers=h, timeout=timeout, stream=True)
        else:
            r = requests.get(url, headers=h, timeout=timeout, stream=True)
    except Exception as e:  # network down etc.
        return "error:%s" % type(e).__name__, None
    if r.status_code == 304:
        return "not_modified", 304
    if r.status_code != 200:
        return "error:http %d" % r.status_code, r.status_code
    tmp = dest + ".part"
    with open(tmp, "wb") as f:
        for chunk in r.iter_content(1 << 16):
            f.write(chunk)
    if os.path.getsize(tmp) == 0:
        os.unlink(tmp)
        return "error:empty body", 200
    os.replace(tmp, dest)
    meta_entry["etag"] = r.headers.get("ETag")
    meta_entry["last_modified"] = r.headers.get("Last-Modified")
    meta_entry["url"] = url
    return "updated", 200


def _month_candidates(now=None):
    d = _dt.datetime.utcfromtimestamp(now or time.time())
    cur = d.strftime("%Y-%m")
    prev = (d.replace(day=1) - _dt.timedelta(days=1)).strftime("%Y-%m")
    return [cur, prev]


def refresh_dbip(meta, force=False, now=None):
    """DB-IP Lite country + asn mmdb. Tries this month, then last month."""
    out = {}
    for kind in ("country", "asn"):
        name = "dbip_%s" % kind
        dest = os.path.join(INTEL_DIR, "dbip-%s-lite.mmdb" % kind)
        ent = meta.setdefault(name, {})
        if not force and os.path.exists(dest) and time.time() - ent.get("checked", 0) < DAY:
            out[name] = "fresh"
            continue
        status = "error:no month available"
        for month in _month_candidates(now):
            if ent.get("month") == month and os.path.exists(dest):
                status = "not_modified"
                break
            url = "https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz" % (kind, month)
            gz = dest + ".gz"
            sub = {} if ent.get("month") != month else ent
            st, code = fetch(url, gz, sub, timeout=300)
            if st == "updated":
                try:
                    with gzip.open(gz, "rb") as fi, open(dest + ".tmp", "wb") as fo:
                        shutil.copyfileobj(fi, fo)
                    os.replace(dest + ".tmp", dest)
                    os.unlink(gz)
                    ent.update(sub, month=month)
                    status = "updated"
                except (OSError, EOFError) as e:
                    status = "error:gunzip %s" % e
                break
            if st == "not_modified":
                status = st
                break
            status = st  # 404 for a not-yet-published month: try previous
        ent["checked"] = time.time()
        ent["status"] = status
        out[name] = status
    return out


def refresh_iptoasn(meta, force=False):
    dest = os.path.join(INTEL_DIR, "ip2asn-v4.tsv.gz")
    ent = meta.setdefault("iptoasn", {})
    if not force and os.path.exists(dest) and time.time() - ent.get("checked", 0) < DAY:
        return "fresh"
    st, _ = fetch("https://iptoasn.com/data/ip2asn-v4.tsv.gz", dest, ent, timeout=300)
    ent["checked"] = time.time()
    ent["status"] = st
    return st


def refresh_all(force=False, include_iptoasn=None, log=print):
    """Download or refresh every feed that's due. Returns {feed: status}."""
    os.makedirs(INTEL_DIR, exist_ok=True)
    meta = load_meta()
    results = {}
    key = abusech_key()
    for name, spec in FEEDS.items():
        ent = meta.setdefault(name, {})
        dest = os.path.join(INTEL_DIR, spec["file"])
        if not force and os.path.exists(dest) and time.time() - ent.get("checked", 0) < spec["every"]:
            results[name] = "fresh"
            continue
        if spec.get("auth") and not key:
            ent["status"] = results[name] = "skipped:needs_auth_key"
            ent["checked"] = time.time()
            continue
        headers = {"Auth-Key": key} if spec.get("auth") else None
        st, code = fetch(spec["url"], dest, ent, method=spec.get("method", "GET"),
                         body=spec.get("body"), headers=headers)
        if st.startswith("error") and spec.get("fallback"):
            alt = dest.replace(".json", ".txt")
            st2, _ = fetch(spec["fallback"], alt, ent.setdefault("fallback", {}))
            st = "fallback:" + st2 if not st2.startswith("error") else st
        if spec.get("auth") and code in (401, 403):
            st = "skipped:auth_key_rejected"
        ent["status"] = results[name] = st
        ent["checked"] = time.time()
    from sentinel_home import config
    geoip = bool(config.get()["threat_intel"]["geoip"])
    if geoip:
        results.update(refresh_dbip(meta, force=force))
    want_iptoasn = include_iptoasn
    if want_iptoasn is None:
        want_iptoasn = geoip and not os.path.exists(os.path.join(INTEL_DIR, "dbip-asn-lite.mmdb"))
    if want_iptoasn:
        results["iptoasn"] = refresh_iptoasn(meta, force=force)
    meta["_last_refresh"] = time.time()
    save_meta(meta)
    reset_cache()
    return results


# --------------------------------------------------------------------------
# indicator database
# --------------------------------------------------------------------------
class _Ranges:
    """Sorted non-overlapping-ish CIDR ranges per IP version, matched with bisect."""

    def __init__(self):
        self.items = {4: [], 6: []}

    def add(self, cidr, info):
        try:
            n = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            return False
        self.items[n.version].append((int(n.network_address), int(n.broadcast_address), info))
        return True

    def freeze(self):
        for v in (4, 6):
            self.items[v].sort(key=lambda t: t[0])
        self.starts = {v: [t[0] for t in self.items[v]] for v in (4, 6)}
        # running max of range ends for overlap-safe lookup
        self.maxend = {}
        for v in (4, 6):
            m, acc = -1, []
            for t in self.items[v]:
                m = max(m, t[1])
                acc.append(m)
            self.maxend[v] = acc

    def lookup(self, ip):
        a = ipaddress.ip_address(ip)
        x, v = int(a), a.version
        i = bisect.bisect_right(self.starts[v], x) - 1
        out = []
        while i >= 0 and self.maxend[v][i] >= x:
            s, e, info = self.items[v][i]
            if s <= x <= e:
                out.append(info)
            i -= 1
        return out

    def __len__(self):
        return len(self.items[4]) + len(self.items[6])


class IntelDB:
    def __init__(self, intel_dir=INTEL_DIR):
        self.dir = intel_dir
        self.ips = {}        # ip -> [hit]
        self.ranges = _Ranges()
        self.domains = {}    # domain -> [hit]
        self.counts = {}
        self._country = self._asn = None
        self._iptoasn = None
        self._centroids = None
        self._load()

    def _p(self, name):
        return os.path.join(self.dir, name)

    def _add_ip(self, ip, hit):
        self.ips.setdefault(ip, []).append(hit)

    def _add_domain(self, d, hit):
        d = d.strip().rstrip(".").lower()
        if d:
            self.domains.setdefault(d, []).append(hit)

    def _load(self):
        c = self.counts
        # Feodo
        feodo = {}
        for key, label in (("feodo_full", "Feodo Tracker botnet C2"),
                           ("feodo", "Feodo Tracker botnet C2 (recommended/active)")):
            try:
                with open(self._p(FEEDS[key]["file"])) as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            feodo[line.split(",")[0]] = label  # recommended label wins
            except OSError:
                pass
        for ip, label in feodo.items():
            self._add_ip(ip, {"feed": "feodo", "kind": "ip", "detail": label})
        c["feodo"] = len(feodo)
        # Spamhaus DROP (json lines; txt fallback)
        for v in ("v4", "v6"):
            n = 0
            path = self._p("spamhaus_drop_%s.json" % v)
            try:
                with open(path) as f:
                    for line in f:
                        try:
                            o = json.loads(line)
                        except ValueError:
                            continue
                        if o.get("cidr") and self.ranges.add(o["cidr"], {
                                "feed": "spamhaus_drop", "kind": "cidr", "indicator": o["cidr"],
                                "detail": "Spamhaus DROP %s" % o.get("sblid", "")}):
                            n += 1
            except OSError:
                txt = path.replace(".json", ".txt")
                try:
                    with open(txt) as f:
                        for line in f:
                            line = line.split(";")[0].strip()
                            if line and self.ranges.add(line, {"feed": "spamhaus_drop",
                                                               "kind": "cidr", "indicator": line,
                                                               "detail": "Spamhaus DROP"}):
                                n += 1
                except OSError:
                    pass
            c["spamhaus_drop_" + v] = n
        self.ranges.freeze()
        # URLhaus (API JSON: {"urls":[{"url":...,"host":...,"threat":...}]})
        n = 0
        try:
            with open(self._p(FEEDS["urlhaus"]["file"])) as f:
                data = json.load(f)
            for u in data.get("urls") or []:
                host = u.get("host") or urlsplit(u.get("url", "")).hostname
                if not host:
                    continue
                hit = {"feed": "urlhaus", "kind": "domain", "detail": "URLhaus %s %s" % (
                    u.get("threat", ""), u.get("url_status", ""))}
                if _isip(host):
                    self._add_ip(host, dict(hit, kind="ip"))
                else:
                    self._add_domain(host, hit)
                n += 1
        except (OSError, ValueError):
            pass
        c["urlhaus"] = n
        # ThreatFox (API JSON: {"query_status":"ok","data":[{ioc, ioc_type, malware_printable, threat_type}]})
        n = 0
        try:
            with open(self._p(FEEDS["threatfox"]["file"])) as f:
                data = json.load(f)
            for i in data.get("data") or []:
                ioc, t = i.get("ioc", ""), i.get("ioc_type", "")
                det = "ThreatFox %s (%s)" % (i.get("malware_printable", ""), i.get("threat_type", ""))
                if t == "ip:port":
                    ip, _, port = ioc.rpartition(":")
                    self._add_ip(ip.strip("[]"), {"feed": "threatfox", "kind": "ip:port",
                                                  "port": int(port) if port.isdigit() else None,
                                                  "detail": det})
                    n += 1
                elif t == "domain":
                    self._add_domain(ioc, {"feed": "threatfox", "kind": "domain", "detail": det})
                    n += 1
                elif t == "url":
                    h = urlsplit(ioc).hostname
                    if h and not _isip(h):
                        self._add_domain(h, {"feed": "threatfox", "kind": "url-host", "detail": det})
                        n += 1
        except (OSError, ValueError):
            pass
        c["threatfox"] = n
        c["ip_indicators"] = len(self.ips)
        c["cidr_ranges"] = len(self.ranges)
        c["domain_indicators"] = len(self.domains)

    # ----- lookups -----
    def ip_intel(self, ip):
        try:
            ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return []
        hits = [dict(h, indicator=ip) for h in self.ips.get(ip, [])]
        hits += [dict(h) for h in self.ranges.lookup(ip)]
        return hits

    def domain_intel(self, name):
        if not name:
            return []
        d = name.strip().rstrip(".").lower()
        hits = []
        parts = d.split(".")
        for i in range(len(parts) - 1):  # exact name, then each parent domain
            cand = ".".join(parts[i:])
            for h in self.domains.get(cand, []):
                hits.append(dict(h, indicator=cand, match="exact" if i == 0 else "parent"))
        return hits

    def _open_mmdb(self, which):
        import maxminddb
        p = self._p("dbip-%s-lite.mmdb" % which)
        if os.path.exists(p):
            return maxminddb.open_database(p)
        return None

    def centroids(self):
        if self._centroids is None:
            try:
                with open(CENTROIDS) as f:
                    self._centroids = json.load(f)["centroids"]
            except (OSError, ValueError, KeyError):
                self._centroids = {}
        return self._centroids

    def geo(self, ip):
        out = {"ip": ip, "country": None, "cc": None, "asn": None, "as_org": None,
               "lat": None, "lon": None, "private": False}
        try:
            a = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return out
        if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved:
            out["private"] = True
            return out
        if self._country is None:
            # City DB (DB-IP Lite, CC-BY) carries lat/lon + city; fall back to country DB + centroid.
            self._country = self._open_mmdb("city") or self._open_mmdb("country") or False
        if self._asn is None:
            self._asn = self._open_mmdb("asn") or False
        if self._country:
            r = self._country.get(ip) or {}
            cty = r.get("country") or {}
            out["cc"] = cty.get("iso_code")
            out["country"] = (cty.get("names") or {}).get("en")
            city = (r.get("city") or {}).get("names") or {}
            out["city"] = city.get("en")
            loc = r.get("location") or {}
            out["lat"], out["lon"] = loc.get("latitude"), loc.get("longitude")
            if out["lat"] is not None:
                out["latlon_source"] = "city"
        if self._asn:
            r = self._asn.get(ip) or {}
            out["asn"] = r.get("autonomous_system_number")
            out["as_org"] = r.get("autonomous_system_organization")
        elif a.version == 4:
            hit = self._iptoasn_lookup(int(a))
            if hit:
                out["asn"], cc, out["as_org"] = hit
                out["cc"] = out["cc"] or (cc if cc not in ("None", "") else None)
        if out["cc"] and out["lat"] is None:
            c = self.centroids().get(out["cc"])
            if c:
                out["lat"], out["lon"] = c["lat"], c["lon"]
                out["latlon_source"] = "country_centroid"
                out["country"] = out["country"] or c.get("name")
        return out

    def _iptoasn_lookup(self, x):
        if self._iptoasn is None:
            self._iptoasn = False
            p = self._p("ip2asn-v4.tsv.gz")
            if os.path.exists(p):
                starts, rows = [], []
                with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
                    for row in csv.reader(f, delimiter="\t"):
                        if len(row) < 5 or row[2] == "0":
                            continue
                        starts.append(int(ipaddress.IPv4Address(row[0])))
                        rows.append((int(ipaddress.IPv4Address(row[1])), int(row[2]), row[3], row[4]))
                self._iptoasn = (starts, rows)
        if not self._iptoasn:
            return None
        starts, rows = self._iptoasn
        i = bisect.bisect_right(starts, x) - 1
        if i >= 0 and rows[i][0] >= x:
            return rows[i][1], rows[i][2], rows[i][3]
        return None


def _isip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# module-level singleton with mtime-based reload
# --------------------------------------------------------------------------
_db = None
_db_sig = None
_db_lock = threading.Lock()


def _sig():
    try:
        return tuple(sorted((n, os.path.getmtime(os.path.join(INTEL_DIR, n)))
                            for n in os.listdir(INTEL_DIR) if not n.endswith((".part", ".tmp"))))
    except OSError:
        return ()


_db_checked = 0.0


def get_db():
    """Cached IntelDB. Re-checks file mtimes at most every 30 s."""
    global _db, _db_sig, _db_checked
    now = time.time()
    with _db_lock:
        if _db is not None and now - _db_checked < 30:
            return _db
        s = _sig()
        _db_checked = now
        if _db is None or s != _db_sig:
            _db = IntelDB()
            _db_sig = s
        return _db


def reset_cache():
    global _db, _db_sig, _db_checked
    with _db_lock:
        _db = None
        _db_sig = None
        _db_checked = 0.0


def ip_intel(ip):
    return get_db().ip_intel(ip)


def domain_intel(name):
    return get_db().domain_intel(name)


def geo(ip):
    return get_db().geo(ip)


def summary():
    db = get_db()
    meta = load_meta()
    return {"counts": db.counts,
            "feeds": {k: {"status": v.get("status"), "checked": v.get("checked"),
                          "month": v.get("month")}
                      for k, v in meta.items() if isinstance(v, dict)},
            "last_refresh": meta.get("_last_refresh")}


if __name__ == "__main__":
    import sys
    res = refresh_all(force="--force" in sys.argv)
    print(json.dumps(res, indent=1))
    print(json.dumps(summary()["counts"], indent=1))
