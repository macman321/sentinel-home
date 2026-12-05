"""Syslog framing and OPNsense program parsers.

Pure functions, no I/O, so they're easy to test with fixture lines.

UNCERTAINTY NOTES (written against documented formats; check against your own firewall's log lines):
* filterlog: field order follows the documented pfSense/OPNsense filterlog CSV
  (rule, subrule, anchor, label/tracker, iface, reason, action, dir, ipver, ...).
  The IPv6 header order "class, flowlabel, hoplimit, protoname, protonum" is
  per the pfSense docs; we detect name vs number defensively in case it's swapped.
* unbound: supports log-queries ("info: <ip> <name>. <type> <class>"), log-replies
  ("... <rcode> <time> <cached> <size>"), log-tag-queryreply ("query:"/"reply:")
  and log-local-actions ("info: <zone> <action> <ip>@<port> <name> <type> <class>").
  OPNsense's DNSBL blocks are logged by its python module into a local DB, not
  syslog, so `blocked` is only set from local-action lines, a 0.0.0.0/:: answer,
  or an unbound "always_*" / "deny" / "refuse" action.
* suricata: fast.log-style syslog alert, optional [Drop]/[wDrop] prefix, or an
  EVE JSON body (OPNsense "Enable eve syslog output" sends JSON).
* dnsmasq-dhcp: with `log-dhcp` lines carry a numeric transaction-id prefix;
  "vendor class:" / "requested options:" / "client provides name:" are joined to
  the DHCPACK of the same xid.
* kea-dhcp4: DHCP4_LEASE_ALLOC / DHCP4_LEASE_ADVERT / DHCP4_RELEASE /
  DHCP4_DECLINE / DHCP4_INIT_REBOOT / DHCP4_LEASE_REUSE log ids.
  Message wording varies a little between Kea releases, so regexes are loose.
"""
import calendar
import datetime as _dt
import ipaddress
import json
import os
import re
import time

# --------------------------------------------------------------------------
# syslog framing
# --------------------------------------------------------------------------
_PRI = re.compile(r"^<(\d{1,3})>")
_5424 = re.compile(
    r"^(?P<ver>\d{1,2}) (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<pid>\S+) (?P<msgid>\S+) ?"
    r"(?P<rest>.*)$", re.S)
_3164_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)(?:\.\d+)? (?P<rest>.*)$", re.S)
_ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (?P<rest>.*)$", re.S)
_TAG = re.compile(r"^(?P<app>[A-Za-z0-9_./\-]+)(?:\[(?P<pid>[^\]]*)\])?:\s?(?P<msg>.*)$", re.S)


def parse_iso(ts):
    try:
        s = ts.replace("Z", "+00:00")
        s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s)  # Suricata "-0400" -> "-04:00" (py3.9)
        m = re.match(r"^(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)$", s)
        if m and m.group(2) and len(m.group(2)) > 7:  # py3.9 fromisoformat: max 6 frac digits
            s = m.group(1) + m.group(2)[:7] + m.group(3)
        d = _dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            return time.mktime(d.timetuple()) + d.microsecond / 1e6
        return d.timestamp()
    except Exception:
        return None


def _sane(ts, now):
    return ts if ts and abs(ts - now) < 2 * 86400 else now


def _skip_sd(rest):
    """Strip RFC5424 structured data ("-" or one or more [..] blocks)."""
    if rest.startswith("-"):
        return rest[1:].lstrip(" ")
    i = 0
    while i < len(rest) and rest[i] == "[":
        depth_quote = False
        j = i + 1
        while j < len(rest):
            c = rest[j]
            if c == "\\":
                j += 2
                continue
            if c == '"':
                depth_quote = not depth_quote
            elif c == "]" and not depth_quote:
                break
            j += 1
        i = j + 1
    return rest[i:].lstrip(" ")


def parse_syslog(line, now=None):
    """Parse one syslog message (RFC5424 or RFC3164, PRI optional).

    Returns dict(ts, host, app, pid, msg, pri, fmt). Never raises.
    """
    now = now or time.time()
    line = line.rstrip("\r\n\x00")
    if line.startswith("\ufeff"):
        line = line[1:]
    pri = None
    m = _PRI.match(line)
    if m:
        pri = int(m.group(1))
        line = line[m.end():]
    out = {"ts": now, "host": None, "app": None, "pid": None, "msg": line, "pri": pri, "fmt": "raw"}

    m = _5424.match(line)
    if m and m.group("ver") == "1":
        ts = parse_iso(m.group("ts")) if m.group("ts") != "-" else None
        msg = _skip_sd(m.group("rest"))
        if msg.startswith("\ufeff"):
            msg = msg[1:]
        out.update(ts=_sane(ts, now), host=_nil(m.group("host")), app=_nil(m.group("app")),
                   pid=_nil(m.group("pid")), msg=msg, fmt="5424")
        return out

    rest = line
    ts = None
    m = _3164_TS.match(rest)
    if m:
        ts = _parse_3164_ts(m.group("ts"), now)
        rest = m.group("rest")
    else:
        m = _ISO_TS.match(rest)
        if m:
            ts = parse_iso(m.group("ts"))
            rest = m.group("rest")
    # Optional hostname. If the first token is directly a TAG ("prog[pid]:" or
    # "prog:"), there's no host (OPNsense local format omits it sometimes).
    first, _, after = rest.partition(" ")
    if not _TAG.match(first) or not (first.endswith(":") or "]:" in first):
        if after and _TAG.match(after):
            out["host"] = first
            rest = after
    m = _TAG.match(rest)
    if m:
        out.update(app=m.group("app"), pid=m.group("pid"), msg=m.group("msg"))
    out.update(ts=_sane(ts, now), fmt="3164")
    return out


def _nil(v):
    return None if v == "-" else v


def _parse_3164_ts(s, now):
    try:
        t = time.strptime(s.replace("  ", " 0") if s[4] == " " else s, "%b %d %H:%M:%S")
        year = time.localtime(now).tm_year
        ts = time.mktime((year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, 0, 0, -1))
        if ts - now > 86400:  # Dec 31 message received Jan 1
            ts = time.mktime((year - 1, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, 0, 0, -1))
        return ts
    except Exception:
        return None


def split_tcp_frames(buf):
    """Split a TCP syslog byte buffer into frames.

    Supports RFC6587 octet counting ("<len> <msg>") and non-transparent framing
    (LF / NUL delimited). Returns (frames, remainder).
    """
    frames = []
    while buf:
        m = re.match(rb"^(\d{1,6}) ", buf)
        if m and buf[m.end():m.end() + 1] == b"<":
            n = int(m.group(1))
            start = m.end()
            if len(buf) - start < n:
                break
            frames.append(buf[start:start + n])
            buf = buf[start + n:]
            continue
        # non-transparent: up to LF (or NUL)
        idx = -1
        for d in (b"\n", b"\x00"):
            i = buf.find(d)
            if i != -1 and (idx == -1 or i < idx):
                idx = i
        if idx == -1:
            break
        frame = buf[:idx]
        buf = buf[idx + 1:]
        if frame.strip():
            frames.append(frame)
    return frames, buf


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


PROTO_NUM = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 41: "ipv6", 47: "gre", 50: "esp",
             51: "ah", 58: "ipv6-icmp", 89: "ospf", 103: "pim", 112: "carp", 132: "sctp"}


def proto_name(p):
    if p is None or p == "":
        return None
    if isinstance(p, int) or (isinstance(p, str) and p.isdigit()):
        return PROTO_NUM.get(int(p), str(p))
    p = str(p).lower()
    return {"icmpv6": "ipv6-icmp", "icmp6": "ipv6-icmp"}.get(p, p)


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------
# filterlog
# --------------------------------------------------------------------------
def parse_filterlog(msg, ts=None):
    f = [x.strip() for x in msg.strip().split(",")]
    if len(f) < 9:
        return None
    r = {
        "ts": ts or time.time(),
        "rule": f[0] or None,
        "tracker": f[3] or None,
        "iface": f[4] or None,
        "reason": f[5] or None,
        "action": f[6] or None,
        "dir": f[7] or None,
        "ipver": _int(f[8]),
    }
    if r["ipver"] == 4:
        # tos, ecn, ttl, id, offset, flags, protonum, protoname, length, src, dst
        if len(f) < 20:
            return None
        pnum, pname = f[15], f[16]
        r.update(proto=proto_name(pname or pnum), len=_int(f[17]), src=f[18], dst=f[19])
        rest = f[20:]
        pnum = _int(pnum)
    elif r["ipver"] == 6:
        # class, flowlabel, hoplimit, protoname, protonum, length, src, dst
        if len(f) < 17:
            return None
        a, b = f[12], f[13]
        if a.isdigit() and not b.isdigit():  # tolerate swapped order
            a, b = b, a
        r.update(proto=proto_name(a or b), len=_int(f[14]), src=f[15], dst=f[16])
        rest = f[17:]
        pnum = _int(b)
    else:
        return r  # unknown ip version; keep the header fields
    proto = r["proto"]
    if proto in ("tcp", "udp", "sctp") or pnum in (6, 17, 132):
        if len(rest) >= 2:
            r["sport"], r["dport"] = _int(rest[0]), _int(rest[1])
    return r


# --------------------------------------------------------------------------
# unbound
# --------------------------------------------------------------------------
_UB_PREFIX = re.compile(r"^\[\d+:\d+\]\s+")
_UB_Q = re.compile(r"^(?P<kind>info|query|reply):\s+(?P<ip>[0-9a-fA-F:.]+)\s+(?P<name>\S+)\s+(?P<type>\S+)\s+(?P<cls>IN|CH|HS|ANY|CLASS\d+)"
                   r"(?:\s+(?P<rcode>[A-Z]+)\s+(?P<time>[\d.]+)\s+(?P<cached>\d)\s+(?P<size>\d+))?\s*$")
_UB_LOCAL = re.compile(r"^info:\s+(?P<zone>\S+)\s+(?P<action>[a-z_]+)\s+(?P<ip>[0-9a-fA-F:.]+)@\d+\s+(?P<name>\S+)\s+(?P<type>\S+)\s+(?P<cls>\S+)")
BLOCK_ACTIONS = {"always_nxdomain", "always_refuse", "always_null", "deny", "refuse",
                 "inform_deny", "always_deny"}


# Daemon housekeeping lines (startup, stats, rule-load warnings). Counted as skipped, not unparsed.
_UB_NOISE = re.compile(r"^(?:info:\s+(?:[\d.]+\s+[\d.]+\s+\d+|server stats|average recursion|histogram|"
                       r"lower\(secs\)|start of service|service stopped|generate keytag|"
                       r"\S+\s+\d+\s+\d+\s*$)|notice:|warning:|error:|debug:)")


def parse_unbound(msg, ts=None):
    msg = _UB_PREFIX.sub("", msg.strip())
    if _UB_NOISE.match(msg):
        return {"_skip": "daemon"}
    m = _UB_LOCAL.match(msg)
    if m and m.group("action") in BLOCK_ACTIONS | {"redirect", "static", "transparent",
                                                    "typetransparent", "inform", "nodefault"}:
        act = m.group("action")
        return {"ts": ts or time.time(), "client_ip": m.group("ip"),
                "qname": m.group("name").rstrip(".").lower(), "qtype": m.group("type"),
                "rcode": None, "blocked": 1 if act in BLOCK_ACTIONS else 0,
                "kind": "local:" + act}
    m = _UB_Q.match(msg)
    if not m or not is_ip(m.group("ip")):
        return None
    rcode = m.group("rcode")
    kind = "reply" if rcode or m.group("kind") == "reply" else "query"
    return {"ts": ts or time.time(), "client_ip": m.group("ip"),
            "qname": m.group("name").rstrip(".").lower(), "qtype": m.group("type"),
            "rcode": rcode, "blocked": 0, "kind": kind}


# --------------------------------------------------------------------------
# suricata
# --------------------------------------------------------------------------
_SURI = re.compile(
    r"^(?:\[(?P<act>w?Drop|Drop|wDrop|Alert)\]\s+)?(?:\[\*\*\]\s+)?\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+"
    r"(?P<msg>.*?)\s+(?:\[\*\*\]\s+)?"
    r"(?:\[Classification:\s*(?P<cls>[^\]]*)\]\s+)?\[Priority:\s*(?P<prio>\d+)\]\s+"
    r"\{(?P<proto>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s*$")


def _split_hostport(s):
    if s.startswith("["):  # [v6]:port
        h, _, p = s[1:].partition("]:")
        return h, _int(p)
    if s.count(":") == 1:
        h, p = s.split(":")
        return h, _int(p)
    if s.count(":") > 1:  # v6 with trailing :port (fast.log style)
        h, _, p = s.rpartition(":")
        if is_ip(h):
            return h, _int(p)
        return s, None
    return s, None


_SURI_NOISE = re.compile(r"^(?:\[\d+\]\s+)?<(?:Info|Notice|Warning|Error|Config|Perf|Debug)>\s+--")


def parse_suricata(msg, ts=None):
    s = msg.strip()
    if _SURI_NOISE.match(s):
        return {"_skip": "daemon"}
    if s.startswith("{"):
        try:
            e = json.loads(s)
        except ValueError:
            return None
        if e.get("event_type") not in (None, "alert", "drop"):
            return {"_skip": e.get("event_type")}
        a = e.get("alert") or {}
        ets = parse_iso(e["timestamp"]) if e.get("timestamp") else None
        return {"ts": ets or ts or time.time(), "sid": a.get("signature_id"), "rev": a.get("rev"),
                "gid": a.get("gid"), "msg": a.get("signature"), "category": a.get("category"),
                "severity": a.get("severity"), "src": e.get("src_ip"), "sport": e.get("src_port"),
                "dst": e.get("dest_ip"), "dport": e.get("dest_port"),
                "proto": proto_name(e.get("proto")), "action": a.get("action") or "allowed",
                "raw": s[:8000]}
    m = _SURI.match(s)
    if not m:
        return None
    src, sport = _split_hostport(m.group("src"))
    dst, dport = _split_hostport(m.group("dst"))
    act = (m.group("act") or "").lower()
    return {"ts": ts or time.time(), "sid": _int(m.group("sid")), "rev": _int(m.group("rev")),
            "gid": _int(m.group("gid")), "msg": m.group("msg").strip(),
            "category": m.group("cls"), "severity": _int(m.group("prio")),
            "src": src, "sport": sport, "dst": dst, "dport": dport,
            "proto": proto_name(m.group("proto")),
            "action": {"drop": "blocked", "wdrop": "would-block"}.get(act, "allowed"),
            "raw": s[:8000]}


# --------------------------------------------------------------------------
# DHCP: dnsmasq-dhcp, kea-dhcp4, ISC dhcpd
# --------------------------------------------------------------------------
_MAC = r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}"
_DNSMASQ = re.compile(
    r"^(?:(?P<xid>\d+)\s+)?(?P<ev>DHCP[A-Z]+)\((?P<iface>[^)]*)\)\s+"
    r"(?:(?P<ip>[0-9a-fA-F.:]+)\s+)?(?P<mac>" + _MAC + r")(?:\s+(?P<name>\S+))?(?:\s+(?P<extra>.*))?$")
_DNSMASQ_INFO = re.compile(r"^(?P<xid>\d+)\s+(?P<key>vendor class|requested options|client provides name|user class|tags):\s*(?P<val>.*)$")


_DNSMASQ_NOISE = re.compile(r"^(?:\d+\s+)?(?:RTR-SOLICIT|RTR-ADVERT|router advertisement|IPv6 router|"
                            r"compile time options|started, version|DHCP, |DHCPv6|read |using |"
                            r"reading |cleared cache|exiting|ignoring|no address range|"
                            r"available DHCP|broadcast response|sent size|tags:|Vendor class)", re.I)


class DhcpCorrelator:
    """Joins dnsmasq log-dhcp detail lines to the lease event by transaction id."""

    def __init__(self, maxlen=2000):
        self.xids = {}
        self.maxlen = maxlen

    def note(self, xid, key, val):
        if len(self.xids) > self.maxlen:
            for k in list(self.xids)[: self.maxlen // 2]:
                self.xids.pop(k, None)
        self.xids.setdefault(xid, {})[key] = val

    def take(self, xid):
        return self.xids.get(xid, {}) if xid else {}


def _opt55(val):
    # "1:netmask, 121:classless-static-route, 3:router, ..." -> "1,121,3,..."
    nums = re.findall(r"(\d+)(?::[\w-]+)?", val)
    return ",".join(nums) if nums else val.strip()


def parse_dnsmasq_dhcp(msg, ts=None, corr=None):
    s = msg.strip()
    m = _DNSMASQ_INFO.match(s)
    if m:
        if corr is not None:
            k = m.group("key")
            v = m.group("val").strip()
            if k == "requested options":
                prev = corr.take(m.group("xid")).get("fingerprint")
                v = (prev + "," if prev else "") + _opt55(v)  # long option lists wrap over lines
                k = "fingerprint"
            corr.note(m.group("xid"), k, v)
        return {"_skip": "dhcp-detail"}
    m = _DNSMASQ.match(s)
    if not m:
        if _DNSMASQ_NOISE.match(s):
            return {"_skip": "daemon"}
        return None
    ev = m.group("ev")
    name = m.group("name")
    if name and (name.startswith("no ") or name in ("no", "ignored", "wrong", "address", "network", "lease", "static")):
        # DHCPNAK/DHCPDECLINE carry a reason ("wrong address", "wrong network", "address in use"), not a hostname
        name = None
    extra = corr.take(m.group("xid")) if corr else {}
    return {"ts": ts or time.time(), "mac": m.group("mac").lower().replace("-", ":"),
            "ip": m.group("ip") if m.group("ip") and is_ip(m.group("ip")) else None,
            "hostname": name or extra.get("client provides name"),
            "event": ev, "iface": m.group("iface") or None, "server": "dnsmasq",
            "fingerprint": extra.get("fingerprint"), "vendor_class": extra.get("vendor class")}


_KEA_ID = re.compile(r"\b(DHCP4_[A-Z0-9_]+)\b")
_KEA_HW = re.compile(r"hwtype=\d+\s+(" + _MAC + r")")
_KEA_LEASE = re.compile(r"lease\s+(\d{1,3}(?:\.\d{1,3}){3})")
_KEA_ADDR = re.compile(r"\baddress\s+(\d{1,3}(?:\.\d{1,3}){3})")
_KEA_HOST = re.compile(r"(?:hostname|Hostname option)[:\s]+['\"]?([A-Za-z0-9_.\-]+)")
KEA_EVENTS = {
    "DHCP4_LEASE_ALLOC": "DHCPACK", "DHCP4_LEASE_REUSE": "DHCPACK",
    "DHCP4_LEASE_ADVERT": "DHCPOFFER", "DHCP4_INIT_REBOOT": "DHCPREQUEST",
    "DHCP4_RELEASE": "DHCPRELEASE", "DHCP4_DECLINE": "DHCPDECLINE",
    "DHCP4_LEASE_EXPIRED": "EXPIRED", "DHCP4_RELEASE_EXPIRED": "EXPIRED",
}


class KeaHostCache:
    """Kea logs the client hostname on a different line (debug level) than the lease."""

    def __init__(self):
        self.by_mac = {}


def parse_kea_dhcp4(msg, ts=None, cache=None):
    s = msg.strip()
    m = _KEA_ID.search(s)
    if not m:
        return None
    lid = m.group(1)
    hw = _KEA_HW.search(s)
    mac = hw.group(1).lower().replace("-", ":") if hw else None
    if lid.startswith("DHCP4_CLIENT_HOSTNAME") or "Hostname option" in s:
        h = _KEA_HOST.search(s)
        if h and mac and cache is not None:
            cache.by_mac[mac] = h.group(1)
        return {"_skip": lid}
    if lid not in KEA_EVENTS:
        return {"_skip": lid}
    ipm = _KEA_LEASE.search(s) or _KEA_ADDR.search(s)
    h = _KEA_HOST.search(s)
    hostname = h.group(1) if h else (cache.by_mac.get(mac) if cache and mac else None)
    return {"ts": ts or time.time(), "mac": mac, "ip": ipm.group(1) if ipm else None,
            "hostname": hostname, "event": KEA_EVENTS[lid], "server": "kea",
            "fingerprint": None, "vendor_class": None}


_ISC = re.compile(r"^(?P<ev>DHCP[A-Z]+)\s+(?:on|for)\s+(?P<ip>[0-9.]+)\s+(?:to|from)\s+(?P<mac>" + _MAC +
                  r")(?:\s+\((?P<name>[^)]*)\))?(?:\s+via\s+(?P<iface>\S+))?")


def parse_isc_dhcpd(msg, ts=None):
    m = _ISC.match(msg.strip())
    if not m:
        return None
    return {"ts": ts or time.time(), "mac": m.group("mac").lower(), "ip": m.group("ip"),
            "hostname": m.group("name"), "event": m.group("ev"), "iface": m.group("iface"),
            "server": "isc", "fingerprint": None, "vendor_class": None}


# --------------------------------------------------------------------------
# network devices (managed switch): link flaps, logins, config changes
# --------------------------------------------------------------------------
# Syslog senders treated as network devices (their lines go to device_events): syslog.network_devices in the
# config, handed over by ingest/__main__.py. SENTINEL_NETWORK_DEVICES (comma-separated) is the fallback.
NETWORK_DEVICES = frozenset(
    x.strip() for x in os.environ.get("SENTINEL_NETWORK_DEVICES", "").split(",") if x.strip())
_LINK = re.compile(r"\b(?P<port>(?:Tw|Te|Gi|Fa|Ten|Two)?\d+/\d+/\d+)\s+changed state to\s+(?P<st>up|down)", re.I)
_LOGIN = re.compile(r"\bLog(?:in|out)\b.*?\bby\s+(?P<user>\S+).*?\((?P<ip>[\d.]+)\)", re.I)


def parse_device_event(rec):
    msg = (rec.get("msg") or "").strip()
    pri = rec.get("pri")
    row = {"ts": rec.get("ts") or time.time(), "peer": rec.get("peer"), "app": rec.get("app"),
           "severity": (pri & 7) if isinstance(pri, int) else None, "kind": "event", "port": None, "msg": msg[:1000]}
    m = _LINK.search(msg)
    if m:
        row.update(kind="link_" + m.group("st").lower(), port=m.group("port"))
        return row
    m = _LOGIN.search(msg)
    if m:
        row.update(kind="logout" if "logout" in msg.lower() else "login", port=m.group("ip"))
        return row
    if re.search(r"\b(config|configuration)\b.*\b(save|saved|change|changed|apply)", msg, re.I):
        row["kind"] = "config"
    return row


# --------------------------------------------------------------------------
# dispatch
# --------------------------------------------------------------------------
class Dispatcher:
    """Routes a parsed syslog record to (table, row) or a skip/unknown marker."""

    def __init__(self, network_devices=None):
        self.dhcp = DhcpCorrelator()
        self.kea = KeaHostCache()
        self.network_devices = frozenset(network_devices) if network_devices is not None else NETWORK_DEVICES

    def route(self, rec):
        """Returns (table|None, row|None, source_name)."""
        if rec.get("peer") in self.network_devices:
            return "device_events", parse_device_event(rec), "switch"
        app = (rec.get("app") or "").lower()
        msg = rec.get("msg") or ""
        ts = rec.get("ts")
        if app == "filterlog":
            return "fw_events", parse_filterlog(msg, ts), "filterlog"
        if app == "unbound":
            return "dns_queries", parse_unbound(msg, ts), "unbound"
        if app == "suricata":
            return "ids_alerts", parse_suricata(msg, ts), "suricata"
        if app in ("dnsmasq-dhcp", "dnsmasq"):
            if app == "dnsmasq" and "DHCP" not in msg:
                return None, {"_skip": "dnsmasq-dns"}, "dnsmasq"
            return "dhcp_leases", parse_dnsmasq_dhcp(msg, ts, self.dhcp), "dhcp"
        if app.startswith("kea-dhcp4") or app == "kea":
            return "dhcp_leases", parse_kea_dhcp4(msg, ts, self.kea), "dhcp"
        if app == "dhcpd":
            return "dhcp_leases", parse_isc_dhcpd(msg, ts), "dhcp"
        # Some OPNsense versions log the JSON EVE body under program "suricata" only,
        # but tolerate a JSON alert arriving under any tag.
        if msg.lstrip().startswith("{") and '"event_type"' in msg and '"alert"' in msg:
            return "ids_alerts", parse_suricata(msg, ts), "suricata"
        return None, None, "unknown"


def epoch_from_utc(y, mo, d, h, mi, s):
    return calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
