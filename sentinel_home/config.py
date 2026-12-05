"""One place for every setting.

Settings come from ``sentinel.config.yaml`` (copy of ``sentinel.config.example.yaml``) merged over DEFAULTS.
Secrets are never in the YAML: the YAML names an environment variable and the value is read from the
environment or from a git-ignored ``.env`` file next to the config.

Environment overrides:
  SENTINEL_CONFIG   path to the YAML file            (default: <project>/sentinel.config.yaml)
  SENTINEL_DATA     runtime data directory           (default: paths.data_dir, i.e. <project>/data)
  SENTINEL_DEMO     "1" turns demo mode on           (same as ``run --demo``)

A missing config file is fine: every default is safe (dashboard on 127.0.0.1, every integration off).
A bad value raises ConfigError with a message that names the setting and how to fix it.
"""
from __future__ import annotations

import copy
import ipaddress
import os
import re
import socket
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
EXAMPLE = PROJECT / "sentinel.config.example.yaml"

DEFAULTS: dict = {
    "server": {
        "host": "127.0.0.1",
        "port": 8780,
        "behind_https": False,
        "public_url": "",
        "session_hours": 8,
    },
    "auth": {
        "login_rate_limit": "10 per minute",
        "cloudflare_access": {"enabled": False, "team_domain": "", "audience": ""},
    },
    "paths": {"data_dir": "data"},
    "network": {
        "subnets": ["192.168.1.0/24"],
        "ipv6_prefixes": [],
        "gateway": "192.168.1.1",
        "label": "Home",
        "known_devices": [],
        "protected_ips": [],
        "iot_segmentation_acknowledged": False,
        "baseline_until": None,
        "home_location": {"label": "Home", "lat": None, "lng": None},
    },
    "health": {
        "enabled": True,
        "interval_seconds": 60,
        "ping_targets": [
            {"host": "gateway", "label": "Gateway"},
            {"host": "1.1.1.1", "label": "Cloudflare DNS"},
            {"host": "9.9.9.9", "label": "Quad9 DNS"},
        ],
        "dns_servers": [
            {"server": "system", "label": "System resolver"},
            {"server": "1.1.1.1", "label": "Cloudflare DNS"},
        ],
        "dns_test_name": "example.com",
        "internet_target": "1.1.1.1",
    },
    "local_sensor": {"enabled": True, "interface": "auto", "connections": True, "process_traffic": True},
    "discovery": {"enabled": False, "interval_minutes": 15, "identity": True, "port_scan": False},
    "presence": {"enabled": False, "people": []},
    "opnsense": {
        "enabled": False,
        "url": "https://192.168.1.1",
        "api_key_env": "OPNSENSE_API_KEY",
        "api_secret_env": "OPNSENSE_API_SECRET",
        "verify_tls": True,
        "ca_file": "",
        "fingerprint_sha256": "",
        "quarantine_alias": "SENTINEL_QUARANTINE",
        "lan_interface": "LAN",
        "wan_interface": "wan",
        "inventory": True,
        "live_traffic": True,
    },
    "syslog": {"enabled": False, "host": "0.0.0.0", "port": 5514, "allow_peers": [], "network_devices": []},
    "netflow": {"enabled": False, "goflow2_path": "goflow2", "listen": "0.0.0.0:2055"},
    "zeek": {"enabled": False, "interface": "", "zeek_path": "zeek", "archive_days": 14},
    "packet_capture": {
        "enabled": False,
        "interface": "",
        "directory": "",
        "hours": 24,
        "max_gb": 20,
        "min_free_gb": 20,
        "encrypted_snaplen": 128,
    },
    "threat_intel": {"enabled": False, "abusech_key_env": "ABUSECH_AUTH_KEY", "geoip": True},
    "map_tiles": {"enabled": False, "cache_dir": ""},
    "automation": {"enabled": False, "max_quarantine": 3},
    "firewall_watch": {"enabled": False},
    "firewall_backup": {"enabled": False, "keep": 30},
    "demo": False,
}

# Integrations shown on the Integrations page: (config section, name, what it adds, what it needs).
INTEGRATIONS = [
    ("health", "Health probes", "Ping and DNS checks from this machine every minute",
     "Nothing extra (uses ping and dig)."),
    ("local_sensor", "This machine", "Live throughput, open connections and per-app traffic of this computer",
     "Nothing extra (psutil; lsof and nettop when present)."),
    ("discovery", "Device discovery", "Finds devices on your subnet and the names they announce",
     "nmap installed; your subnet in network.subnets."),
    ("presence", "Presence", "Who is home: join/leave timeline per device and person, new-device alerts",
     "Discovery or OPNsense inventory. Tell your household it is on."),
    ("opnsense", "OPNsense firewall", "Device inventory, whole-home traffic, perimeter status, quarantine",
     "An OPNsense API key and secret in .env."),
    ("syslog", "Syslog receiver", "Firewall log, DNS queries, IDS alerts and DHCP leases from the firewall",
     "Remote logging on the firewall pointed at this machine."),
    ("netflow", "NetFlow", "Per-device traffic history",
     "The goflow2 binary and NetFlow export on the firewall."),
    ("zeek", "Zeek sensor", "Device-to-device traffic and TLS fingerprints from a mirror port",
     "Zeek installed and a switch mirror port. Inspects household traffic."),
    ("packet_capture", "Packet capture", "Rolling packet buffer and on-demand captures",
     "tcpdump with capture permission. Records household traffic."),
    ("threat_intel", "Threat intelligence", "Known-bad address lists and country/ASN lookups",
     "Internet access to download public feeds."),
    ("map_tiles", "Map tiles", "Street-level dark map on the Connections globe",
     "Internet access to a public tile service."),
    ("automation", "Response actions", "Propose a block or quarantine, then approve it yourself",
     "OPNsense for enforcement; without it approvals are dry runs."),
    ("firewall_watch", "Firewall watch", "Checks once a minute that the firewall and its uplink are healthy",
     "OPNsense."),
    ("firewall_backup", "Firewall backup", "Daily copy of the firewall configuration",
     "OPNsense."),
]

SENSITIVE = {"presence", "zeek", "packet_capture", "automation"}


class ConfigError(Exception):
    """A setting is wrong. The message says which one and how to fix it."""


def _merge(base, over, path=""):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        where = f"{path}.{k}" if path else str(k)
        if k not in base:
            raise ConfigError(
                f"Unknown setting '{where}' in the config file. Check the spelling against "
                f"sentinel.config.example.yaml, or remove the line.")
        if isinstance(base[k], dict):
            if v is None:
                continue
            if not isinstance(v, dict):
                raise ConfigError(f"'{where}' must be a section with indented settings under it, not a single value.")
            out[k] = _merge(base[k], v, where)
        else:
            out[k] = v
    return out


def _bool(cfg, dotted):
    v = _dig(cfg, dotted)
    if not isinstance(v, bool):
        raise ConfigError(f"'{dotted}' must be true or false (without quotes), got {v!r}.")


def _dig(cfg, dotted):
    cur = cfg
    for part in dotted.split("."):
        cur = cur[part]
    return cur


def _port(cfg, dotted):
    v = _dig(cfg, dotted)
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 65535:
        raise ConfigError(f"'{dotted}' must be a port number between 1 and 65535, got {v!r}.")


def _ip_or_host(value, dotted):
    if not isinstance(value, str) or not value or not re.fullmatch(r"[A-Za-z0-9_.:\-]+", value):
        raise ConfigError(f"'{dotted}' must be an IP address or host name, got {value!r}.")


def validate(cfg: dict) -> dict:
    for name in ("server.behind_https", "auth.cloudflare_access.enabled", "network.iot_segmentation_acknowledged",
                 "opnsense.verify_tls", "opnsense.inventory", "opnsense.live_traffic", "discovery.identity",
                 "discovery.port_scan", "local_sensor.connections", "local_sensor.process_traffic",
                 "threat_intel.geoip"):
        _bool(cfg, name)
    if not isinstance(cfg["demo"], bool):
        raise ConfigError(f"'demo' must be true or false (without quotes), got {cfg['demo']!r}.")
    for section, _n, _a, _b in INTEGRATIONS:
        _bool(cfg, f"{section}.enabled")
    _port(cfg, "server.port")
    _port(cfg, "syslog.port")
    _ip_or_host(cfg["server"]["host"], "server.host")
    hrs = cfg["server"]["session_hours"]
    if isinstance(hrs, bool) or not isinstance(hrs, (int, float)) or not 0 < hrs <= 24 * 30:
        raise ConfigError(f"'server.session_hours' must be a number of hours between 1 and 720, got {hrs!r}.")
    pub = cfg["server"]["public_url"]
    if pub and not re.fullmatch(r"https?://[A-Za-z0-9_.:\-\[\]]+/?", str(pub)):
        raise ConfigError("'server.public_url' must look like https://dashboard.example.com (scheme and host only), "
                          f"got {pub!r}.")
    subs = cfg["network"]["subnets"]
    if not isinstance(subs, list) or not subs:
        raise ConfigError("'network.subnets' must be a list with at least one subnet, e.g. [\"192.168.1.0/24\"].")
    for s in list(subs) + list(cfg["network"]["ipv6_prefixes"] or []):
        try:
            ipaddress.ip_network(str(s), strict=False)
        except ValueError:
            raise ConfigError(f"'{s}' in network.subnets / network.ipv6_prefixes is not a subnet. "
                              "Write it like 192.168.1.0/24 (address, slash, prefix length).") from None
    gw = cfg["network"]["gateway"]
    if gw:
        try:
            ipaddress.ip_address(str(gw))
        except ValueError:
            raise ConfigError(f"'network.gateway' must be your router's IP address (e.g. 192.168.1.1), got {gw!r}.") from None
    for i, d in enumerate(cfg["network"]["known_devices"] or []):
        if not isinstance(d, dict) or "ip" not in d or "name" not in d:
            raise ConfigError(f"network.known_devices entry {i + 1} needs at least 'ip' and 'name'.")
        try:
            ipaddress.ip_address(str(d["ip"]))
        except ValueError:
            raise ConfigError(f"network.known_devices entry {i + 1}: {d['ip']!r} is not an IP address.") from None
    for ip in cfg["network"]["protected_ips"] or []:
        try:
            ipaddress.ip_address(str(ip))
        except ValueError:
            raise ConfigError(f"'{ip}' in network.protected_ips is not an IP address.") from None
    loc = cfg["network"]["home_location"]
    for k, lo, hi in (("lat", -90, 90), ("lng", -180, 180)):
        v = loc.get(k)
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi):
            raise ConfigError(f"'network.home_location.{k}' must be a number between {lo} and {hi}, or left empty.")
    for i, p in enumerate(cfg["presence"]["people"] or []):
        if not isinstance(p, dict) or not str(p.get("name") or "").strip():
            raise ConfigError(f"presence.people entry {i + 1} needs a 'name'.")
    url = cfg["opnsense"]["url"]
    if cfg["opnsense"]["enabled"] and not re.fullmatch(r"https://[A-Za-z0-9_.:\-\[\]]+/?", str(url)):
        raise ConfigError(f"'opnsense.url' must start with https:// and name your firewall (e.g. https://192.168.1.1), got {url!r}.")
    fp = str(cfg["opnsense"]["fingerprint_sha256"] or "").replace(":", "")
    if fp and not re.fullmatch(r"[0-9a-fA-F]{64}", fp):
        raise ConfigError("'opnsense.fingerprint_sha256' must be the 64 hex digits of the certificate's SHA-256 "
                          "fingerprint (colons allowed).")
    for sec, key in (("opnsense", "api_key_env"), ("opnsense", "api_secret_env"), ("threat_intel", "abusech_key_env")):
        v = cfg[sec][key]
        if not isinstance(v, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v):
            raise ConfigError(f"'{sec}.{key}' must be the NAME of an environment variable (letters, digits, underscore), "
                              "not the secret itself. Put the secret in .env.")
    ca = cfg["auth"]["cloudflare_access"]
    if ca["enabled"] and not (ca["team_domain"] and ca["audience"]):
        raise ConfigError("'auth.cloudflare_access.enabled' is true but team_domain or audience is empty. "
                          "Fill both in (Zero Trust > Access > Applications > your app), or set enabled to false.")
    for sec in ("zeek", "packet_capture"):
        if cfg[sec]["enabled"] and not re.fullmatch(r"[A-Za-z0-9_.\-]+", str(cfg[sec]["interface"] or "")):
            raise ConfigError(f"'{sec}.enabled' is true but '{sec}.interface' is empty. Set it to the network "
                              "interface that receives the mirrored traffic (e.g. eth1 or en5).")
    for k in ("hours", "max_gb", "min_free_gb"):
        v = cfg["packet_capture"][k]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
            raise ConfigError(f"'packet_capture.{k}' must be a number greater than 0, got {v!r}.")
    if not re.fullmatch(r"[A-Za-z0-9_.:\-\[\]]+:\d{1,5}", str(cfg["netflow"]["listen"])):
        raise ConfigError(f"'netflow.listen' must look like 0.0.0.0:2055, got {cfg['netflow']['listen']!r}.")
    return cfg


def load_env_file(path: Path) -> None:
    """Minimal .env reader: KEY=value lines; never overrides a variable that is already set."""
    try:
        text = path.read_text()
    except OSError:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip().removeprefix("export ").strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) and k not in os.environ:
            os.environ[k] = v


def config_path() -> Path:
    return Path(os.environ.get("SENTINEL_CONFIG") or PROJECT / "sentinel.config.yaml")


def read(path: Path | None = None) -> dict:
    """Read + validate. Missing file = defaults."""
    path = Path(path) if path else config_path()
    raw = {}
    if path.exists():
        import yaml
        try:
            raw = yaml.safe_load(path.read_text()) or {}
        except yaml.YAMLError as e:
            mark = getattr(e, "problem_mark", None)
            where = f" near line {mark.line + 1}" if mark else ""
            raise ConfigError(f"{path.name} is not valid YAML{where}. Check the indentation (spaces, not tabs) "
                              "and that every 'key: value' has a space after the colon.") from None
        if not isinstance(raw, dict):
            raise ConfigError(f"{path.name} must contain 'section:' blocks like the example file.")
    cfg = _merge(DEFAULTS, raw)
    if os.environ.get("SENTINEL_DEMO", "").lower() in ("1", "true", "yes", "on"):
        cfg["demo"] = True
    cfg = validate(cfg)
    if cfg["demo"]:
        _demo_overrides(cfg)
    return cfg


def _demo_overrides(cfg: dict) -> None:
    """Demo mode shows a made-up home, whatever the config file says about the real one."""
    cfg["network"] = copy.deepcopy(DEFAULTS["network"])
    cfg["network"].update(
        label="Sample home",
        known_devices=[
            {"ip": "192.168.1.1", "name": "Sample Router", "type": "router", "role": "Default gateway"},
            {"ip": "192.168.1.2", "name": "Sample Switch", "type": "switch", "role": "Wired network"},
            {"ip": "192.168.1.3", "name": "Sample Access Point", "type": "ap", "role": "Wi-Fi"},
            {"ip": "192.168.1.10", "name": "Sample Server", "type": "server", "role": "Runs this dashboard"},
        ],
        home_location={"label": "Sample home (made up)", "lat": 39.8, "lng": -98.6},
    )
    cfg["health"] = copy.deepcopy(DEFAULTS["health"])
    cfg["presence"]["people"] = [{"name": "Alex", "aliases": ["alex"], "role": "adult"},
                                 {"name": "Sam", "aliases": ["sam"], "role": "adult"}]
    cfg["syslog"]["network_devices"] = ["192.168.1.2"]
    cfg["zeek"]["interface"] = cfg["packet_capture"]["interface"] = "demo1"


_cfg: dict | None = None


def get() -> dict:
    global _cfg
    if _cfg is None:
        load_env_file(config_path().parent / ".env")
        if config_path().parent != PROJECT:
            load_env_file(PROJECT / ".env")
        _cfg = read()
    return _cfg


def reset(cfg: dict | None = None) -> None:
    """Drop the cached config (tests), or install one that was built by hand."""
    global _cfg, _local_ips
    _local_ips = None
    if cfg is None:
        _cfg = None
        return
    _cfg = validate(_merge(DEFAULTS, cfg))
    if _cfg["demo"]:
        _demo_overrides(_cfg)


# ---------------------------------------------------------------- convenience
def demo() -> bool:
    return bool(get()["demo"])


def enabled(section: str) -> bool:
    """Is this integration on? In demo mode every page has (fictional) data, so everything reads as on."""
    c = get()
    return True if c["demo"] else bool(c[section]["enabled"])


def really_enabled(section: str) -> bool:
    """On in the config AND not demo mode: the only case in which a collector may touch the network."""
    c = get()
    return bool(c[section]["enabled"]) and not c["demo"]


def base_data_dir() -> Path:
    env = os.environ.get("SENTINEL_DATA")
    if env:
        return Path(env)
    d = Path(str(get()["paths"]["data_dir"]))
    return d if d.is_absolute() else PROJECT / d


def data_dir() -> Path:
    """Where runtime files live. Demo mode gets its own folder so made-up data never mixes with real data."""
    b = base_data_dir()
    return b / "demo" if demo() else b


def auth_file() -> Path:
    return base_data_dir() / "auth.json"


def secret(env_name: str) -> str | None:
    get()
    v = os.environ.get(env_name or "")
    return v.strip() if v and v.strip() else None


def subnets() -> list:
    n = get()["network"]
    return [ipaddress.ip_network(str(s), strict=False) for s in list(n["subnets"]) + list(n["ipv6_prefixes"] or [])]


def in_lan(ip) -> bool:
    """True when `ip` is inside one of the configured home subnets."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in subnets())


def is_home_addr(ip) -> bool:
    """LAN-side address: configured subnets plus private / link-local space."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return bool(a.is_private or a.is_link_local or in_lan(a))


def gateway() -> str:
    return str(get()["network"]["gateway"] or "")


def known_devices() -> dict:
    """{ip: (name, type, role)} from network.known_devices; the gateway is always known."""
    out = {}
    gw = gateway()
    if gw:
        out[gw] = ("Gateway", "router", "Default gateway")
    for d in get()["network"]["known_devices"] or []:
        out[str(d["ip"])] = (str(d["name"]), str(d.get("type") or "server"), str(d.get("role") or ""))
    return out


_local_ips: set | None = None


def local_ips() -> set:
    """Addresses of this machine (never quarantined). Read from the interfaces; no packets are sent."""
    global _local_ips
    if _local_ips is None:
        ips = set()
        try:
            import psutil
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                        ips.add(a.address.split("%")[0])
        except Exception:
            pass
        _local_ips = {i for i in ips if not i.startswith("127.") and i != "::1"}
    return _local_ips


def protected_ips() -> set:
    """Hosts a quarantine must never touch: the gateway, this machine and network.protected_ips."""
    out = {str(i) for i in get()["network"]["protected_ips"] or []}
    if gateway():
        out.add(gateway())
    if demo():
        out.add("192.168.1.10")
    else:
        out |= local_ips()
    return out


def host_label() -> str:
    return "This machine"


def allowed_origins() -> set:
    s = get()["server"]
    out = {f"http://127.0.0.1:{s['port']}", f"http://localhost:{s['port']}"}
    if s["host"] not in ("127.0.0.1", "0.0.0.0", "::"):
        out.add(f"http://{s['host']}:{s['port']}")
    if s["public_url"]:
        out.add(str(s["public_url"]).rstrip("/"))
    return out
