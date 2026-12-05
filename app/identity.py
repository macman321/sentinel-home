"""Device identity engine: who/what/where each device is, from self-announced names.

Inputs are plaintext discovery records that devices broadcast to the whole LAN
(mDNS/Bonjour, SSDP/UPnP, NetBIOS, later DHCP hostnames). Nothing is decrypted.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from sentinel_home import config

DATA = config.data_dir()
IDB = DATA / "identity.sqlite"

APPLE_MODELS = {
    "AudioAccessory1,1": "HomePod", "AudioAccessory1,2": "HomePod", "AudioAccessory5,1": "HomePod mini",
    "AudioAccessory6,1": "HomePod (2nd gen)", "AppleTV11,1": "Apple TV 4K (2nd gen)", "AppleTV14,1": "Apple TV 4K (3rd gen)",
    "AppleTV6,2": "Apple TV 4K", "Mac15,14": "Mac Studio (M3 Ultra)", "Mac14,13": "Mac Studio (M2 Max)", "Mac14,14": "Mac Studio (M2 Ultra)",
}
ROOMS = ["Master Bedroom", "Primary Bedroom", "Bedroom", "Living Room", "Family Room", "Kitchen", "Office", "Garage",
         "Basement", "Den", "Dining Room", "Bathroom", "Nursery", "Guest Room", "Patio", "Porch", "Upstairs", "Downstairs", "Front Door"]
NOISE = re.compile(r"^[0-9a-f]{12,}$|^[0-9a-f]{8}-[0-9a-f]{4}-|^[0-9A-F]{16}-[0-9A-F]{16}$|^[0-9A-F-]{36}$|"
                   r"^amzn\.|^HomePodSensor|MobileAP MDNS|^GADevice$|^SpZc-|^AC000W|^192-168-|^SpotifyConnect$|^Android$|^mt7687|@fe80::|supportsRP", re.I)
GENERIC = {"tv", "speaker", "display", "camera"}

# (pattern on name/model/hostname/services) -> (type, label)
TYPE_RULES = [
    (r"homepod", "speaker", "HomePod"), (r"apple ?tv|appletv", "tv", "Apple TV"), (r"echo show|nest hub|display", "display", "Smart display"),
    (r"soundbar|bose|sonos", "speaker", "Speaker"), (r"webos|samsung .*series|\[tv\]|\btv\b|roku|firetv", "tv", "Television"),
    (r"doorbell", "camera", "Video doorbell"), (r"circle view|camera|cam\b", "camera", "Camera"),
    (r"garage", "iot", "Garage controller"), (r"fan\b|simpleconnect", "iot", "Ceiling fan"),
    (r"mss\d|msh\d|plug|outlet", "plug", "Smart plug / switch"), (r"ps5|playstation", "console", "PlayStation 5"),
    (r"ipad", "tablet", "iPad"), (r"iphone", "phone", "iPhone"), (r"macbook|imac|mac studio|mac mini", "computer", "Mac"),
    (r"android|pixel|galaxy", "phone", "Android phone"), (r"_matter\._tcp", "iot", "Matter device"),
    (r"_hap\._tcp", "iot", "HomeKit accessory"),
]


def _clean(v: str) -> str:
    v = re.sub(r"^[0-9A-F]{12}@", "", v)              # AirPlay "MAC@Name"
    v = re.sub(r"^\d+-\d+-\d+-\d+\.\d+ ", "", v)       # Apple sleep-proxy prefix
    return v.replace("’", "'").strip()


def load_observations(mac_by_ip: dict | None = None) -> dict[str, list[dict]]:
    if not IDB.exists():
        return {}
    c = sqlite3.connect(IDB)
    c.row_factory = sqlite3.Row
    out: dict[str, list[dict]] = {}
    cols = [r[1] for r in c.execute("PRAGMA table_info(observations)")]
    for r in c.execute("SELECT * FROM observations WHERE ip != '127.0.0.1'"):
        r = dict(r)
        cur = (mac_by_ip or {}).get(r["ip"])
        if "mac" in cols and r.get("mac") and cur and r["mac"] != cur:
            continue  # stale: this IP now belongs to a different device
        out.setdefault(r["ip"], []).append(r)
    c.close()
    return out


def profile(obs: list[dict]) -> dict:
    names, models, hosts, services, fabrics, evidence = [], [], [], [], set(), []
    for o in obs:
        v = o["value"]
        if o["kind"] == "service":
            services.append(v); continue
        if o["kind"] in ("name", "netbios_name"):
            m = re.match(r"^([0-9A-F]{16})-[0-9A-F]{16}$", v)
            if m:
                fabrics.add(m.group(1)); continue
            if not NOISE.search(v):
                names.append((o["source"], _clean(v)))
        elif o["kind"] in ("model", "model_number"):
            if v not in ("0,1,2", "1.0") and not NOISE.search(v):
                models.append(APPLE_MODELS.get(v, v))
        elif o["kind"] == "hostname" and not NOISE.search(v):
            hosts.append(v)
        elif o["kind"] == "manufacturer":
            evidence.append({"source": o["source"], "label": "Manufacturer", "value": v})
    # Prefer UPnP friendly names, then the shortest human mDNS name.
    rank = {"upnp": 0, "mdns": 1, "netbios": 2}
    names = sorted(set(names), key=lambda x: (rank.get(x[0], 9), len(x[1])))
    good = [n for n in names if n[1].lower() not in GENERIC]
    pretty_host = None
    for h in hosts:
        m = re.match(r"^([A-Z][a-z]+?)s-(iPhone|iPad|MacBook-Pro|MacBook-Air|MacBook|iMac|Mac-mini|Watch|Galaxy|Pixel)(?:-\d+)?$", h)
        if m:
            pretty_host = f"{m.group(1)}'s {m.group(2).replace('-', ' ')}"
            break
    best = (good or names)[0][1] if names else (pretty_host or (hosts[0] if hosts else None))
    if pretty_host and not good:
        best = pretty_host
    owned = [n for n in names if re.search(r"\w'+s\b", n[1])]
    if owned:
        best = owned[0][1]
    model = max(models, key=len) if models else None
    blob = " ".join([" ".join(n for _, n in names), model or "", " ".join(hosts), " ".join(services)]).lower()
    dtype = dlabel = None
    for pat, t, label in TYPE_RULES:
        if re.search(pat, blob):
            dtype, dlabel = t, label; break
    owner = None
    DEVICE_WORDS = r"(?:iPhone|iPad|MacBook(?:-Pro|-Air)?|iMac|Mac(?:-Studio|-mini)?|Watch|Pixel|Galaxy|Phone|Laptop|PC|HomePod|Echo|Kindle|Switch|Desktop)"
    for _, n in names + [("host", h) for h in hosts]:
        n = n.replace("’", "'")
        m = re.match(r"^([A-Za-z][A-Za-z.]{0,20})'s\b", n) or re.match(rf"^([A-Z][a-z]{{1,15}}?)s?-{DEVICE_WORDS}", n)
        if m and m.group(1).lower() not in {"living", "master", "family", "guest", "kid", "kids", "the"} | {r.lower() for r in ROOMS}:
            owner = m.group(1)[0].upper() + m.group(1)[1:]
            break
    room = next((r for r in ROOMS for _, n in names if r.lower() in n.lower()), None)
    eco = []
    svc = " ".join(services)
    if "_hap._tcp" in svc: eco.append("Apple Home")
    if "_companion-link" in svc or "_airplay" in svc: eco.append("Apple")
    if "_googlecast" in svc or "_googlezone" in svc: eco.append("Google Cast")
    if "_matter._tcp" in svc: eco.append("Matter")
    if "_amzn" in svc: eco.append("Amazon Alexa")
    if "_spotify-connect" in svc: eco.append("Spotify Connect")
    for s, n in names[:4]:
        evidence.append({"source": s, "label": "Announced name", "value": n})
    if model:
        evidence.append({"source": "mdns/upnp", "label": "Model", "value": model})
    for h in hosts[:2]:
        evidence.append({"source": "mdns", "label": "Hostname", "value": h})
    for f in fabrics:
        evidence.append({"source": "matter", "label": "Matter fabric", "value": f})
    return {"name": best, "model": model, "type": dtype, "type_label": dlabel, "owner": owner, "room": room,
            "ecosystems": sorted(set(eco)), "fabrics": sorted(fabrics), "services": sorted(set(services)),
            "evidence": evidence, "confidence": "high" if best and (model or dtype) else "medium" if best or model else "low"}


def all_profiles(mac_by_ip: dict | None = None) -> dict[str, dict]:
    profs = {ip: profile(o) for ip, o in load_observations(mac_by_ip).items()}
    # Matter fabric linkage: a device on the same fabric as a known controller belongs to that ecosystem.
    controllers = {}
    for ip, p in profs.items():
        if p["name"] and p["fabrics"]:
            for f in p["fabrics"]:
                controllers.setdefault(f, (ip, p["name"], "Google Home" if "Google Cast" in p["ecosystems"] else p["ecosystems"][0] if p["ecosystems"] else "Matter"))
    for ip, p in profs.items():
        links = [controllers[f] for f in p["fabrics"] if f in controllers and controllers[f][0] != ip]
        if links:
            ctl_ip, ctl_name, eco = links[0]
            p["fabric_peer"] = {"ip": ctl_ip, "name": ctl_name, "ecosystem": eco}
            p["evidence"].append({"source": "matter", "label": "Commissioned by", "value": f"{ctl_name} ({ctl_ip}) · {eco}"})
            if not p["name"]:
                p["name"] = f"{eco} Matter device"
                p["confidence"] = "medium"
            if eco not in p["ecosystems"]:
                p["ecosystems"].append(eco)
    return profs
