"""Device intelligence: classification, naming, risk scoring and findings.

Everything here is derived from real collected data (discovery DB, health
history, port scans). No simulated values.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sentinel_home import config


class _Known(dict):
    """Infrastructure the user named in network.known_devices (plus the gateway): ip -> (name, type, role).
    Read from the config on each use so a reloaded config is picked up."""

    def _load(self):
        self.clear()
        self.update(config.known_devices())
        return self

    def __contains__(self, k):
        return dict.__contains__(self._load(), k)

    def __getitem__(self, k):
        return dict.__getitem__(self._load(), k)

    def get(self, k, default=None):
        return dict.get(self._load(), k, default)


KNOWN = _Known()

TYPE_META = {
    "router":   {"label": "Gateway",       "icon": "router"},
    "switch":   {"label": "Switch",        "icon": "network"},
    "ap":       {"label": "Access point",  "icon": "wifi"},
    "server":   {"label": "Server",        "icon": "server"},
    "computer": {"label": "Computer",      "icon": "laptop"},
    "phone":    {"label": "Mobile",        "icon": "smartphone"},
    "speaker":  {"label": "Audio",         "icon": "speaker"},
    "plug":     {"label": "Smart plug",    "icon": "plug"},
    "iot":      {"label": "IoT module",    "icon": "cpu"},
    "tv":       {"label": "Media",         "icon": "tv"},
    "camera":   {"label": "Camera",        "icon": "camera"},
    "console":  {"label": "Game console",  "icon": "gamepad-2"},
    "unknown":  {"label": "Unidentified",  "icon": "circle-question-mark"},
}

RISKY_PORTS = {
    21: ("FTP", 20, "Clear-text file transfer"),
    23: ("Telnet", 30, "Clear-text remote shell — common IoT botnet entry point"),
    80: ("HTTP", 5, "Unencrypted web admin interface"),
    139: ("NetBIOS", 10, "Legacy Windows file sharing"),
    445: ("SMB", 15, "File sharing — ransomware lateral-movement vector"),
    554: ("RTSP", 10, "Unauthenticated video streams are common"),
    1900: ("UPnP", 10, "Can open firewall ports automatically"),
    3389: ("RDP", 25, "Remote desktop — brute-force target"),
    5900: ("VNC", 20, "Remote screen control"),
    8080: ("HTTP-alt", 5, "Secondary web admin interface"),
}


def is_randomized_mac(mac: str | None) -> bool:
    """Locally-administered bit set => private/randomized MAC (iOS, Android, Windows)."""
    if not mac:
        return False
    try:
        first = int(mac.split(":")[0], 16)
    except ValueError:
        return False
    return bool(first & 0x02)


def classify(d: dict) -> str:
    ip = d.get("ip") or ""
    if ip in KNOWN:
        return KNOWN[ip][1]
    v = (d.get("vendor") or "").lower()
    h = (d.get("hostname") or "").lower()
    if "meross" in v:
        return "plug"
    if "bose" in v or "sonos" in v:
        return "speaker"
    if "ampak" in v or "espressif" in v or "tuya" in v:
        return "iot"
    if "sony interactive" in v or "playstation" in h or "nintendo" in v:
        return "console"
    if "intellirocks" in v:
        return "iot"   # Govee lighting (vendor field when OUI is found)
    if h.startswith("govee") or "govee" in h:
        return "iot"   # Govee device announces its own name
    mac = (d.get("mac") or "").lower()
    if mac.startswith(GOVEE_OUIS):
        return "iot"   # Govee OUI (random per-unit MAC, vendor sometimes "Private")
    if "broadlink" in v or "lg innotek" in v or "tuya" in v:
        return "iot"
    if "tp-link" in v:
        return "iot"   # smart plugs / bulbs; name your TP-Link access points in network.known_devices
    if "apple" in v:
        return "phone" if any(k in h for k in ("iphone", "ipad", "watch")) else "computer"
    if any(k in v for k in ("samsung", "lg electronics", "roku", "vizio", "amazon")):
        return "tv"
    if any(k in v for k in ("reolink", "amcrest", "hikvision", "wyze", "arlo")):
        return "camera"
    # hostnames that announce the device type (device names, not vendor): catch Apple etc.
    # even when vendor is null / "Private" (Alexs-iPhone, Sams-iPad, ...).
    if "govee" in h:
        return "iot"
    if any(k in h for k in ("iphone", "ipad", "watch")):
        return "phone"
    if "ipod" in h:
        return "phone"
    if "macbook" in h or "imac" in h or "mac mini" in h or "mac studio" in h or "mac air" in h:
        return "computer"
    if "echo" in h:
        return "speaker"
    if "roku" in h or "fire tv" in h or "tizen" in h or "android tv" in h or "apple tv" in h:
        return "tv"
    if "ps5" in h or "xbox" in h or "nintendo" in h or "switch" in h:
        return "console"
    if any(k in h for k in ("camera", "cam-", "cam_", "cctv", "ring", "nest")):
        return "camera"
    if "print" in h or "printer" in h:
        return "computer"
    if is_randomized_mac(d.get("mac")):
        return "phone"
    return "unknown"


# Govee lights seen with an unregistered ("Private") OUI.
GOVEE_OUIS = ("d0:c9:07", "98:17:3c")

PRIVATE_LABEL = "Phone / laptop (private MAC)"


def short_vendor(v: str | None, hostname: str = "" ) -> str:
    hostname = hostname or ""
    if "govee" in hostname.lower() or "govee" in (v or "").lower():
        return "Govee"
    if not v or v == "unknown":
        return "Unknown vendor"
    if v.startswith("IEEE Registration Authority"):
        return "IEEE block (small manufacturer)"
    if v == "Private":
        return "Undisclosed manufacturer"
    if "Intellirocks" in v:
        return "Govee (Intellirocks)"
    for pre in ("Chengdu ", "Shenzhen ", "Hangzhou ", "Guangdong "):
        if v.startswith(pre):
            v = v[len(pre):]
    for suf in (" Co., Ltd.", " Corporation Limited", " Corporation", " Technology", ", Inc.", " Inc.", " Ltd."):
        v = v.replace(suf, "")
    return v.strip()


def display_name(d: dict) -> str:
    ip = d.get("ip")
    if ip in KNOWN:
        return KNOWN[ip][0]
    if d.get("hostname") and d["hostname"] not in ("None", "unknown"):
        return d["hostname"]
    t = classify(d)
    if t == "unknown":
        return "Unidentified device"
    if t == "phone" and is_randomized_mac(d.get("mac")) and (not d.get("vendor") or d.get("vendor") == "unknown"):
        return "Private-address device"
    return f"{short_vendor(d.get('vendor'))} {TYPE_META[t]['label'].lower()}"


BASELINE_UNTIL: str | None = None
IOT_SEGMENTATION_ACKED: bool = False


def configure():
    """Pull the two network-level switches from the config (called by the app at start)."""
    global BASELINE_UNTIL, IOT_SEGMENTATION_ACKED
    n = config.get()["network"]
    BASELINE_UNTIL = str(n["baseline_until"]) if n["baseline_until"] else None
    IOT_SEGMENTATION_ACKED = bool(n["iot_segmentation_acknowledged"])


def is_new(d: dict) -> bool:
    fs = d.get("first_seen")
    if not fs or d.get("ip") in KNOWN:
        return False
    if BASELINE_UNTIL and fs <= BASELINE_UNTIL:
        return False
    age = _age_days(fs)
    return age is not None and age < 7


def _age_days(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400
    except ValueError:
        return None


def risk(d: dict, scan: dict | None) -> tuple[int, list[dict]]:
    """Transparent additive risk score (0-100) with named factors."""
    factors: list[dict] = []
    t = d.get("_type") or classify(d)
    if d.get("ip") in KNOWN:
        pass
    elif t == "unknown":
        factors.append({"label": "Unidentified device", "points": 25,
                        "detail": "Vendor and type could not be determined."})
    if t in ("plug", "iot", "camera", "speaker", "tv"):
        factors.append({"label": "IoT device class", "points": 10,
                        "detail": "IoT firmware is rarely patched; a separate IoT network limits the damage."})
    if is_new(d):
        factors.append({"label": "Recently joined", "points": 15,
                        "detail": f"First seen {_age_days(d.get('first_seen')):.1f} days ago, after the household baseline. Confirm it is yours."})
    if is_randomized_mac(d.get("mac")):
        factors.append({"label": "Private MAC address", "points": 5,
                        "detail": "Randomized MAC; identity cannot be tied to a manufacturer."})
    if scan:
        for p in scan.get("ports", []):
            meta = RISKY_PORTS.get(p["port"])
            if meta:
                factors.append({"label": f"{meta[0]} exposed (tcp/{p['port']})", "points": meta[1],
                                "detail": meta[2]})
    score = min(100, sum(f["points"] for f in factors))
    return score, factors


IDENT_TYPE = {"speaker": "speaker", "tv": "tv", "display": "tv", "camera": "camera", "iot": "iot", "plug": "plug",
              "console": "console", "tablet": "phone", "phone": "phone", "computer": "computer"}
TYPE_META.update({"tablet": {"label": "Tablet", "icon": "tablet"}, "display": {"label": "Smart display", "icon": "monitor-speaker"}})
PERSONAL = {"phone", "tablet", "computer"}


def enrich(d: dict, scan: dict | None = None, ident: dict | None = None) -> dict:
    ident = ident or {}
    t = classify(d)
    if d.get("ip") not in KNOWN and ident.get("type"):
        t = ident["type"] if ident["type"] in TYPE_META else IDENT_TYPE.get(ident["type"], t)
    d = dict(d)
    if t != "unknown" and classify(d) == "unknown":
        d["_identified"] = True
    score, factors = risk({**d, "_type": t}, scan)
    out = dict(d)
    name = display_name(d)
    if d.get("ip") not in KNOWN and ident.get("name"):
        name = ident["name"]
    out.update({
        "name": name,
        "identity": ident or None,
        "personal": t in PERSONAL,
        "type": t,
        "type_label": ident.get("type_label") if (ident.get("type_label") and d.get("ip") not in KNOWN)
                      else PRIVATE_LABEL if (t == "phone" and is_randomized_mac(d.get("mac")) and not ident) else TYPE_META[t]["label"],
        "icon": TYPE_META[t]["icon"],
        "vendor_short": short_vendor(d.get("vendor"), d.get("hostname") or ""),
        "randomized_mac": is_randomized_mac(d.get("mac")),
        "infrastructure": d.get("ip") in KNOWN,
        "role": KNOWN.get(d.get("ip"), (None, None, None))[2],
        "risk": score,
        "risk_level": "high" if score >= 40 else "medium" if score >= 20 else "low",
        "risk_factors": factors,
        "last_scan": scan,
    })
    return out


def findings(devices: list[dict], health: dict | None, sustained: dict | None = None) -> list[dict]:
    """Derive the open findings list from current state.

    `sustained` maps "ping:<host>" / "dns:<server>" -> True when that probe has failed for every sample in the
    last SUSTAIN_MIN minutes. Availability findings only count when sustained, so one dropped probe (a cable
    being moved, a switch reboot) does not swing the posture grade.
    """
    out: list[dict] = []
    now = datetime.now(timezone.utc).isoformat()
    for d in devices:
        if d.get("status") != "active":
            continue
        age = _age_days(d.get("first_seen"))
        if is_new(d) and not d["infrastructure"]:
            out.append({"id": f"new-{d['ip']}", "severity": "low", "category": "Asset",
                        "title": "New device joined", "entity": d["ip"],
                        "detail": f"{d['name']} first appeared {age:.1f} days ago.",
                        "action": "Confirm the device belongs to the household.",
                        "since": d.get("first_seen")})
        for f in d["risk_factors"]:
            if "exposed" in f["label"] and f["points"] >= 15:
                out.append({"id": f"port-{d['ip']}-{f['label']}", "severity": "high", "category": "Exposure",
                            "title": f["label"], "entity": d["ip"], "detail": f"{d['name']}: {f['detail']}",
                            "action": "Disable the service or isolate the device.",
                            "since": (d.get("last_scan") or {}).get("ts", now)})
    unid = [d for d in devices if d.get("status") == "active" and d["type"] == "unknown"]
    if unid:
        out.append({"id": "unidentified", "severity": "medium", "category": "Asset",
                    "title": f"{len(unid)} devices have not identified themselves", "entity": ", ".join(d["ip"] for d in unid[:4]) + ("…" if len(unid) > 4 else ""),
                    "detail": "No manufacturer registration and no LAN announcements. Most are low-power sensors or bulbs; "
                              "a DHCP hostname from your router or firewall usually names them.",
                    "action": "Match their MAC addresses in your router's client list, then add a note on each device page.",
                    "since": min((d.get("first_seen") or now) for d in unid)})
    iot = [d for d in devices if d.get("status") == "active" and d["type"] in ("plug", "iot", "camera", "speaker", "tv")]
    # network.iot_segmentation_acknowledged: true marks the flat network as an accepted risk: it is still
    # shown for awareness (info, 0 points) instead of costing posture points.
    if iot:
        if IOT_SEGMENTATION_ACKED:
            out.append({"id": "iot-flat", "severity": "info", "category": "Segmentation",
                        "title": f"{len(iot)} IoT devices on the main network", "entity": "LAN",
                        "detail": "No separate IoT network is planned for this home: accepted risk. "
                                  "IoT devices reach computers and phones directly.",
                        "action": "Accepted; no action required.", "since": now})
        else:
            out.append({"id": "iot-flat", "severity": "medium", "category": "Segmentation",
                        "title": f"{len(iot)} IoT devices share the main network", "entity": "LAN",
                        "detail": "IoT devices can reach computers and phones directly.",
                        "action": "Put IoT devices on their own VLAN or guest network, or set "
                                  "network.iot_segmentation_acknowledged to accept this.", "since": now})
    if health:
        sustained = sustained or {}
        for p in health.get("ping", []):
            if (not p.get("reachable") or (p.get("loss") or 0) > 5) and sustained.get("ping:" + p["host"]):
                out.append({"id": f"health-{p['host']}", "severity": "high", "category": "Availability",
                            "title": f"Connectivity degraded to {p['host']}", "entity": p["host"],
                            "detail": f"Packet loss {p.get('loss')}%, failing for {SUSTAIN_MIN}+ minutes.", "action": "Check ISP / gateway.",
                            "since": health.get("timestamp", now)})
        for s in health.get("dns", []):
            if not s.get("success") and sustained.get("dns:" + s["server"]):
                out.append({"id": f"dns-{s['server']}", "severity": "medium", "category": "Availability",
                            "title": f"DNS resolver {s['server']} failing", "entity": s["server"],
                            "detail": f"Name lookups through this resolver have failed for {SUSTAIN_MIN}+ minutes.", "action": "Check resolver.",
                            "since": health.get("timestamp", now)})
    if not any(config.enabled(s) for s in ("opnsense", "syslog", "netflow", "zeek")):
        out.append({"id": "coverage", "severity": "info", "category": "Coverage",
                    "title": "Sensor coverage limited to this machine", "entity": "Sentinel Home",
                    "detail": "Traffic of other devices is not visible until a firewall or mirror-port integration is on.",
                    "action": "See the Integrations page for what each one adds.", "since": now})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda f: order[f["severity"]])
    return out


SEVERITY_POINTS = {"critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0}
SUSTAIN_MIN = 5


def grade_for(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"


def posture_score(devices: list[dict], fnds: list[dict]) -> dict:
    """100 minus points per open finding. `breakdown` lists exactly which findings cost what."""
    breakdown = [{"id": f["id"], "title": f["title"], "severity": f["severity"], "category": f["category"],
                  "points": SEVERITY_POINTS[f["severity"]]} for f in fnds if SEVERITY_POINTS[f["severity"]]]
    breakdown.sort(key=lambda b: -b["points"])
    penalty = sum(b["points"] for b in breakdown)
    score = max(0, 100 - penalty)
    return {"score": score, "grade": grade_for(score), "penalty": penalty, "breakdown": breakdown,
            "weights": SEVERITY_POINTS}


def parse_nmap_xml(xml: str) -> list[dict]:
    import xml.etree.ElementTree as ET
    ports = []
    root = ET.fromstring(xml)
    for p in root.iter("port"):
        st = p.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = p.find("service")
        ports.append({
            "port": int(p.get("portid")),
            "proto": p.get("protocol"),
            "service": svc.get("name") if svc is not None else "",
            "product": " ".join(x for x in [(svc.get("product") if svc is not None else ""),
                                            (svc.get("version") if svc is not None else "")] if x),
            "risky": int(p.get("portid")) in RISKY_PORTS,
        })
    return ports


def valid_lan_ip(ip: str) -> bool:
    """Route guard: only addresses inside network.subnets are accepted as device ids."""
    return config.in_lan(ip)


def dumps(o) -> str:
    return json.dumps(o, default=str)
