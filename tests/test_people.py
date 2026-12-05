import sys, time, sqlite3

import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
import people as P  # noqa: E402
import inventory as I  # noqa: E402


ROSTER = """presence:
  people:
    - {name: Alex, aliases: [alexander]}
    - {name: Sam, aliases: [samantha]}
    - {name: Robin, aliases: [rob]}
    - {name: Kim}
"""


@pytest.fixture(autouse=True)
def _roster(tmp_path):
    from sentinel_home import config
    (tmp_path / "sentinel.config.yaml").write_text(ROSTER)
    config.reset()


def test_name_owner_aliases(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "DB", tmp_path / "people.sqlite")
    cases = {"Sams-MBP": "Sam", "rob's Echo Show": "Robin", "Kims-HomePod-2": "Kim", "Alexs-iPhone": "Alex",
             "Robin’s iPad": "Robin", "Robins-iPhone": "Robin", "Samantha's Watch": "Sam",
             "Living-Room": None, "Master-Bedroom": None, "iPhone": None, "Watch": None}
    for text, want in cases.items():
        assert P.name_owner(text) == want, text


def test_no_roster_means_no_owner(tmp_path, monkeypatch):
    from sentinel_home import config
    (tmp_path / "sentinel.config.yaml").write_text("")
    config.reset()
    monkeypatch.setattr(P, "DB", tmp_path / "people2.sqlite")
    assert P.name_owner("Alexs-iPhone") is None and P.people() == []


def test_assign_overrides_name(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "DB", tmp_path / "people.sqlite")
    d = {"mac": "AA:BB:CC:00:11:22", "hostname": "Alexs-iPhone", "identity": {}}
    assert P.owner_of(d) == ("Alex", "name")
    P.assign("aa:bb:cc:00:11:22", "Robin", "claim")
    assert P.owner_of(d) == ("Robin", "claim")
    P.assign("aa:bb:cc:00:11:22", None)
    assert P.owner_of(d) == ("Alex", "name")


def test_claim_matches_rejoin(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "DB", tmp_path / "people.sqlite")
    monkeypatch.setattr(P, "_active_ips", lambda: {})
    monkeypatch.setattr(P, "_claim_watch", lambda *a: None)
    cid = P.claim_start("Kim", ["aa:aa:aa:aa:aa:aa"])
    assert P.claim_check(cid, [])["status"] == "waiting"
    with P.db() as c:   # pretend the claim began 30 s ago
        c.execute("UPDATE claims SET started=started-30 WHERE id=?", (cid,)); c.commit()
    t = time.time() - 10
    r = P.claim_check(cid, [(t, "02:00:00:00:00:83", "DHCPREQUEST")])
    assert r["status"] == "matched" and r["result"][0]["mac"] == "02:00:00:00:00:83"


def test_claim_matches_ping_gap_without_dhcp(tmp_path, monkeypatch):
    """Apple devices rejoin without DHCP; the reachability gap alone must match."""
    monkeypatch.setattr(P, "DB", tmp_path / "people.sqlite")
    monkeypatch.setattr(P, "_active_ips", lambda: {"192.168.1.26": "02:00:00:00:00:83"})
    monkeypatch.setattr(P, "_claim_watch", lambda *a: None)
    cid = P.claim_start("Alex", [])
    with P.db() as c:
        c.execute("UPDATE claims SET started=started-30, result=? WHERE id=?",
                  (__import__("json").dumps({"ping": [{"ip": "192.168.1.26", "gap": 9, "ts": time.time() - 6}]}), cid)); c.commit()
    r = P.claim_check(cid, [])
    assert r["status"] == "matched" and r["result"][0]["mac"] == "02:00:00:00:00:83" and "9 s" in r["result"][0]["how"]


def _sess(pairs):
    from datetime import datetime, timezone
    iso = lambda t: datetime.fromtimestamp(t, tz=timezone.utc).isoformat()
    return [{"start": iso(a), "end": iso(b) if b else None} for a, b in pairs]


def test_copresence_suggests_owner():
    now = time.time()
    days = [(now - 86400 * k - 30000, now - 86400 * k - 3000) for k in range(1, 6)]   # home ~7.5 h a day
    other = [(now - 86400 * k - 60000, now - 86400 * k - 50000) for k in range(1, 6)]
    jitter = [(a + 120, b - 90) for a, b in days]                                     # watch follows the phone
    s = {"phone-kim": _sess(days), "phone-x": _sess(other), "watch": _sess(jitter)}
    out = P.suggestions(s, {"phone-kim": "Kim", "phone-x": "Alex"}, ["watch"])
    assert out["watch"][0]["person"] == "Kim"


def test_inventory_merge(tmp_path):
    db = sqlite3.connect(tmp_path / "d.sqlite")
    db.execute("CREATE TABLE devices (ip TEXT PRIMARY KEY, mac TEXT, hostname TEXT, vendor TEXT, first_seen TEXT, last_seen TEXT, status TEXT, notes TEXT)")
    db.execute("INSERT INTO devices VALUES ('192.168.1.60','02:00:00:00:00:83',NULL,NULL,'2026-10-20T00:00:00Z','x','active','')")
    db.execute("INSERT INTO devices VALUES ('10.0.0.20','02:00:00:00:00:f3',NULL,NULL,'2026-10-20T00:00:00Z','x','active','')")
    leases = [{"address": "192.168.1.26", "hwaddr": "02:00:00:00:00:83", "hostname": "Watch"},
              {"address": "192.168.1.109", "hwaddr": "aa:bb:cc:dd:ee:ff", "hostname": "*"}]
    arp = [{"ip": "192.168.1.26", "mac": "02:00:00:00:00:83", "intf_description": "LAN"},
           {"ip": "192.168.1.109", "mac": "aa:bb:cc:dd:ee:ff", "intf_description": "LAN"},
           {"ip": "203.0.113.1", "mac": "02:00:00:00:00:72", "intf_description": "WAN"}]
    active, new = I.merge(leases, arp, db, now="2026-10-28T00:00:00Z")
    rows = {r[0]: r for r in db.execute("SELECT ip, mac, hostname, first_seen, status FROM devices")}
    assert active == 2 and new == ["192.168.1.109"]                       # the Watch moved address: not "new"
    assert rows["192.168.1.26"][3] == "2026-10-20T00:00:00Z"          # history carried over
    assert "192.168.1.60" not in rows                                   # old address retired
    assert rows["192.168.1.109"][2] is None                               # "*" is not a hostname
    assert rows["10.0.0.20"][4] == "inactive"                        # setup-network leftover
    assert "203.0.113.1" not in rows                                    # WAN side never enters inventory
