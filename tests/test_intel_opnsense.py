import gzip
import json
import os

import pytest

from ingest import intel
from ingest.opnsense import OPNsense


# ---------------- intel (offline, synthetic feed files) ----------------
@pytest.fixture
def intel_dir(tmp_path):
    d = tmp_path / "intel"
    d.mkdir()
    (d / "feodo_ipblocklist_recommended.txt").write_text("# header\r\n203.0.113.211\r\n# END 1 entries")
    (d / "feodo_ipblocklist.txt").write_text("# h\n203.0.113.211\n203.0.113.246\n")
    (d / "spamhaus_drop_v4.json").write_text(
        '{"cidr":"198.18.16.0/20","sblid":"SBL256894","rir":"apnic"}\n'
        '{"type":"metadata","timestamp":1,"records":1}\n')
    (d / "spamhaus_drop_v6.json").write_text('{"cidr":"2001:db8:5280::/29","sblid":"SBL1","rir":"ripencc"}\n')
    (d / "threatfox_recent.json").write_text(json.dumps({"query_status": "ok", "data": [
        {"ioc": "203.0.113.9:8443", "ioc_type": "ip:port", "malware_printable": "Cobalt Strike",
         "threat_type": "botnet_cc"},
        {"ioc": "bad-c2.example", "ioc_type": "domain", "malware_printable": "AsyncRAT",
         "threat_type": "botnet_cc"}]}))
    (d / "urlhaus_recent.json").write_text(json.dumps({"urls": [
        {"url": "http://malware.example.net/x.exe", "host": "malware.example.net", "threat": "malware_download"},
        {"url": "http://198.51.100.66/bin.sh", "host": "198.51.100.66", "threat": "malware_download"}]}))
    with gzip.open(d / "ip2asn-v4.tsv.gz", "wt") as f:
        f.write("8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n9.9.9.0\t9.9.9.255\t0\tNone\tNot routed\n")
    return str(d)


def test_ip_and_domain_intel(intel_dir):
    db = intel.IntelDB(intel_dir)
    assert db.counts["feodo"] == 2 and db.counts["spamhaus_drop_v4"] == 1
    assert db.counts["threatfox"] == 2 and db.counts["urlhaus"] == 2
    h = db.ip_intel("203.0.113.211")
    assert h[0]["feed"] == "feodo" and "recommended" in h[0]["detail"]
    assert db.ip_intel("198.18.31.255")[0]["indicator"] == "198.18.16.0/20"
    assert db.ip_intel("198.18.32.0") == []
    assert db.ip_intel("2001:db8:5280:1::1")[0]["feed"] == "spamhaus_drop"
    assert db.ip_intel("203.0.113.9")[0]["port"] == 8443
    assert db.ip_intel("198.51.100.66")[0]["feed"] == "urlhaus"
    assert db.ip_intel("not-an-ip") == []
    d = db.domain_intel("www.bad-c2.example.")
    assert d[0]["indicator"] == "bad-c2.example" and d[0]["match"] == "parent"
    assert db.domain_intel("malware.example.net")[0]["match"] == "exact"
    assert db.domain_intel("example.net") == []


def test_geo_iptoasn_fallback_and_centroid(intel_dir):
    db = intel.IntelDB(intel_dir)  # no mmdb files in this dir
    g = db.geo("8.8.8.8")
    assert g["asn"] == 15169 and g["cc"] == "US" and g["as_org"] == "GOOGLE"
    assert g["latlon_source"] == "country_centroid" and g["lat"] == pytest.approx(37.09, abs=0.1)
    assert db.geo("9.9.9.9")["asn"] is None
    assert db.geo("192.168.1.5")["private"] is True


@pytest.mark.skipif(not os.path.exists(os.path.join(intel.INTEL_DIR, "dbip-country-lite.mmdb")),
                    reason="real DB-IP mmdb not downloaded")
def test_geo_real_dbip():
    g = intel.IntelDB().geo("8.8.8.8")
    assert g["cc"] == "US" and g["asn"] == 15169 and g["lat"] is not None


def test_refresh_skips_auth_feeds_without_key(tmp_path, monkeypatch):
    monkeypatch.setattr(intel, "INTEL_DIR", str(tmp_path))
    monkeypatch.setattr(intel, "abusech_key", lambda: None)
    calls = []

    def fake_fetch(url, dest, ent, method="GET", body=None, headers=None, timeout=60):
        calls.append((url, headers))
        with open(dest, "w") as f:
            f.write("{}\n")
        return "updated", 200
    monkeypatch.setattr(intel, "fetch", fake_fetch)
    monkeypatch.setattr(intel, "refresh_dbip", lambda meta, force=False: {"dbip_country": "fresh"})
    res = intel.refresh_all(include_iptoasn=False)
    assert res["urlhaus"] == res["threatfox"] == "skipped:needs_auth_key"
    assert res["feodo"] == "updated" and res["spamhaus_drop_v4"] == "updated"
    assert not any("abuse.ch/api" in u or "-api.abuse.ch" in u for u, _ in calls)
    # second run within a day: nothing re-fetched
    calls.clear()
    res2 = intel.refresh_all(include_iptoasn=False)
    assert res2["feodo"] == "fresh" and calls == []


def test_month_candidates():
    assert intel._month_candidates(1792986615) == ["2026-10", "2026-09"]
    assert intel._month_candidates(1767312000) == ["2026-01", "2025-12"]  # 2026-01-02


# ---------------- OPNsense client ----------------
class FakeResp:
    def __init__(self, code=200, data=None):
        self.status_code = code
        self._data = data if data is not None else {}
        self.text = json.dumps(self._data)

    def json(self):
        return self._data


class FakeSession:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        self.headers = {}
        self.auth = None
        self.verify = None

    def request(self, method, url, json=None, data=None, params=None, timeout=None):
        self.calls.append((method, url, json, data))
        for k, v in self.routes.items():
            if url.endswith(k):
                return v
        return FakeResp(404, {"error": "nope"})


def test_opnsense_off_by_default():
    s = FakeSession({})
    c = OPNsense(session=s)
    assert c.configured is False
    r = c.system_status()
    assert r["ok"] is False and r["configured"] is False and "opnsense.enabled" in r["error"]
    assert c.dhcp_leases()["configured"] is False
    assert c.base_url == "https://192.168.1.1"
    # dry-run still works
    assert c.alias_add("192.168.1.50")["dry_run"] is True
    assert s.calls == []


def test_opnsense_enabled_reads_secrets_from_env(tmp_path, monkeypatch):
    from sentinel_home import config
    (tmp_path / "sentinel.config.yaml").write_text(
        "opnsense:\n  enabled: true\n  url: https://firewall.example:8443/\n")
    config.reset()
    assert OPNsense().configured is False and ".env" in OPNsense().why_not()
    monkeypatch.setenv("OPNSENSE_API_KEY", "k")
    monkeypatch.setenv("OPNSENSE_API_SECRET", "s")
    c = OPNsense()
    assert c.configured is True and c.base_url == "https://firewall.example:8443"


def test_demo_never_uses_the_firewall(tmp_path, monkeypatch):
    from sentinel_home import config
    (tmp_path / "sentinel.config.yaml").write_text("opnsense:\n  enabled: true\n")
    monkeypatch.setenv("OPNSENSE_API_KEY", "k")
    monkeypatch.setenv("OPNSENSE_API_SECRET", "s")
    monkeypatch.setenv("SENTINEL_DEMO", "1")
    config.reset()
    c = OPNsense()
    assert c.configured is False and "demo" in c.why_not()


@pytest.mark.parametrize("ip", ["192.168.1.1", "192.168.1.77", "127.0.0.1", "224.0.0.1"])
def test_protected_ips_refused(ip, tmp_path):
    from sentinel_home import config
    (tmp_path / "sentinel.config.yaml").write_text('network:\n  protected_ips: ["192.168.1.77"]\n')
    config.reset()
    s = FakeSession({})
    c = OPNsense(key="k", secret="s", session=s)
    for fn in (c.alias_add, c.alias_delete, c.kill_states, c.quarantine):
        r = fn(ip, dry_run=False)
        assert r["ok"] is False and r["refused"] is True
    assert s.calls == []


def test_dry_run_default_and_real_call():
    s = FakeSession({"/api/firewall/alias_util/add/SENTINEL_QUARANTINE": FakeResp(200, {"status": "done"}),
                     "/api/diagnostics/firewall/kill_states": FakeResp(200, {"result": "ok", "dropped_states": 3})})
    c = OPNsense(key="k", secret="s", session=s)
    r = c.quarantine("192.168.1.25")
    assert r["dry_run"] is True and s.calls == []
    r = c.quarantine("192.168.1.25", dry_run=False)
    assert r["ok"] is True
    assert s.calls[0] == ("POST", "https://192.168.1.1/api/firewall/alias_util/add/SENTINEL_QUARANTINE",
                          {"address": "192.168.1.25"}, None)
    assert s.calls[1][3] == {"filter": "192.168.1.25"}
    assert s.auth == ("k", "s") and s.verify is True
    assert c.alias_add("not-an-ip", dry_run=False)["refused"] is True


def test_dhcp_leases_kea_fallback():
    s = FakeSession({"/api/dnsmasq/leases/search": FakeResp(404),
                     "/api/kea/leases4/search": FakeResp(200, {"rows": [{"address": "192.168.1.9"}]})})
    c = OPNsense(key="k", secret="s", session=s)
    r = c.dhcp_leases()
    assert r["ok"] and r["server"] == "kea" and r["data"]["rows"][0]["address"] == "192.168.1.9"
    s2 = FakeSession({"/api/dnsmasq/leases/search": FakeResp(200, {"rows": [{"address": "x"}]})})
    r2 = OPNsense(key="k", secret="s", session=s2).dhcp_leases()
    assert r2["server"] == "dnsmasq"


def test_auth_error_reported_not_raised():
    s = FakeSession({"/api/core/system/status": FakeResp(401)})
    r = OPNsense(key="k", secret="s", session=s).system_status()
    assert r["ok"] is False and r["status"] == 401


def test_pinned_cert(tmp_path):
    pem = tmp_path / "ca.pem"
    pem.write_text("x")
    s = FakeSession({"/api/core/system/status": FakeResp(200, {"status": "ok"})})
    c = OPNsense(key="k", secret="s", session=s, ca_path=str(pem))
    assert c.system_status()["ok"] and s.verify == str(pem)
