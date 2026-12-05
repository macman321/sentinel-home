"""The dashboard itself: sign-in, CSRF, rate limit, every page with everything off, and demo mode.
Uses Flask's test client: no server is started and nothing touches the network."""
import json
import re

import pytest

from conftest import TEST_PASSWORD, load_dashboard, sign_in

PAGES = ["/", "/network", "/devices", "/devices/192.168.1.30", "/people", "/presence", "/threats", "/perimeter",
         "/inside", "/automation", "/connections", "/dns", "/traffic", "/health", "/forensics", "/integrations"]
APIS = ["/api/overview", "/api/devices", "/api/people", "/api/findings", "/api/posture/history", "/api/connections",
        "/api/connections?scope=mac", "/api/integrations", "/api/dns", "/api/actions", "/api/presence", "/api/health",
        "/api/traffic/processes", "/api/traffic/home", "/api/traffic/home/latest", "/api/traffic/history",
        "/api/captures", "/api/perimeter", "/api/inside"]
BAD_TEXT = re.compile(r"Traceback|Internal Server Error|werkzeug|jinja2")


# ---------------------------------------------------------------- setup and sign-in
def test_refuses_to_start_without_a_password(tmp_path, monkeypatch):
    with pytest.raises(Exception) as e:
        load_dashboard(tmp_path, monkeypatch, password=None)
    assert type(e.value).__name__ == "NotSetUp" and "setup" in str(e.value)


def test_setup_command_stores_only_a_hash(tmp_path, monkeypatch, capsys):
    import os
    import stat
    import bcrypt
    from sentinel_home import __main__ as cli, config
    monkeypatch.setenv("SENTINEL_SETUP_PASSWORD", "short")
    with pytest.raises(SystemExit):
        cli.main(["setup"])
    monkeypatch.setenv("SENTINEL_SETUP_PASSWORD", "a long enough password")
    assert cli.main(["setup"]) == 0
    auth = config.auth_file()
    data = json.loads(auth.read_text())
    assert stat.S_IMODE(os.stat(auth).st_mode) == 0o600
    assert "a long enough password" not in auth.read_text()
    assert bcrypt.checkpw(b"a long enough password", data["password_hash"].encode())
    assert len(data["secret_key"]) >= 64
    assert "a long enough password" not in capsys.readouterr().out
    # the unattended-install variable is read by setup only: the app never looks at it
    for name in ("app/app.py", "app/security.py", "sentinel_home/runner.py", "sentinel_home/config.py"):
        assert "SENTINEL_SETUP_PASSWORD" not in (config.PROJECT / name).read_text()


def test_pages_need_sign_in(dashboard_off):
    c = dashboard_off.app.test_client()
    for p in PAGES:
        r = c.get(p)
        assert r.status_code == 302 and "/login" in r.headers["Location"], p
    assert c.get("/api/devices").status_code in (401, 302)


def test_wrong_password_refused_and_right_one_accepted(dashboard_off):
    c = dashboard_off.app.test_client()
    token = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").get_data(as_text=True)).group(1)
    r = c.post("/login", data={"password": "not the password", "csrf": token})
    assert r.status_code in (200, 401) and "/login" not in r.headers.get("Location", "")
    assert c.get("/").status_code == 302                                   # still signed out
    token = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").get_data(as_text=True)).group(1)
    r = c.post("/login", data={"password": TEST_PASSWORD, "csrf": token})
    assert r.status_code == 302
    assert c.get("/").status_code == 200


def test_session_cookie_flags(tmp_path, monkeypatch):
    d = load_dashboard(tmp_path, monkeypatch, "server:\n  behind_https: true\nhealth:\n  enabled: false\n"
                                              "local_sensor:\n  enabled: false\n")
    c = d.app.test_client()
    cookie = c.get("/login").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" in cookie


def test_cookie_not_secure_on_plain_http(dashboard_off):
    cookie = dashboard_off.app.test_client().get("/login").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" not in cookie


def test_login_rate_limit(tmp_path, monkeypatch):
    d = load_dashboard(tmp_path, monkeypatch, 'auth:\n  login_rate_limit: "3 per minute"\nhealth:\n  enabled: false\n'
                                              "local_sensor:\n  enabled: false\n")
    c = d.app.test_client()
    token = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").get_data(as_text=True)).group(1)
    codes = [c.post("/login", data={"password": "wrong", "csrf": token}).status_code for _ in range(5)]
    assert codes[:3].count(429) == 0 and codes[3:] == [429, 429], codes
    body = c.post("/login", data={"password": "wrong", "csrf": token}).get_data(as_text=True)
    assert not BAD_TEXT.search(body)


# ---------------------------------------------------------------- CSRF
def test_login_without_csrf_refused(dashboard_off):
    c = dashboard_off.app.test_client()
    c.get("/login")
    assert c.post("/login", data={"password": TEST_PASSWORD}).status_code == 400
    assert c.get("/").status_code == 302


def test_every_state_changing_route_needs_csrf(dashboard_off):
    app = dashboard_off.app
    c = app.test_client()
    token = sign_in(c)
    checked = 0
    for rule in app.url_map.iter_rules():
        if rule.endpoint in ("static", "login") or not (rule.methods & {"POST", "PUT", "PATCH", "DELETE"}):
            continue
        url = rule.rule.replace("<ip>", "192.168.1.30").replace("<int:aid>", "1").replace("<verb>", "approve") \
                       .replace("<int:rid>", "1")
        assert "<" not in url, url
        r = c.post(url, json={})
        assert r.status_code == 403, (url, r.status_code)                 # no token: refused
        r = c.post(url, json={}, headers={"X-CSRF-Token": "wrong"})
        assert r.status_code == 403, (url, r.status_code)
        if rule.endpoint != "logout":
            r = c.post(url, json={}, headers={"X-CSRF-Token": token})
            assert r.status_code != 403, (url, r.status_code)             # with the token: gets past the check
        checked += 1
    assert checked >= 12


def test_logout_is_post_with_csrf(dashboard_off):
    c = dashboard_off.app.test_client()
    token = sign_in(c)
    assert c.get("/logout").status_code == 405
    assert c.post("/logout").status_code == 403 and c.get("/").status_code == 200
    assert c.post("/logout", data={"csrf": token}).status_code == 302
    assert c.get("/").status_code == 302


# ---------------------------------------------------------------- everything off
def test_everything_disabled_serves_every_page(dashboard_off):
    c = dashboard_off.app.test_client()
    sign_in(c)
    with_empty_state = 0
    for p in PAGES:
        r = c.get(p)
        html = r.get_data(as_text=True)
        assert r.status_code == 200, p
        assert not BAD_TEXT.search(html), p
        assert "demo-badge" not in html
        if 'panel empty-state' in html:
            with_empty_state += 1
            assert "sentinel.config.yaml" in html and "What this page shows" in html, p
    assert with_empty_state >= 10
    for a in APIS:
        r = c.get(a)
        assert r.status_code == 200 and r.is_json, a
    assert c.get("/api/devices").get_json()["devices"] == []


def test_integrations_page_lists_every_integration(dashboard_off):
    from sentinel_home import config
    c = dashboard_off.app.test_client()
    sign_in(c)
    items = c.get("/api/integrations").get_json()["items"]
    assert {i["section"] for i in items} == {s for s, *_ in config.INTEGRATIONS}
    for i in items:
        assert i["state"] == "off" and i["hint"], i


def test_disabled_features_refuse_politely(dashboard_off):
    c = dashboard_off.app.test_client()
    h = {"X-CSRF-Token": sign_in(c)}
    for url in ("/api/capture", "/api/discover", "/api/devices/192.168.1.30/scan", "/api/actions/propose"):
        r = c.post(url, json={"kind": "quarantine", "target": "192.168.1.30"}, headers=h)
        assert r.status_code == 409 and "sentinel.config.yaml" in r.get_json()["error"], url


def test_bad_input_is_rejected(dashboard_off):
    c = dashboard_off.app.test_client()
    sign_in(c)
    for bad in ("/devices/8.8.8.8", "/devices/not-an-ip", "/devices/192.168.1.1;ls", "/api/devices/999.1.1.1"):
        r = c.get(bad)
        assert r.status_code == 404, bad
        assert not BAD_TEXT.search(r.get_data(as_text=True))
    assert c.get("/no-such-page").status_code == 404


def test_security_headers_on_pages(dashboard_off):
    h = dashboard_off.app.test_client().get("/login").headers
    assert "script-src 'self'" in h["Content-Security-Policy"] and h["X-Frame-Options"] == "DENY"


# ---------------------------------------------------------------- demo mode
def test_demo_mode_fills_every_page(dashboard_demo):
    c = dashboard_demo.app.test_client()
    sign_in(c)
    for p in PAGES:
        r = c.get(p)
        html = r.get_data(as_text=True)
        assert r.status_code == 200, p
        assert "demo-badge" in html and "Demo data" in html, p
        assert 'panel empty-state' not in html, p
        assert not BAD_TEXT.search(html), p
    for a in APIS + ["/api/devices/192.168.1.30", "/api/devices/192.168.1.30/inside", "/api/devices/192.168.1.30/traffic"]:
        r = c.get(a)
        assert r.status_code == 200 and r.is_json, a


def test_demo_data_is_fictional(dashboard_demo):
    c = dashboard_demo.app.test_client()
    sign_in(c)
    devs = c.get("/api/devices").get_json()["devices"]
    assert len(devs) >= 12
    for d in devs:
        assert d["ip"].startswith("192.168.1."), d["ip"]
        assert d["mac"].startswith("02:00:00"), d["mac"]
    names = " ".join(str(d.get("name") or d.get("hostname")) for d in devs)
    assert "Sample TV" in names
    people = c.get("/api/people").get_json()
    assert sorted(p["name"] for p in people["roster"]) == ["Alex", "Sam"]
    assert c.get("/api/integrations").get_json()["demo"] is True
    assert c.get("/api/findings").get_json()["findings"]
    assert c.get("/api/connections").get_json()["rows"]


def test_demo_never_acts(dashboard_demo):
    c = dashboard_demo.app.test_client()
    h = {"X-CSRF-Token": sign_in(c)}
    for url in ("/api/capture", "/api/discover", "/api/devices/192.168.1.30/scan"):
        r = c.post(url, json={}, headers=h)
        assert r.status_code == 409 and "demo" in r.get_json()["error"].lower(), url
    r = c.post("/api/actions/1/approve", json={}, headers=h)          # approving the sample quarantine
    assert r.status_code in (200, 409)
    acts = c.get("/api/actions").get_json()
    assert acts["enforcement_live"] is False                           # dry run only: no firewall exists


def test_firewall_rules_can_never_be_automatic(dashboard_demo):
    c = dashboard_demo.app.test_client()
    h = {"X-CSRF-Token": sign_in(c)}
    rules = c.get("/api/actions").get_json()["rules"]
    blocking = [r for r in rules if r["action"] in ("quarantine", "block_ip")]
    assert blocking and all(r["mode"] != "auto" for r in blocking)
    r = c.post("/api/rules/%d" % blocking[0]["id"], json={"mode": "auto"}, headers=h)
    assert r.status_code == 400 and "approval" in r.get_json()["error"]


def test_templates_do_not_mark_device_strings_safe():
    from sentinel_home import config
    for t in (config.PROJECT / "app" / "templates").glob("*.html"):
        assert "|safe" not in t.read_text().replace(" ", ""), t.name
    for py in list((config.PROJECT / "app").glob("*.py")) + list((config.PROJECT / "scripts").glob("*.py")) + \
            list((config.PROJECT / "ingest").glob("*.py")) + list((config.PROJECT / "sentinel_home").glob("*.py")):
        assert "shell=True" not in py.read_text(), py.name
    for js in (config.PROJECT / "app" / "static" / "js").glob("*.js"):
        text = js.read_text()
        for dialog in ("alert(", "confirm(", "prompt("):
            assert not re.search(r"(?<![\w.])" + re.escape(dialog), text), (js.name, dialog)


def test_firewall_watch_problem_becomes_a_finding(tmp_path, monkeypatch):
    import time
    d = load_dashboard(tmp_path, monkeypatch, "health:\n  enabled: false\nlocal_sensor:\n  enabled: false\n"
                                              "firewall_watch:\n  enabled: true\n")
    assert d.firewall_watch_findings() == []                                  # no report yet
    d.DATA_DIR.mkdir(parents=True, exist_ok=True)
    (d.DATA_DIR / "fw_watch.json").write_text(json.dumps(
        {"ts": time.time(), "level": "down", "problems": ["the firewall's WAN port is down"], "facts": {}}))
    f = d.firewall_watch_findings()
    assert f and f[0]["severity"] == "high" and "WAN port" in f[0]["detail"]
    (d.DATA_DIR / "fw_watch.json").write_text(json.dumps({"ts": time.time() - 3600, "level": "down", "problems": ["x"]}))
    assert d.firewall_watch_findings() == []                                  # stale report is ignored
