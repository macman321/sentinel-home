"""Test setup. No test touches hardware or the network: every test gets an empty config (all defaults)
and a private temporary data folder."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.dirname(os.path.abspath(__file__))
for p in (os.path.join(ROOT, "app"), ROOT, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

TEST_PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path, monkeypatch):
    from sentinel_home import config
    monkeypatch.setenv("SENTINEL_CONFIG", str(tmp_path / "sentinel.config.yaml"))   # does not exist: defaults
    monkeypatch.setenv("SENTINEL_DATA", str(tmp_path / "data"))
    for k in ("SENTINEL_DEMO", "SENTINEL_PORT", "SENTINEL_SETUP_PASSWORD", "OPNSENSE_API_KEY", "OPNSENSE_API_SECRET"):
        monkeypatch.delenv(k, raising=False)
    config.reset()
    yield
    config.reset()


APP_MODULES = ("app", "security", "intel", "identity", "people", "presence", "telemetry", "inside", "perimeter",
               "connections", "home_traffic", "inventory", "traffic", "maptiles", "rdns")


def load_dashboard(tmp_path, monkeypatch, text="", demo=False, password=TEST_PASSWORD):
    """Import a fresh copy of the dashboard (app/app.py) against a config file containing `text`.
    Nothing is started: importing the app starts no collectors."""
    import bcrypt
    import json
    from sentinel_home import config
    (tmp_path / "sentinel.config.yaml").write_text(text)
    if demo:
        monkeypatch.setenv("SENTINEL_DEMO", "1")
    config.reset()
    if password is not None:
        auth = config.auth_file()
        auth.parent.mkdir(parents=True, exist_ok=True)
        auth.write_text(json.dumps({"password_hash": bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)).decode(),
                                    "secret_key": "t" * 64}))
    for m in APP_MODULES:
        sys.modules.pop(m, None)
    import app as dashboard
    dashboard.app.config["TESTING"] = True
    return dashboard


def sign_in(client, password=TEST_PASSWORD):
    """Log a Flask test client in. Returns the CSRF token for later POSTs."""
    import re
    page = client.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = client.post("/login", data={"password": password, "csrf": token})
    assert r.status_code == 302, r.status_code
    html = client.get("/integrations").get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


@pytest.fixture
def dashboard_off(tmp_path, monkeypatch):
    """Dashboard with every integration switched off."""
    yield load_dashboard(tmp_path, monkeypatch, "health:\n  enabled: false\nlocal_sensor:\n  enabled: false\n")
    for m in APP_MODULES:
        sys.modules.pop(m, None)


@pytest.fixture
def dashboard_demo(tmp_path, monkeypatch):
    d = load_dashboard(tmp_path, monkeypatch, demo=True)
    from sentinel_home import demo
    demo.seed(d.DATA_DIR)
    demo.prefill_geo()
    yield d
    for m in APP_MODULES:
        sys.modules.pop(m, None)
