"""Config loading: safe defaults, a missing file, and bad values that must name the fix."""
import pytest
import yaml

from sentinel_home import config


def _write(tmp_path, text):
    (tmp_path / "sentinel.config.yaml").write_text(text)
    config.reset()


def test_missing_file_gives_safe_defaults():
    cfg = config.get()
    assert cfg["server"]["host"] == "127.0.0.1" and cfg["demo"] is False
    on = [s for s, *_ in config.INTEGRATIONS if cfg[s]["enabled"]]
    assert on == ["health", "local_sensor"]                 # the two that only look at this computer
    for sensitive in ("presence", "zeek", "packet_capture", "automation"):
        assert cfg[sensitive]["enabled"] is False
    assert cfg["opnsense"]["verify_tls"] is True
    assert cfg["discovery"]["port_scan"] is False


def test_example_file_matches_defaults_and_documents_every_setting():
    text = config.EXAMPLE.read_text()
    assert yaml.safe_load(text) == config.DEFAULTS
    # every section header is preceded by a comment
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line and not line.startswith((" ", "#")) and line.endswith(":"):
            assert lines[i - 1].startswith("#"), line


def test_partial_file_merges_over_defaults(tmp_path):
    _write(tmp_path, "server:\n  port: 9000\nnetwork:\n  subnets: ['10.0.0.0/24']\n  gateway: 10.0.0.1\n")
    cfg = config.get()
    assert cfg["server"]["port"] == 9000 and cfg["server"]["host"] == "127.0.0.1"
    assert config.in_lan("10.0.0.7") and not config.in_lan("192.168.1.7")
    assert config.gateway() == "10.0.0.1"


@pytest.mark.parametrize("text,needle", [
    ("server:\n  port: 99999\n", "server.port"),
    ("server:\n  prot: 8000\n", "prot"),
    ("health:\n  enabled: 'yes'\n", "health.enabled"),
    ("network:\n  subnets: ['not-a-subnet']\n", "network.subnets"),
    ("network:\n  gateway: router\n", "network.gateway"),
    ("zeek:\n  enabled: true\n", "zeek.interface"),
    ("opnsense:\n  enabled: true\n  url: http://192.168.1.1\n", "https://"),
    ("opnsense:\n  api_key_env: 'abc def'\n", "NAME of an environment variable"),
    ("auth:\n  cloudflare_access:\n    enabled: true\n", "team_domain"),
    ("presence:\n  people:\n    - {role: adult}\n", "needs a 'name'"),
    ("server: 8000\n", "server"),
    ("server:\n  port: [1\n", "sentinel.config.yaml"),
])
def test_bad_values_explain_the_fix(tmp_path, text, needle):
    _write(tmp_path, text)
    with pytest.raises(config.ConfigError) as e:
        config.get()
    assert needle in str(e.value), str(e.value)
    assert "Traceback" not in str(e.value)


def test_secrets_come_from_environment_only(tmp_path, monkeypatch):
    _write(tmp_path, "opnsense:\n  api_key_env: MY_FW_KEY\n")
    assert config.secret("MY_FW_KEY") is None
    monkeypatch.setenv("MY_FW_KEY", "value-from-env")
    assert config.secret(config.get()["opnsense"]["api_key_env"]) == "value-from-env"


def test_demo_replaces_the_real_network(tmp_path, monkeypatch):
    _write(tmp_path, "network:\n  subnets: ['10.20.30.0/24']\n  gateway: 10.20.30.1\n  label: Private\n"
                     "presence:\n  people:\n    - {name: Realperson}\n")
    monkeypatch.setenv("SENTINEL_DEMO", "1")
    config.reset()
    cfg = config.get()
    assert cfg["demo"] is True and cfg["network"]["subnets"] == ["192.168.1.0/24"]
    assert [p["name"] for p in cfg["presence"]["people"]] == ["Alex", "Sam"]
    assert config.enabled("opnsense") is True and config.really_enabled("opnsense") is False
    assert config.data_dir().name == "demo"


def test_runner_starts_no_child_process_by_default_or_in_demo(tmp_path, monkeypatch):
    from sentinel_home import runner
    assert runner.child_specs(config.get()) == []
    _write(tmp_path, "syslog:\n  enabled: true\nzeek:\n  enabled: true\n  interface: eth9\n")
    names = [s["name"] for s in runner.child_specs(config.get())]
    assert names == ["ingest", "zeek"]
    assert "192.168.1.0/24" in runner.zeek_site_policy(config.get())
    monkeypatch.setenv("SENTINEL_DEMO", "1")
    config.reset()
    assert runner.child_specs(config.get()) == []
