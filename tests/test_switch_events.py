"""Switch syslog: link flaps and logins from a managed switch become device_events."""
from ingest import parsers as P

SW = "10.0.0.2"


def route(line, peer=SW):
    rec = P.parse_syslog(line)
    rec["peer"] = peer
    return P.Dispatcher(network_devices={SW}).route(rec)


def test_link_down():
    t, r, s = route("<189>Oct 27 10:33:44 sample-switch 34023: Tw1/0/2 changed state to down.")
    assert (t, s) == ("device_events", "switch")
    assert r["kind"] == "link_down" and r["port"] == "Tw1/0/2" and r["severity"] == 5


def test_link_up():
    _, r, _ = route("<189>Oct 27 10:33:46 sample-switch 34024: Tw1/0/2 changed state to up.")
    assert r["kind"] == "link_up"


def test_login():
    _, r, _ = route("<189>Oct 27 10:35:19 sample-switch 34025: Login the web by admin on web (10.0.0.20).")
    assert r["kind"] == "login" and r["port"] == "10.0.0.20"


def test_opnsense_lines_unaffected():
    t, r, s = route("<30>1 2026-10-27T01:37:03+00:00 OPNsense.internal unbound 1 - - [1:0] info: 10.0.0.50 example.com. A IN",
                    peer="10.0.0.1")
    assert t == "dns_queries" and r["qname"] == "example.com"
