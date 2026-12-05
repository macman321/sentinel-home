"""Real lines captured from OPNsense 26.7.7 on 2026-10-26: daemon noise must be skipped, not 'unparsed'."""
from ingest import parsers as P


def test_suricata_rule_load_warning_skipped():
    m = "[100678] <Warning> -- flowbit 'ET.armwget' is checked but not set. Checked in 2024241 and 1 other sigs"
    assert P.parse_suricata(m) == {"_skip": "daemon"}


def test_suricata_engine_notice_skipped():
    assert P.parse_suricata("[100678] <Notice> -- Threads created -> W: 2 FM: 1 FR: 1   Engine started.") == {"_skip": "daemon"}


def test_suricata_fast_alert_still_parsed():
    m = ("[1:2024241:3] ET MALWARE Test [**] [Classification: A Network Trojan was detected] [Priority: 1] "
         "{TCP} 192.168.1.50:51515 -> 203.0.113.9:443")
    r = P.parse_suricata(m)
    assert r["sid"] == 2024241 and r["src"] == "192.168.1.50" and r["dport"] == 443


def test_unbound_histogram_skipped():
    assert P.parse_unbound("[31793:0] info:    0.000000    0.000001 1") == {"_skip": "daemon"}


def test_unbound_query_still_parsed():
    r = P.parse_unbound("[31793:0] info: 10.0.0.50 example.com. A IN")
    assert r and r["qname"] == "example.com" and r["client_ip"] == "10.0.0.50"


def test_dnsmasq_router_solicit_skipped():
    assert P.parse_dnsmasq_dhcp("RTR-SOLICIT(igb1) 02:00:00:00:00:f3") == {"_skip": "daemon"}
    assert P.parse_dnsmasq_dhcp("router advertisement on igb1") == {"_skip": "daemon"}


def test_dnsmasq_ack_still_parsed():
    r = P.parse_dnsmasq_dhcp("1234 DHCPACK(igb1) 10.0.0.2 02:00:00:00:00:08 sample-switch")
    assert r["ip"] == "10.0.0.2" and r["hostname"] == "sample-switch"
