from ingest import parsers as P


def test_dhcpnak_reason_is_not_a_hostname():
    for reason in ("wrong address", "wrong network", "address in use", "lease not found"):
        rec = P.parse_dnsmasq_dhcp(f"3016478512 DHCPNAK(igb1) 10.0.0.30 02:00:00:00:00:f2 {reason}")
        assert rec["event"] == "DHCPNAK" and rec["hostname"] is None, (reason, rec)


def test_dhcpack_keeps_real_hostname():
    rec = P.parse_dnsmasq_dhcp("3016478512 DHCPACK(igb1) 192.168.1.73 02:00:00:00:00:61 Sams-MBP")
    assert rec["hostname"] == "Sams-MBP"
