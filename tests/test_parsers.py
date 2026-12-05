import fixtures as F
from ingest import parsers as P


def route(line, d=None):
    d = d or P.Dispatcher()
    rec = P.parse_syslog(line)
    return d.route(rec), rec


def test_syslog_5424_with_sd():
    t = P.parse_iso("2026-10-25T21:14:03.123456-04:00")
    rec = P.parse_syslog(F.FW_V4_TCP, now=t + 60)  # pin the clock: the fixture's date must stay "recent"
    assert rec["fmt"] == "5424"
    assert rec["app"] == "filterlog" and rec["host"] == "fw.home.arpa" and rec["pid"] == "51244"
    assert rec["msg"].startswith("5,,,02f4")
    assert abs(rec["ts"] - t) < 1e-3


def test_syslog_3164():
    rec = P.parse_syslog(F.FW_V4_ICMP, now=P.parse_iso("2026-10-25T21:20:00-04:00"))
    assert rec["fmt"] == "3164" and rec["app"] == "filterlog" and rec["host"] == "fw.home.arpa"
    assert rec["msg"].startswith("12,,,")


def test_syslog_3164_no_host_and_no_pri():
    rec = P.parse_syslog("Oct 25 21:00:00 unbound[1]: [1:0] info: 10.0.0.2 a.b. A IN")
    assert rec["app"] == "unbound" and rec["host"] is None


def test_filterlog_v4_tcp():
    (t, r, s), rec = route(F.FW_V4_TCP)
    assert t == "fw_events" and s == "filterlog"
    assert r["action"] == "block" and r["iface"] == "igb1" and r["dir"] == "in"
    assert r["proto"] == "tcp" and r["src"] == "192.168.1.50" and r["dst"] == "203.0.113.5"
    assert r["sport"] == 51234 and r["dport"] == 443 and r["len"] == 60
    assert r["rule"] == "5" and r["tracker"] == "02f4bab031b57d1e30553ce08e0ec131" and r["ipver"] == 4


def test_filterlog_v4_udp():
    (t, r, s), _ = route(F.FW_V4_UDP)
    assert r["proto"] == "udp" and r["action"] == "pass" and r["dir"] == "out"
    assert (r["src"], r["sport"], r["dst"], r["dport"]) == ("192.168.1.51", 5353, "1.1.1.1", 53)


def test_filterlog_v4_icmp():
    (t, r, s), _ = route(F.FW_V4_ICMP)
    assert r["proto"] == "icmp" and r["src"] == "198.51.100.7" and r["dst"] == "192.168.1.70"
    assert r.get("sport") is None and r.get("dport") is None and r["len"] == 84


def test_filterlog_v6():
    (t, r, s), _ = route(F.FW_V6)
    assert r["ipver"] == 6 and r["proto"] == "tcp" and r["len"] == 80
    assert r["src"] == "2001:db8:68::10" and r["dst"] == "2606:4700::1111"
    assert r["sport"] == 51515 and r["dport"] == 443


def test_filterlog_v6_swapped_name_num_tolerated():
    msg = "99,,,x,igb1,match,pass,out,6,0x00,0x00000,64,17,udp,40,2001:db8::1,2001:db8::2,5000,53,12"
    r = P.parse_filterlog(msg)
    assert r["proto"] == "udp" and r["dport"] == 53


def test_filterlog_garbage():
    assert P.parse_filterlog("not,a,real,line") is None


def test_unbound_query_and_reply():
    (t, r, s), _ = route(F.UNBOUND_Q)
    assert t == "dns_queries" and r["kind"] == "query"
    assert r["client_ip"] == "192.168.1.50" and r["qname"] == "www.example.com" and r["qtype"] == "A"
    assert r["rcode"] is None and r["blocked"] == 0
    (t, r, s), _ = route(F.UNBOUND_R)
    assert r["kind"] == "reply" and r["rcode"] == "NOERROR"


def test_unbound_local_block():
    (t, r, s), _ = route(F.UNBOUND_BLOCK)
    assert r["blocked"] == 1 and r["client_ip"] == "192.168.1.52"
    assert r["qname"] == "ads.tracker.example" and r["kind"] == "local:always_nxdomain"


def test_unbound_noise_is_skipped():
    # Daemon housekeeping is counted as skipped (not an error) so the Integrations page stays truthful.
    (t, r, s), _ = route("<30>1 2026-10-25T21:15:00-04:00 fw unbound 1 - - [1:0] notice: init module 0: validator")
    assert t == "dns_queries" and r == {"_skip": "daemon"}


def test_suricata_alert():
    (t, r, s), _ = route(F.SURI_ALERT)
    assert t == "ids_alerts"
    assert (r["gid"], r["sid"], r["rev"]) == (1, 2027757, 3)
    assert r["msg"] == "ET DNS Query for .to TLD" and r["category"] == "Potentially Bad Traffic"
    assert r["severity"] == 2 and r["proto"] == "udp" and r["action"] == "allowed"
    assert (r["src"], r["sport"], r["dst"], r["dport"]) == ("192.168.1.50", 53211, "192.168.1.1", 53)


def test_suricata_drop():
    (t, r, s), _ = route(F.SURI_DROP)
    assert r["action"] == "blocked" and r["sid"] == 2400001 and r["src"] == "198.18.16.5"


def test_suricata_eve_json():
    (t, r, s), _ = route(F.SURI_EVE)
    assert r["sid"] == 2404000 and r["severity"] == 1 and r["dst"] == "203.0.113.211"
    assert r["category"] == "A Network Trojan was detected" and r["proto"] == "tcp"
    assert abs(r["ts"] - P.parse_iso("2026-10-25T21:16:02.481937-04:00")) < 1e-3


def test_suricata_v6_fastlog_addr():
    msg = "[1:1:1] X [Classification: Y] [Priority: 3] {TCP} 2001:db8::1:443 -> 2001:db8::2:5555"
    r = P.parse_suricata(msg)
    assert r["src"] == "2001:db8::1" and r["sport"] == 443 and r["dport"] == 5555


def test_dnsmasq_ack_with_detail_correlation():
    d = P.Dispatcher()
    for line in (F.DNSMASQ_VENDOR, F.DNSMASQ_OPTS):
        (t, r, s), _ = route(line, d)
        assert "_skip" in r
    (t, r, s), _ = route(F.DNSMASQ_ACK, d)
    assert t == "dhcp_leases" and r["event"] == "DHCPACK" and r["server"] == "dnsmasq"
    assert r["mac"] == "aa:bb:cc:dd:ee:ff" and r["ip"] == "192.168.1.25"
    assert r["hostname"] == "Alexs-Pixel" and r["iface"] == "igb1"
    assert r["vendor_class"] == "android-dhcp-14"
    assert r["fingerprint"] == "1,3,6,15,26,28,51,58,59,43"


def test_dnsmasq_ack_plain():
    (t, r, s), _ = route(F.DNSMASQ_ACK_PLAIN)
    assert r["hostname"] == "living-room-tv" and r["fingerprint"] is None


def test_kea_lease_alloc():
    (t, r, s), _ = route(F.KEA_ALLOC)
    assert t == "dhcp_leases" and r["server"] == "kea" and r["event"] == "DHCPACK"
    assert r["mac"] == "aa:bb:cc:dd:ee:01" and r["ip"] == "192.168.1.41"


def test_unknown_program():
    (t, r, s), _ = route(F.UNKNOWN)
    assert t is None and s == "unknown"


def test_tcp_octet_counting_and_lf():
    a = F.UNBOUND_Q.encode()
    b = F.FW_V4_UDP.encode()
    buf = b"%d %s%d %s" % (len(a), a, len(b), b) + F.UNBOUND_R.encode() + b"\n" + b"12 <13>partial"
    frames, rest = P.split_tcp_frames(buf)
    assert frames == [a, b, F.UNBOUND_R.encode()]
    assert rest == b"12 <13>partial"
    frames, rest = P.split_tcp_frames(rest + b"xxxxx")
    assert frames == [b"<13>partialx"] and rest == b"xxxx"  # "<13>partial" is 11 bytes
