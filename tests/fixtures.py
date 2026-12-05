# Realistic OPNsense 26.x syslog fixture lines, as received on the wire (RFC5424 unless noted).
# Format notes: filterlog CSV per the pfSense/OPNsense filterlog spec. No live 26.7 capture
# yet, so these follow the documented field order.
# --- filterlog ---
FW_V4_TCP = "<134>1 2026-10-25T21:14:03.123456-04:00 fw.home.arpa filterlog 51244 - [meta sequenceId=\"1\"] 5,,,02f4bab031b57d1e30553ce08e0ec131,igb1,match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,192.168.1.50,203.0.113.5,51234,443,0,S,1234567890,,64240,,mss;sackOK;TS;nop;wscale"
FW_V4_UDP = "<134>1 2026-10-25T21:14:04-04:00 fw.home.arpa filterlog 51244 - - 77,,,0123456789abcdef0123456789abcdef,igb1,match,pass,out,4,0x0,,63,40404,0,none,17,udp,76,192.168.1.51,1.1.1.1,5353,53,56"
FW_V4_ICMP = "<134>Oct 25 21:14:05 fw.home.arpa filterlog[51244]: 12,,,1000000103,igb0,match,block,in,4,0x0,,52,0,0,none,1,icmp,84,198.51.100.7,192.168.1.70,request,61234,7"
FW_V6 = "<134>1 2026-10-25T21:14:06-04:00 fw.home.arpa filterlog 51244 - - 99,,,fedcba9876543210fedcba9876543210,igb1,match,pass,out,6,0x00,0x00000,64,tcp,6,80,2001:db8:68::10,2606:4700::1111,51515,443,0,S,987654321,,65535,,mss;nop;wscale"
# --- unbound (log-queries and log-replies enabled) ---
UNBOUND_Q = "<30>1 2026-10-25T21:15:00-04:00 fw.home.arpa unbound 63321 - - [63321:0] info: 192.168.1.50 www.example.com. A IN"
UNBOUND_R = "<30>1 2026-10-25T21:15:00-04:00 fw.home.arpa unbound 63321 - - [63321:1] info: 192.168.1.50 www.example.com. A IN NOERROR 0.023456 0 56"
UNBOUND_BLOCK = "<30>Oct 25 21:15:01 fw.home.arpa unbound[63321]: [63321:0] info: ads.tracker.example. always_nxdomain 192.168.1.52@50123 ads.tracker.example. A IN"
# --- suricata (classic syslog alert, and EVE JSON via "Enable eve syslog output") ---
SURI_ALERT = "<38>1 2026-10-25T21:16:00-04:00 fw.home.arpa suricata 4242 - - [1:2027757:3] ET DNS Query for .to TLD [Classification: Potentially Bad Traffic] [Priority: 2] {UDP} 192.168.1.50:53211 -> 192.168.1.1:53"
SURI_DROP = "<38>Oct 25 21:16:01 fw.home.arpa suricata[4242]: [Drop] [1:2400001:3412] ET DROP Spamhaus DROP Listed Traffic Inbound group 2 [Classification: Misc Attack] [Priority: 2] {TCP} 198.18.16.5:44321 -> 192.168.1.70:22"
SURI_EVE = '<38>1 2026-10-25T21:16:02-04:00 fw.home.arpa suricata 4242 - - {"timestamp":"2026-10-25T21:16:02.481937-0400","flow_id":1234,"in_iface":"igb1","event_type":"alert","src_ip":"192.168.1.60","src_port":49152,"dest_ip":"203.0.113.211","dest_port":443,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2404000,"rev":7055,"signature":"ET CNC Feodo Tracker Reported CnC Server group 1","category":"A Network Trojan was detected","severity":1}}'
# --- dnsmasq-dhcp (log-dhcp on: detail lines share the transaction id) ---
DNSMASQ_VENDOR = "<30>1 2026-10-25T21:17:00-04:00 fw.home.arpa dnsmasq-dhcp 9876 - - 3274563821 vendor class: android-dhcp-14"
DNSMASQ_OPTS = "<30>1 2026-10-25T21:17:00-04:00 fw.home.arpa dnsmasq-dhcp 9876 - - 3274563821 requested options: 1:netmask, 3:router, 6:dns-server, 15:domain-name, 26:mtu, 28:broadcast, 51:lease-time, 58:T1, 59:T2, 43:vendor-encap"
DNSMASQ_ACK = "<30>1 2026-10-25T21:17:00-04:00 fw.home.arpa dnsmasq-dhcp 9876 - - 3274563821 DHCPACK(igb1) 192.168.1.25 aa:bb:cc:dd:ee:ff Alexs-Pixel"
DNSMASQ_ACK_PLAIN = "<30>Oct 25 21:17:05 fw.home.arpa dnsmasq-dhcp[9876]: DHCPACK(igb1) 192.168.1.24 de:ad:be:ef:00:01 living-room-tv"
# --- kea-dhcp4 ---
KEA_ALLOC = "<30>1 2026-10-25T21:18:00-04:00 fw.home.arpa kea-dhcp4 31337 - - INFO  [kea-dhcp4.leases.0x8a2c12000] DHCP4_LEASE_ALLOC [hwtype=1 aa:bb:cc:dd:ee:01], cid=[01:aa:bb:cc:dd:ee:01], tid=0x1a2b3c4d: lease 192.168.1.41 has been allocated for 3600 seconds"
# --- unknown program ---
UNKNOWN = "<13>1 2026-10-25T21:19:00-04:00 fw.home.arpa configd.py 222 - - [abc] message from configd"

GOFLOW2 = '{"type":"NETFLOW_V9","time_received_ns":1792986625465598000,"sequence_num":1,"sampling_rate":0,"sampler_address":"192.168.1.1","time_flow_start_ns":1792986615000000000,"time_flow_end_ns":1792986624000000000,"bytes":15000,"packets":10,"src_addr":"192.168.1.50","dst_addr":"8.8.8.8","etype":"IPv4","proto":"TCP","src_port":51234,"dst_port":443,"in_if":1,"out_if":2,"src_mac":"00:00:00:00:00:00","dst_mac":"00:00:00:00:00:00","tcp_flags":24}'
