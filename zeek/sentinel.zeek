# Sentinel Home Zeek policy: passive sensor on a switch mirror port (zeek.interface in sentinel.config.yaml).
# Loaded by `python -m sentinel_home run` after `local` (Zeek's stock site policy), together with a small
# generated file that tells Zeek which subnets are "home" (from network.subnets).
# Optional: the JA4 package adds TLS fingerprints (`zkg install zeek/foxio/ja4`, then `@load ja4` in local.zeek).
# It is not bundled; check its licence before use.

@load tuning/json-logs
@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
@load policy/protocols/ssl/known-certs
@load policy/protocols/dhcp/software
@load policy/protocols/http/software-browser-plugins
@load policy/misc/capture-loss
@load policy/misc/stats
@load policy/protocols/conn/mac-logging

# Site::local_nets is NOT set here: it comes from <data>/zeek/site-generated.zeek, written on every start
# from network.subnets and network.ipv6_prefixes.

# Hourly rotation into ../archive (relative to the spool cwd). The ingest tailer follows rotation by inode;
# scripts/pcap_ring.py prunes the archive after zeek.archive_days (when packet_capture is on).
redef Log::default_rotation_interval = 1 hr;
redef Log::default_rotation_dir = "../archive";

# Mirror ports see both directions of every flow; NIC offload makes local checksums look wrong.
redef ignore_checksums = T;

# Capture-loss every 5 min so the dashboard can show mirror health.
redef CaptureLoss::watch_interval = 5 min;
