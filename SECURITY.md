# Security

Sentinel Home is a dashboard that can see a lot about a home network. This page says how the dashboard
itself is protected, what the tool can see, where it keeps data, and how to report a problem.

## Reporting a vulnerability

Please report security problems privately, not in a public issue: use "Report a vulnerability" on the
Security tab of the `macman321/sentinel-home` repository (GitHub private vulnerability reporting). Include what
you did, what happened, and the version (`sentinel_home/__init__.py`). This is a volunteer project; there is
no guaranteed response time and no bounty.

## How the dashboard is protected

| Area | What is done | Where |
|---|---|---|
| Network exposure | Listens on `127.0.0.1` (this computer only) by default. Demo mode always listens on `127.0.0.1`, whatever the config says. A warning is logged when `server.host` is anything else. | `sentinel_home/runner.py` |
| Password | No default password. `./setup.sh` asks for one (hidden input, at least 10 characters) and stores only a bcrypt hash (cost 12) in `data/auth.json`, mode `0600`. The dashboard refuses to start without it. | `sentinel_home/__main__.py`, `app/app.py` |
| Session | Signed cookie, `HttpOnly`, `SameSite=Lax`, and `Secure` when `server.behind_https: true`. Sessions expire after `server.session_hours` (default 8). The signing key is random, generated at setup, and replaced when the password is changed (which signs everyone out). | `app/app.py` |
| Login rate limit | `auth.login_rate_limit` (default 10 attempts a minute per address) with Flask-Limiter; all other requests are limited to 600 a minute. Counters are kept in memory, so they reset on restart. | `app/app.py` |
| CSRF | Every request that is not `GET`/`HEAD`/`OPTIONS` must carry the per-session token (form field on sign-in and sign-out, `X-CSRF-Token` header for API calls). A test walks every state-changing route and checks it is refused without the token. Sign-out is a `POST`. | `app/app.py`, `app/security.py`, `tests/test_dashboard.py` |
| Output escaping | Jinja auto-escaping is on and no template uses `|safe`. Device names, host names and DNS names come from the network and are treated as untrusted; the page scripts escape them before inserting them into the page. | `app/templates/`, `app/static/js/sentinel.js` |
| Content-Security-Policy | `script-src 'self'` (no inline scripts, no third-party scripts), `frame-ancestors 'none'`, `form-action 'self'`; plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy`, and HSTS when served over HTTPS. No third-party host is allowed unless `map_tiles` is on. | `app/security.py` |
| WebSocket | The live-traffic socket requires a signed-in session and an `Origin` that matches the dashboard's own address (`server.public_url` or `127.0.0.1`/`localhost` on the configured port). | `app/security.py` |
| Input validation | Device addresses must be valid IPs inside `network.subnets`; ids are integers; capture file names and interface names are matched against strict patterns; time windows are clamped. | `app/app.py`, `app/intel.py` |
| Running commands | External programs (`ping`, `dig`, `nmap`, `tcpdump`, `arp`, `lsof`, `nettop`) are run with argument lists, never through a shell (`shell=True` is not used anywhere; a test checks this). Values passed to them are validated first. | all |
| Secrets | API keys are read from environment variables or the git-ignored `.env`; the YAML file only names the variable. Secrets, passwords and tokens are not written to logs: a failed sign-in logs "wrong password" only, a rejected Access token logs the reason type only. | `sentinel_home/config.py`, `app/security.py` |
| Errors | Error pages and API errors never include a stack trace or exception text. | `app/app.py` |
| Firewall changes | Nothing is changed on the firewall automatically. A block or quarantine is proposed, then a signed-in person approves it; it expires on its own; the gateway, this computer and `network.protected_ips` can never be targeted; at most `automation.max_quarantine` devices at once. A rule that changes the firewall cannot be set to "auto". Without the OPNsense integration, approvals are dry runs. | `app/telemetry.py`, `ingest/opnsense.py` |
| Firewall connection | HTTPS only; certificate verification is on by default; a self-signed certificate can be trusted by file (`opnsense.ca_file`) or pinned by SHA-256 fingerprint. | `ingest/opnsense.py` |
| Optional Cloudflare Access | With `auth.cloudflare_access.enabled`, every request that arrives through Cloudflare must carry an Access token whose signature, issuer (your team domain), audience (AUD tag) and expiry are checked. The password is still required. | `app/security.py` |

### Remote access

Do not put the dashboard directly on the internet and do not set `server.host: 0.0.0.0` on a network you do
not fully trust. If you want to reach it from elsewhere, keep it on `127.0.0.1` and put an HTTPS reverse
proxy, a VPN or an authenticated tunnel in front of it, then set `server.behind_https: true` and
`server.public_url`. The built-in web server is Flask's own threaded server, which is fine for one household
on a local address and is not hardened for hostile traffic.

Behind a proxy, the login rate limit counts the address the dashboard sees, which is the proxy's. Limit
sign-in attempts at the proxy as well.

## What the tool can see

Only what you switch on. With the defaults (`health` and `local_sensor`), it sees this computer only.

| Integration | What it reads | Touches other devices? |
|---|---|---|
| `health` | Ping and DNS response times to your gateway and public DNS servers | Sends pings and DNS lookups |
| `local_sensor` | This computer's network counters, its open connections (`lsof`) and per-app traffic (`nettop`, macOS) | No |
| `discovery` | Which addresses on your subnet answer (nmap ping sweep), their MAC address and maker, names they announce (mDNS, UPnP); optionally open ports of one device when you press "Port scan" | Yes: scans your subnet |
| `presence` (sensitive) | When each device is on the network, which in practice means when people are home | Reads the ARP table; a light ping sweep |
| `opnsense` | The firewall's device list, traffic totals, gateway status, intrusion and DNS-filter status | Signs in to your firewall's API |
| `syslog` | Firewall log lines sent to this computer: allowed/blocked connections, **every DNS name each device looks up**, intrusion alerts, DHCP leases | Listens on a port |
| `netflow` | Per-device traffic volumes and the internet addresses each device talks to | Listens on a port |
| `zeek` (sensitive) | Connection records between devices inside your home, TLS server names, TLS fingerprints, plain-HTTP host names and user agents. Not message content. | Passive: reads a mirror port |
| `packet_capture` (sensitive) | **Raw packets**: everything unencrypted in full; encrypted (port 443) traffic cut to headers | Passive: reads an interface |
| `threat_intel` | Downloads public lists; nothing about your network is uploaded | Contacts abuse.ch, Spamhaus, DB-IP, iptoasn.com |
| `map_tiles` | Your browser and this computer request map images from Esri, which sees your IP address and the area viewed | Contacts Esri |
| `automation` (sensitive) | Can add an address to one firewall alias after you approve it | Changes the firewall, with approval |

Reverse-DNS lookups of internet addresses on the Connections page use this computer's normal resolver.

**Use it only on a network you own or administer, and tell the people who live there what is switched on.**
In many places, recording other people's traffic or tracking their presence without their knowledge is
illegal. The sensitive integrations are off by default for that reason.

## Where data is stored

Everything stays on the computer that runs Sentinel Home. Nothing is sent to the project or to any cloud
service. All of it is under `data/` (or `paths.data_dir`), which is git-ignored and created with owner-only
permissions:

| Path | Contents |
|---|---|
| `data/auth.json` | bcrypt password hash and session signing key (mode `0600`) |
| `data/devices.sqlite`, `identity.sqlite` | device list, names, port-scan results, health history |
| `data/presence.sqlite`, `people.sqlite` | join/leave history, who owns which device |
| `data/telemetry.sqlite` | firewall log, DNS queries, alerts, flows, Zeek records |
| `data/actions.sqlite` | proposed/approved actions and the audit trail |
| `data/captures/`, `data/pcap/` | packet captures (raw household traffic) |
| `data/backups/` | firewall configuration copies (contain password hashes) |
| `data/intel/`, `data/tiles/` | downloaded public lists and cached map images |
| `data/logs/` | collector logs |
| `data/demo/` | demo mode's made-up data, rebuilt on every demo start |

Old telemetry rows are pruned automatically (see `ingest/store.py` for the per-table retention). To erase
everything, stop Sentinel Home and delete the `data/` folder. Back it up like any other private data: on an
encrypted disk, not in a shared folder.

`sentinel.config.yaml` and `.env` hold your network layout and API keys. Both are git-ignored; keep `.env`
at mode `0600`.

## Known limitations

- One shared password, no user accounts, no two-factor sign-in.
- Rate-limit counters are in memory and per address.
- The built-in web server is not meant to face the internet (see Remote access).
- `'unsafe-inline'` is allowed for styles (not scripts) because the charts set inline styles.
- Data at rest is not encrypted by the application; rely on disk encryption.
- Collectors that listen (`syslog`, `netflow`) accept unauthenticated UDP, as those protocols do. Use
  `syslog.allow_peers` and your host firewall to limit who can send.
