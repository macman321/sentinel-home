# Sentinel Home

A self-hosted security dashboard for your home network. It runs on one computer in your house, shows what
is on your network and how it is behaving, and keeps all of its data on that computer.

![Overview page in demo mode](docs/screenshots/overview.png)

## What it is

- A web dashboard you open in a browser: devices, network map, health, traffic, DNS, threats.
- A set of optional collectors. Out of the box it only looks at the computer it runs on. You switch on more
  (device discovery, an OPNsense firewall, syslog, NetFlow, Zeek, packet capture) one at a time, in one
  config file.
- A place to review and approve responses: it can *propose* blocking an address or quarantining a device on
  an OPNsense firewall, and does it only after you press Approve.

## What it is not

- Not a firewall, antivirus or intrusion-prevention system. It watches and reports.
- Not a cloud service. There is no account, no telemetry, nothing "phones home".
- Not for networks you do not own or run. Several features observe other people's devices; see
  [Privacy and safety](#privacy-and-safety).
- Not an enterprise tool: one shared password, one household, a simple built-in web server.
- Not plug-and-play for every router. The firewall integration is for OPNsense only. Managed-switch control
  is not included (see [Known limits](#known-limits)).

## Screenshots

All screenshots are from demo mode: every name, address and number in them is made up.

| | |
|---|---|
| ![Network map](docs/screenshots/network.png) Network map | ![Devices](docs/screenshots/devices.png) Devices |
| ![Threats](docs/screenshots/threats.png) Threats and findings | ![Connections](docs/screenshots/connections.png) Connections globe |
| ![Traffic](docs/screenshots/traffic.png) Traffic | ![Integrations](docs/screenshots/integrations.png) Integrations |

More in [docs/screenshots/](docs/screenshots/).

## Try the demo in 2 minutes

You need Python 3.10 or newer and a terminal. The demo uses made-up data and does not touch your network.

```sh
git clone https://github.com/macman321/sentinel-home.git
cd sentinel-home
./setup.sh          # creates .venv, installs dependencies, asks you to choose a dashboard password
./run.sh --demo
```

Open <http://127.0.0.1:8780> and sign in with the password you just chose. A "Demo data" badge is shown on
every page. Press Ctrl+C in the terminal to stop.

The demo shows a fictional home: people "Alex" and "Sam", devices such as "Sample TV", addresses
`192.168.1.x`, MAC addresses starting `02:00:00`. In demo mode nothing is scanned, captured or contacted,
buttons that would do so answer "Demo mode: ... is switched off", and the server only listens on `127.0.0.1`.

## Set up for your network

1. Run `./setup.sh` if you have not already. It creates `sentinel.config.yaml` from the example and stores
   your dashboard password as a bcrypt hash in `data/auth.json`. There is no default password, and the
   dashboard will not start until one is set. To change it later: `./setup.sh --reset-password`.
2. Open `sentinel.config.yaml` in a text editor. Set `network.subnets` and `network.gateway` to match your
   router (most homes: `192.168.1.0/24` and `192.168.1.1`, or `192.168.0.x`).
3. Start it: `./run.sh`, then open <http://127.0.0.1:8780>.
4. Open the **Integrations** page. It lists every data source, whether it is on, and the one thing needed to
   turn it on. Turn on what you want in `sentinel.config.yaml` (`enabled: true`), restart, repeat.
5. Check your edits any time with `.venv/bin/python -m sentinel_home check`. A mistake in the file produces
   a one-line message that names the setting and how to fix it.

With nothing extra switched on you get the Overview, Health, Traffic and Connections pages for the computer
running Sentinel Home. Every other page explains what it would show and which section to turn on.

A good first step for most homes is `discovery` (needs [nmap](https://nmap.org): `brew install nmap` or
`sudo apt install nmap`), which fills the Devices and Network Map pages.

## Integrations

Everything is optional. "Needs" is what you must have or install; nothing in this column is bundled.

| Config section | What it adds | Needs | On by default |
|---|---|---|---|
| `health` | Ping and DNS checks to your gateway and the internet, with history | `ping`, `dig` | yes |
| `local_sensor` | This computer's live throughput, open connections and per-app traffic | `lsof`; `nettop` for per-app traffic (macOS only) | yes |
| `discovery` | Device list, names devices announce, optional per-device port scan | nmap | no |
| `presence` | Who is home: join/leave timeline, new-device alerts, device owners | `discovery` or `opnsense` | no (sensitive) |
| `opnsense` | Device list from the firewall, whole-home live traffic, perimeter status | An OPNsense firewall and an API key | no |
| `syslog` | Firewall log, DNS queries, intrusion alerts, DHCP names | Remote logging on the firewall pointed at this computer | no |
| `netflow` | Per-device traffic history | [goflow2](https://github.com/netsampler/goflow2) and NetFlow export on the firewall | no |
| `zeek` | Device-to-device traffic inside the house, TLS fingerprints | [Zeek](https://zeek.org) and a switch that can mirror a port to a spare network interface | no (sensitive) |
| `packet_capture` | 24-hour rolling packet buffer, "Capture 60 s" button | tcpdump with capture permission; `mergecap`/`editcap` (Wireshark) for extracts | no (sensitive) |
| `threat_intel` | Known-bad address lists; country and network of each endpoint | Internet access (downloads public lists and the free DB-IP Lite database) | no |
| `map_tiles` | Street-level map on the Connections globe | Internet access to Esri's public tile service | no |
| `automation` | Propose a block or quarantine, approve it yourself | `opnsense` to enforce; otherwise dry runs | no (sensitive) |
| `firewall_watch` | Once-a-minute check that the firewall and its uplink are healthy | `opnsense` | no |
| `firewall_backup` | Daily copy of the firewall configuration | `opnsense` | no |

### OPNsense

1. In OPNsense, create a user for Sentinel Home and an API key for it (System > Access > Users). Give it
   only the privileges it needs: read access to diagnostics, interfaces, DHCP leases, IDS and Unbound status;
   plus "Firewall: Alias: Edit" and "Diagnostics: Firewall states" only if you want quarantine to work.
2. Copy `.env.example` to `.env`, put the key and secret in it, and `chmod 600 .env`.
3. In `sentinel.config.yaml` set `opnsense.enabled: true` and `opnsense.url`.
4. TLS verification is on. OPNsense ships with a self-signed certificate, so either export it and set
   `opnsense.ca_file`, or pin it with `opnsense.fingerprint_sha256`. To read the fingerprint:
   `openssl s_client -connect 192.168.1.1:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`
5. For quarantine, create a host alias named `SENTINEL_QUARANTINE` and a block rule that uses it. Sentinel
   Home only adds and removes addresses in that alias, and only after you approve each one.
6. For `syslog`: Firewall > Settings > Logging > Remote, add this computer's address and port `5514`.
   For `netflow`: Reporting > NetFlow, export version 9 to this computer, port `2055`.

### goflow2 (NetFlow)

goflow2 is a separate program and is not bundled. Download a release for your system from
<https://github.com/netsampler/goflow2/releases>, put it on your `PATH` (or set `netflow.goflow2_path`), then
set `netflow.enabled: true`. `./run.sh` starts and supervises it.

### Zeek and packet capture

Both read a network interface that receives a copy of your traffic (a "mirror" or "SPAN" port on a managed
switch, connected to a spare network adapter). Install Zeek from <https://zeek.org/get-zeek/> and set
`zeek.interface`. Capturing needs permission:

- macOS: installing Wireshark's "ChmodBPF" helper gives your user access to capture devices.
- Linux: `sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)"` (and the same for `zeek`), or add
  your user to the capture group your distribution provides.

Do not run Sentinel Home as root.

### GeoIP and map tiles

No GeoIP database and no map tiles are shipped. With `threat_intel.enabled: true` the free DB-IP Lite
database is downloaded to `data/intel/` on your machine; you can also put your own `.mmdb` files there.
Without it, connections are listed but not placed on the globe. See [THIRD_PARTY.md](THIRD_PARTY.md).

## Config reference

`sentinel.config.example.yaml` is the reference: every setting is there with a plain-language comment and
its default. The sections:

| Section | Purpose |
|---|---|
| `server` | Address and port the dashboard listens on, HTTPS flag, public URL, session length |
| `auth` | Login rate limit; optional Cloudflare Access check (team domain and AUD tag) |
| `paths` | Where runtime data is kept (`data/` by default) |
| `network` | Your subnets, gateway, named infrastructure devices, protected addresses, home marker for the globe |
| one per integration | See the table above; each has `enabled:` and its own settings |
| `demo` | Demo mode (normally started with `./run.sh --demo`) |

Secrets never go in the YAML file. It names environment variables (`opnsense.api_key_env` and so on); the
values go in `.env`, which is git-ignored.

Environment variables: `SENTINEL_CONFIG` (path of the config file), `SENTINEL_DATA` (data folder),
`SENTINEL_DEMO=1` (demo mode), `SENTINEL_SETUP_PASSWORD` (unattended setup only; read by the `setup` command
and by nothing else).

## Commands

```sh
./setup.sh                    # first-run setup; safe to run again
./setup.sh --reset-password   # choose a new password (signs everyone out)
./run.sh                      # dashboard + the collectors you enabled
./run.sh --demo               # made-up data, nothing touched
./run.sh --port 9000          # another port for this run
.venv/bin/python -m sentinel_home check   # validate the config file
.venv/bin/python -m pytest                # run the tests
```

## Running as a service

`./run.sh` runs in the foreground and starts the dashboard plus every enabled collector (the log reader,
goflow2, Zeek, the packet buffer, firewall watch and backup), restarting any that exit. To keep it running
after you log out or reboot, wrap that one command with systemd, launchd or pm2: see
[docs/running-as-a-service.md](docs/running-as-a-service.md).

## Remote access

By default the dashboard listens on `127.0.0.1`, so only the computer it runs on can open it. **Do not
expose it directly to the internet, and do not change `server.host` to `0.0.0.0` on a network you do not
fully trust.** To use it from another device, put an HTTPS reverse proxy, a VPN or an authenticated tunnel in
front of it, keep `server.host: 127.0.0.1`, and set `server.behind_https: true` and `server.public_url`. If
you publish it through Cloudflare Access, also fill in `auth.cloudflare_access`. Details in
[SECURITY.md](SECURITY.md).

## Privacy and safety

- **Only use this on a network you own or administer.**
- **Tell the people you live with.** `presence` shows when their phones are home. `syslog` records the
  names every device looks up. `zeek` records which devices talk to which. `packet_capture` records traffic
  itself. These are off by default and marked "household data" on the Integrations page. In many places,
  monitoring other people without their knowledge is against the law.
- Discovery and port scans send probes to devices on your subnet. Scanning networks that are not yours can
  be illegal; discovery only ever scans `network.subnets` and refuses anything larger than a /20.
- Nothing is blocked automatically. A block or quarantine is proposed, you approve it on the Automation
  page, it expires on its own, and your gateway and the computer running Sentinel Home can never be targeted.
- Everything collected stays in `data/` on your computer. Delete that folder to erase it. It contains
  private information: do not sync it to a shared drive or commit it to a repository (it is git-ignored).
- What the tool can see for each integration, and where each kind of data is stored, is listed in
  [SECURITY.md](SECURITY.md).

## Known limits

- **Managed-switch support is not included.** The original private system had scripts that logged in to one
  specific switch model; they were tied to that hardware and were left out. Switches and access points appear
  as devices, and their syslog events are shown if you point their logging at the `syslog` receiver
  (`syslog.network_devices`), but Sentinel Home cannot configure them.
- The only firewall integration is OPNsense. pfSense, consumer routers and mesh systems are not supported.
- Per-app traffic needs macOS (`nettop`). On Linux that panel says so and stays empty.
- Device discovery reads the ARP table with `arp -an`; on a Linux system without the `arp` command install
  `net-tools`.
- IPv6 is only partly covered: firewall logs and flows handle it, discovery and presence are IPv4.
- Phones that use private (randomized) Wi-Fi addresses look like new devices when they change address.
- One password, no user accounts. The built-in web server is meant for a household, not the internet.
- The dashboard is English only.
- Rules on the Automation page record your preference for each kind of event; in this release actions are
  proposed by you from a device page, not generated automatically.

## What was tested

Tested on macOS with Python 3.12. Nothing below needed network hardware.

- `pytest`: parsers for OPNsense log formats (firewall, Unbound, Suricata, DHCP), the NetFlow and Zeek log
  readers, the OPNsense client against a fake HTTP session, config loading and error messages, sign-in,
  CSRF on every state-changing route, the login rate limit, every page with all integrations off, and demo
  mode.
- Demo mode in a real browser (headless Chromium): every page loads with HTTP 200 and no console errors, at
  desktop and phone sizes. The screenshots in `docs/screenshots/` come from that run.
- A start with every integration off: every page loads and shows its empty state.

**Not tested for this release, because it needs hardware or other software:** a live OPNsense firewall
(inventory, live traffic, quarantine, backup, watch), syslog from a real firewall, NetFlow through goflow2,
Zeek on a mirror port, packet capture and the rolling buffer, nmap discovery and port scans, mDNS/UPnP
identity harvesting, threat-intel and GeoIP downloads, map tiles, Cloudflare Access against a real Access
application, and anything on Linux or Windows. That code was generalized from a system where it ran against
real equipment, but the generalized version has only been exercised by the unit tests. Expect rough edges
and please report them.

## Licence

MIT. See [LICENSE](LICENSE). Third-party components and data are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).
