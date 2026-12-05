# Running Sentinel Home as a service

`./run.sh` is the only thing a service manager needs to start. It runs the dashboard and every collector
enabled in `sentinel.config.yaml`, and restarts a collector that exits. Pick one of the examples below.

In every example replace `/path/to/sentinel-home` with the folder you cloned into and `YOUR_USER` with your
own (non-root) user name. Do not run Sentinel Home as root.

Run `./setup.sh` once by hand first: a service cannot ask you for a password.

## Linux: systemd

Save as `/etc/systemd/system/sentinel-home.service`:

```ini
[Unit]
Description=Sentinel Home dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=YOUR_USER
WorkingDirectory=/path/to/sentinel-home
ExecStart=/path/to/sentinel-home/run.sh
Restart=on-failure
RestartSec=5
# Optional hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-home
journalctl -u sentinel-home -f      # watch the log
```

If you use packet capture or Zeek, give those programs capture rights with `setcap` (see the README) and
leave out `NoNewPrivileges=true`, which would stop file capabilities from applying.

## macOS: launchd

Save as `~/Library/LaunchAgents/home.sentinel.dashboard.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>home.sentinel.dashboard</string>
  <key>ProgramArguments</key>
  <array><string>/path/to/sentinel-home/run.sh</string></array>
  <key>WorkingDirectory</key><string>/path/to/sentinel-home</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/path/to/sentinel-home/data/logs/service.log</string>
  <key>StandardErrorPath</key><string>/path/to/sentinel-home/data/logs/service.log</string>
</dict>
</plist>
```

```sh
mkdir -p /path/to/sentinel-home/data/logs
launchctl load ~/Library/LaunchAgents/home.sentinel.dashboard.plist
launchctl unload ~/Library/LaunchAgents/home.sentinel.dashboard.plist   # to stop
```

A LaunchAgent runs while you are logged in. Programs installed with Homebrew (nmap, zeek, goflow2) may not
be on a service's `PATH`; give their full paths in `sentinel.config.yaml` (`zeek.zeek_path`,
`netflow.goflow2_path`) or add an `EnvironmentVariables` / `PATH` entry to the plist.

## Any system: pm2

Save as `ecosystem.config.json` next to `run.sh` (paths are relative to that folder):

```json
{
  "apps": [
    {
      "name": "sentinel-home",
      "script": "./run.sh",
      "interpreter": "sh",
      "cwd": ".",
      "autorestart": true,
      "restart_delay": 5000
    }
  ]
}
```

```sh
pm2 start ecosystem.config.json
pm2 save
```

## Logs

- The dashboard logs to standard output (your service manager captures it).
- Each collector started by `run.sh` logs to `data/logs/<name>.log`.

Neither contains passwords or API keys.

## Updating

```sh
git pull
.venv/bin/python -m pip install -r requirements.txt
```

then restart the service. Your `sentinel.config.yaml`, `.env` and `data/` are untouched by updates. After an
update, compare your config with `sentinel.config.example.yaml` for new settings.
