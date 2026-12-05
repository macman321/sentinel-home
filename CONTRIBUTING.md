# Contributing

Thanks for wanting to help. This is a hobby project for home networks; small, focused changes are the
easiest to review.

## Getting set up

```sh
./setup.sh                 # creates .venv, installs dependencies, asks for a dashboard password
./run.sh --demo            # made-up data, touches nothing on your network
.venv/bin/python -m pytest # the whole test suite; needs no hardware and no network
```

## Ground rules

- **Never commit real network details.** No real device names, people's names, IP or MAC addresses from your
  home, SSIDs, domain names, API keys or captures. Use the conventions of demo mode: people are "Alex" and
  "Sam", devices are "Sample ...", addresses are `192.168.1.x`, MAC addresses start with `02:00:00`, internet
  names end in `.example`, and "attackers" use the documentation ranges (`192.0.2.x`, `198.51.100.x`,
  `203.0.113.x`). `sentinel.config.yaml`, `.env` and `data/` are git-ignored; keep it that way.
- **Every integration stays optional.** A new data source gets its own config section with `enabled: false`,
  an entry in `INTEGRATIONS` (`sentinel_home/config.py`), a commented block in
  `sentinel.config.example.yaml`, a friendly empty state, and made-up data in `sentinel_home/demo.py`.
- **Nothing changes the network on its own.** Anything that blocks, scans or captures must be off by default
  and, for firewall changes, go through the approval queue.
- **Tests must pass without hardware.** Add or update tests in `tests/`. Do not add tests that need a real
  firewall, a capture interface or internet access.
- **Keep the look.** No browser dialogs (`alert`, `confirm`, `prompt`); touch targets at least 44 px; no inline
  scripts (the Content-Security-Policy forbids them).
- State-changing routes must be `POST` and are covered by the CSRF check automatically; validate every IP,
  id and file name that comes from the browser or from the network.

## Reporting a security problem

Please do not open a public issue. See [SECURITY.md](SECURITY.md).

## Licence

By contributing you agree that your contribution is released under the MIT licence of this project.
