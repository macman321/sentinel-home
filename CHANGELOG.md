# Changelog

## 0.1.0

First public release. Sentinel Home started life as a private dashboard for one home network; this release is
the generalized version.

- One config file (`sentinel.config.yaml`) with a commented example; secrets come from the environment or `.env`.
- Every integration is optional and off by default. Pages whose data source is off explain what they would
  show and which config section turns them on. The Integrations page lists every integration and its state.
- First-run setup (`./setup.sh`): no default password; the dashboard refuses to start until one is set.
- Demo mode (`./run.sh --demo`): made-up data on every page, nothing on the network is touched.
- `./run.sh` starts the dashboard and the enabled collectors (replaces the private process-manager file).
- Security: binds to 127.0.0.1 by default, bcrypt password hash, CSRF token on every state-changing request,
  login rate limit, strict Content-Security-Policy, optional Cloudflare Access check.
- Firewall changes are always "propose, then approve"; nothing is blocked automatically.
- Not included: managed-switch control scripts, the personal-assistant chat and text-to-speech bridge, one-off
  maintenance scripts, GeoIP databases, the JA4+ fingerprint label table.
