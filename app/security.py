"""Request hardening for the dashboard. No side effects at import, so it can be unit-tested.

- Optional Cloudflare Access JWT check (auth.cloudflare_access): any request that came through Cloudflare
  (Cf-Connecting-Ip / Cf-Ray) must carry a valid Cf-Access-Jwt-Assertion (RS256, signed by the team's
  Access certs, matching audience, unexpired). Requests without Cloudflare headers are local and are not
  affected; they still need the dashboard password.
- WebSocket Origin allow-list (the dashboard's own address, plus server.public_url).
- Per-session CSRF token (login form and every state-changing request).
- Response security headers.
"""
import hmac
import logging
import secrets
import threading
import time

import jwt
import requests
from jwt.algorithms import RSAAlgorithm

log = logging.getLogger("sentinel.security")

ALLOWED_WS_ORIGINS = frozenset()     # filled by configure() from the config (own address + server.public_url)
CF_HEADERS = ("Cf-Connecting-Ip", "Cf-Ray")
JWT_HEADER = "Cf-Access-Jwt-Assertion"

TILE_HOST = "https://server.arcgisonline.com"     # satellite imagery for the globe, only when map_tiles is on


def build_csp(origins=(), map_tiles=False):
    """Everything is same-origin. WebSocket addresses are listed explicitly because some browsers do not
    treat ws:// as covered by 'self'. The tile host is only allowed when the map_tiles option is on."""
    ws = sorted({o.replace("https://", "wss://", 1).replace("http://", "ws://", 1) for o in origins})
    return (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data: blob:{' ' + TILE_HOST if map_tiles else ''}; "
        f"font-src 'self'; connect-src 'self'{''.join(' ' + w for w in ws)}{' ' + TILE_HOST if map_tiles else ''}; "
        "media-src 'self' blob:; "
        "worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


CSP = build_csp()
PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()"
HSTS = "max-age=31536000"


def configure(origins, map_tiles=False):
    global ALLOWED_WS_ORIGINS, CSP
    ALLOWED_WS_ORIGINS = frozenset(origins)
    CSP = build_csp(origins, map_tiles)


def via_cloudflare(headers):
    return any(headers.get(h) for h in CF_HEADERS)


class CfAccessVerifier:
    """Verifies Cloudflare Access JWTs; JWKS cached for `ttl` seconds, refreshed early on an unknown kid."""

    def __init__(self, team, aud, ttl=3600, fetch=None, min_refetch=30):
        team = (team or "").strip().removeprefix("https://").rstrip("/")
        if team and "." not in team:
            team += ".cloudflareaccess.com"
        self.team = team
        self.issuer = f"https://{team}" if team else ""
        self.certs_url = f"{self.issuer}/cdn-cgi/access/certs" if team else ""
        self.aud = [aud] if isinstance(aud, str) else list(aud or [])
        self.ttl = ttl
        self.min_refetch = min_refetch
        self._fetch = fetch or self._http_fetch
        self._keys = {}
        self._fetched = 0.0
        self._lock = threading.Lock()

    @property
    def enabled(self):
        return bool(self.team and self.aud)

    def _http_fetch(self):
        r = requests.get(self.certs_url, timeout=5)
        r.raise_for_status()
        return r.json()

    def _load(self, force=False):
        with self._lock:
            age = time.time() - self._fetched
            if self._keys and age < self.ttl and not (force and age >= self.min_refetch):
                return self._keys
            try:
                jwks = self._fetch()
                keys = {k["kid"]: RSAAlgorithm.from_jwk(k) for k in jwks.get("keys", []) if k.get("kid")}
                if keys:
                    self._keys, self._fetched = keys, time.time()
            except Exception as e:  # keep the stale keys rather than lock everyone out on a blip
                log.warning("cf-access: certs fetch failed (%s); using %d cached keys", type(e).__name__, len(self._keys))
            return self._keys

    def verify(self, token):
        """Return the claims for a valid token; raise jwt.InvalidTokenError otherwise."""
        if not token:
            raise jwt.InvalidTokenError("missing token")
        kid = jwt.get_unverified_header(token).get("kid")
        key = self._load().get(kid) or self._load(force=True).get(kid)
        if key is None:
            raise jwt.InvalidTokenError("unknown kid")
        return jwt.decode(token, key=key, algorithms=["RS256"], audience=self.aud, issuer=self.issuer,
                          options={"require": ["exp", "aud", "iss"]}, leeway=30)


def ws_origin_ok(origin):
    """Browsers always send Origin on WebSocket upgrades; non-browser local clients may omit it."""
    return not origin or origin in ALLOWED_WS_ORIGINS


def csrf_token(session):
    tok = session.get("csrf")
    if not tok:
        tok = session["csrf"] = secrets.token_urlsafe(32)
    return tok


def csrf_ok(session, submitted):
    expected = session.get("csrf")
    return bool(expected and submitted) and hmac.compare_digest(str(expected), str(submitted))


def apply_headers(resp, https):
    h = resp.headers
    h["Content-Security-Policy"] = CSP
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    h["X-Frame-Options"] = "DENY"
    h["Permissions-Policy"] = PERMISSIONS_POLICY
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    if https:
        h["Strict-Transport-Security"] = HSTS
    return resp


def install(app, config, verifier=None):
    """Wire the Access gate and headers into a Flask app. Returns the verifier."""
    from flask import abort, request

    from sentinel_home import config as settings

    ca = (config.get("auth") or {}).get("cloudflare_access") or {}
    on = bool(ca.get("enabled"))
    v = verifier or CfAccessVerifier(ca.get("team_domain") if on else "", ca.get("audience") if on else "")
    if v.enabled:
        app.logger.warning("cf-access: enforcing Access JWT for Cloudflare-routed requests")
    behind_https = bool((config.get("server") or {}).get("behind_https"))
    tiles = bool((config.get("map_tiles") or {}).get("enabled")) and not config.get("demo")
    configure(settings.allowed_origins(), tiles)

    @app.before_request
    def _cf_access_gate():
        if not v.enabled or not via_cloudflare(request.headers):
            return None
        try:
            v.verify(request.headers.get(JWT_HEADER))
        except jwt.PyJWTError as e:
            # The reason only (expired, wrong audience, ...): never the token or who sent it.
            app.logger.warning("cf-access: rejected %s %s: %s", request.method, request.path, type(e).__name__)
            abort(403)
        return None

    @app.after_request
    def _security_headers(resp):
        return apply_headers(resp, behind_https or via_cloudflare(request.headers))

    return v
