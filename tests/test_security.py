"""Cloudflare Access JWT gate, WebSocket Origin allow-list, login CSRF token, security headers."""
import os
import sys
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, request, session
from jwt.algorithms import RSAAlgorithm

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app"))
import security  # noqa: E402

TEAM = "example-team.cloudflareaccess.com"
AUD = "a" * 64


def _key(kid):
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = RSAAlgorithm.to_jwk(k.public_key(), as_dict=True)
    jwk["kid"] = kid
    return k, jwk


KEY1, JWK1 = _key("k1")
KEY2, JWK2 = _key("k2")


def _token(key=KEY1, kid="k1", aud=AUD, iss=f"https://{TEAM}", exp=None):
    claims = {"aud": [aud], "iss": iss, "exp": exp or int(time.time()) + 600, "email": "owner@example.com"}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture
def fetches():
    return []


@pytest.fixture
def verifier(fetches):
    def fetch():
        fetches.append(1)
        return {"keys": [JWK1]}
    return security.CfAccessVerifier(TEAM, AUD, fetch=fetch, min_refetch=0)


@pytest.fixture
def client(verifier):
    app = Flask(__name__)
    app.secret_key = "test"
    security.install(app, {}, verifier=verifier)

    @app.route("/x", methods=["GET", "POST"])
    def x():
        return "ok"

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            return ("ok", 200) if security.csrf_ok(session, request.form.get("csrf")) else ("bad", 400)
        return security.csrf_token(session)

    return app.test_client()


CF = {"Cf-Connecting-Ip": "203.0.113.9", "Cf-Ray": "abc-EWR"}


# ---------------- Cloudflare Access JWT
def test_local_request_without_cf_headers_is_allowed(client):
    assert client.get("/x").status_code == 200


def test_cloudflare_request_without_jwt_is_rejected(client):
    assert client.get("/x", headers=CF).status_code == 403
    assert client.get("/x", headers={"Cf-Ray": "abc"}).status_code == 403  # either header marks it as edge traffic


def test_cloudflare_request_with_valid_jwt_is_allowed(client):
    assert client.get("/x", headers={**CF, "Cf-Access-Jwt-Assertion": _token()}).status_code == 200


@pytest.mark.parametrize("tok", [
    lambda: _token(aud="b" * 64),                       # wrong application
    lambda: _token(exp=int(time.time()) - 3600),        # expired
    lambda: _token(iss="https://evil.cloudflareaccess.com"),
    lambda: _token(key=KEY2, kid="k1"),                 # signed by someone else under a known kid
    lambda: _token(key=KEY2, kid="k2"),                 # unknown kid
    lambda: jwt.encode({"aud": [AUD], "iss": f"https://{TEAM}", "exp": int(time.time()) + 600}, "s" * 64, algorithm="HS256",
                       headers={"kid": "k1"}),          # alg confusion
    lambda: "not.a.jwt",
])
def test_cloudflare_request_with_bad_jwt_is_rejected(client, tok):
    assert client.get("/x", headers={**CF, "Cf-Access-Jwt-Assertion": tok()}).status_code == 403


def test_jwks_is_cached(client, fetches):
    for _ in range(3):
        client.get("/x", headers={**CF, "Cf-Access-Jwt-Assertion": _token()})
    assert len(fetches) == 1


def test_key_rotation_refetches_on_unknown_kid():
    served = [{"keys": [JWK1]}]
    v = security.CfAccessVerifier(TEAM, AUD, fetch=lambda: served[0], min_refetch=0)
    v.verify(_token())
    served[0] = {"keys": [JWK1, JWK2]}
    assert v.verify(_token(key=KEY2, kid="k2"))["email"] == "owner@example.com"


def test_certs_fetch_failure_keeps_cached_keys():
    calls = []

    def fetch():
        calls.append(1)
        if len(calls) > 1:
            raise OSError("down")
        return {"keys": [JWK1]}
    v = security.CfAccessVerifier(TEAM, AUD, fetch=fetch, ttl=0, min_refetch=0)
    v.verify(_token())
    assert v.verify(_token())["email"]  # TTL expired and fetch failed: stale keys still verify


def test_disabled_without_config_lets_everything_through():
    v = security.CfAccessVerifier("", "")
    assert not v.enabled
    app = Flask(__name__)
    security.install(app, {}, verifier=v)
    app.add_url_rule("/x", "x", lambda: "ok")
    assert app.test_client().get("/x", headers=CF).status_code == 200


def test_team_name_normalised():
    assert security.CfAccessVerifier("foo", AUD).certs_url == "https://foo.cloudflareaccess.com/cdn-cgi/access/certs"
    assert security.CfAccessVerifier("https://foo.cloudflareaccess.com/", AUD).issuer == "https://foo.cloudflareaccess.com"


# ---------------- WebSocket Origin
@pytest.mark.parametrize("origin,ok", [
    (None, True), ("", True),
    ("https://dashboard.example.com", True), ("http://127.0.0.1:8780", True), ("http://localhost:8780", True),
    ("https://evil.example", False), ("http://dashboard.example.com", False),
    ("https://dashboard.example.com.evil.example", False), ("http://127.0.0.1:9999", False), ("null", False),
])
def test_ws_origin(origin, ok, tmp_path):
    from sentinel_home import config
    (tmp_path / "sentinel.config.yaml").write_text("server:\n  public_url: https://dashboard.example.com/\n")
    config.reset()
    security.configure(config.allowed_origins(), False)
    assert security.ws_origin_ok(origin) is ok


# ---------------- login CSRF
def test_login_csrf_required(client):
    assert client.post("/login", data={"password": "x"}).status_code == 400          # no session token at all
    tok = client.get("/login").get_data(as_text=True)
    assert client.post("/login", data={"password": "x"}).status_code == 400          # token missing from form
    assert client.post("/login", data={"csrf": "wrong"}).status_code == 400
    assert client.post("/login", data={"csrf": tok}).status_code == 200
    assert client.get("/login").get_data(as_text=True) == tok                         # stable per session


def test_csrf_token_is_per_session(verifier):
    app = Flask(__name__)
    app.secret_key = "test"
    app.add_url_rule("/t", "t", lambda: security.csrf_token(session))
    a, b = app.test_client(), app.test_client()
    assert a.get("/t").get_data() != b.get("/t").get_data()


# ---------------- headers
def test_headers_local(client):
    h = client.get("/x").headers
    csp = h["Content-Security-Policy"]
    assert "worker-src 'self' blob:" in csp and "script-src 'self';" in csp and "frame-ancestors 'none'" in csp
    assert "arcgisonline" not in csp                     # no third-party host unless map_tiles is on
    assert "arcgisonline" in security.build_csp({"http://127.0.0.1:8780"}, True)
    assert h["Permissions-Policy"] == "camera=(), microphone=(), geolocation=()"
    assert h["Cross-Origin-Opener-Policy"] == "same-origin"
    assert h["X-Frame-Options"] == "DENY" and h["X-Content-Type-Options"] == "nosniff"
    assert "Strict-Transport-Security" not in h  # plain-http local requests never get HSTS


def test_hsts_via_cloudflare(client):
    h = client.get("/x", headers={**CF, "Cf-Access-Jwt-Assertion": _token()}).headers
    assert h["Strict-Transport-Security"] == "max-age=31536000"
