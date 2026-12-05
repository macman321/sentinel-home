"""OPNsense REST client (read endpoints + guarded quarantine actions). Optional: opnsense.enabled.

Credentials come from the environment (or the git-ignored .env file). The config names the variables:
    opnsense.api_key_env      (default OPNSENSE_API_KEY)
    opnsense.api_secret_env   (default OPNSENSE_API_SECRET)
Config (sentinel.config.yaml, section `opnsense`):
    url                   e.g. https://192.168.1.1
    verify_tls            true by default. Leave it on.
    ca_file               optional path to the firewall's CA/cert PEM (System > Trust export)
    fingerprint_sha256    optional: pin the firewall's exact certificate by SHA-256 fingerprint.
                          This is the usual choice for a self-signed firewall certificate.
    quarantine_alias      (default SENTINEL_QUARANTINE)

Every mutating method defaults to dry_run=True and refuses protected hosts (the gateway, this machine,
network.protected_ips). When the integration is off, in demo mode, or with no key configured, `configured`
is False and every call returns {"ok": False, "configured": False, ...} instead of raising or connecting.

Endpoint paths were checked against opnsense/core master (2026-10-25):
  kill_states: POST /api/diagnostics/firewall/kill_states, form field `filter`
  alias_util add/delete: POST {"address": ip}; only Host/Network alias types
  gateways: GET /api/routes/gateway/status
"""
import ipaddress
import json
import os

from sentinel_home import config

DEFAULT_URL = "https://192.168.1.1"
DEFAULT_ALIAS = "SENTINEL_QUARANTINE"


def protected_ips():
    return frozenset(config.protected_ips())


def _env_secret(which):
    """which: 'key' | 'secret' -> value of the environment variable the config names (or None)."""
    c = config.get()["opnsense"]
    return config.secret(c["api_key_env"] if which == "key" else c["api_secret_env"])


class OPNsenseError(Exception):
    pass


def _FingerprintAdapter(fingerprint):
    """requests adapter that rejects any TLS cert whose SHA-256 doesn't match `fingerprint`.
    With a pinned fingerprint the CA chain check is replaced by an exact-certificate check."""
    import urllib3
    from requests.adapters import HTTPAdapter

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    class _A(HTTPAdapter):
        def init_poolmanager(self, *a, **kw):
            kw["assert_fingerprint"] = fingerprint
            return super().init_poolmanager(*a, **kw)

    return _A()


class OPNsense:
    def __init__(self, base_url=None, key=None, secret=None, ca_path=None, timeout=15, session=None,
                 secrets=_env_secret, enabled=None):
        cfg = config.get()["opnsense"]
        self.base_url = (base_url or cfg.get("url") or DEFAULT_URL).rstrip("/")
        self.alias = cfg.get("quarantine_alias") or DEFAULT_ALIAS
        self.ca_path = ca_path or cfg.get("ca_file") or None
        fp = str(cfg.get("fingerprint_sha256") or "")
        self.fingerprint = fp.replace(":", "").lower() or None
        self.verify_tls = bool(cfg.get("verify_tls", True))
        # Explicit key/secret (tests, tools) count as enabled; otherwise the config decides, and demo mode
        # never talks to a firewall.
        explicit = key is not None or secret is not None
        self.enabled = bool(enabled) if enabled is not None else (explicit or config.really_enabled("opnsense"))
        if not explicit and self.enabled:
            key, secret = secrets("key"), secrets("secret")
        self._key, self._secret = key, secret
        self.timeout = timeout
        self._session = session

    # ---------- plumbing ----------
    @property
    def configured(self):
        return bool(self.enabled and self._key and self._secret)

    def why_not(self):
        """Plain-language reason this client is not usable (shown on the dashboard)."""
        if config.demo():
            return "demo mode never connects to a firewall"
        if not self.enabled:
            return "opnsense.enabled is false in sentinel.config.yaml"
        c = config.get()["opnsense"]
        return "no API key: set %s and %s in .env" % (c["api_key_env"], c["api_secret_env"])

    def _sess(self):
        if self._session is None:
            import requests
            s = requests.Session()
            s.headers["User-Agent"] = "sentinel-home/0.1"
            self._session = s
        s = self._session
        s.auth = (self._key, self._secret)
        if self.fingerprint:
            # Pin the firewall's exact certificate by SHA-256. Stronger than CA trust and works with the
            # self-signed certificate OPNsense ships with (which does not name the firewall's IP).
            if not getattr(s, "_sentinel_pinned", False):
                s.mount(self.base_url + "/", _FingerprintAdapter(self.fingerprint))
                s._sentinel_pinned = True
            s.verify = False
        elif self.ca_path:
            if not os.path.exists(self.ca_path):
                raise OPNsenseError("pinned cert %s not found" % self.ca_path)
            s.verify = self.ca_path
        else:
            s.verify = self.verify_tls
        return s

    def _not_configured(self):
        return {"ok": False, "configured": False, "error": self.why_not()}

    def request(self, method, path, json_body=None, form=None, params=None):
        if not self.configured:
            return self._not_configured()
        url = self.base_url + "/api/" + path.lstrip("/")
        try:
            r = self._sess().request(method, url, json=json_body, data=form, params=params,
                                     timeout=self.timeout)
        except Exception as e:
            return {"ok": False, "configured": True, "error": "%s: %s" % (type(e).__name__, e)}
        if r.status_code in (401, 403):
            return {"ok": False, "configured": True, "status": r.status_code,
                    "error": "auth/privilege denied"}
        if r.status_code >= 400:
            return {"ok": False, "configured": True, "status": r.status_code,
                    "error": r.text[:300]}
        try:
            data = r.json()
        except ValueError:
            data = r.text
        return {"ok": True, "configured": True, "status": r.status_code, "data": data}

    def get(self, path, **params):
        return self.request("GET", path, params=params or None)

    def post(self, path, body=None, form=None):
        return self.request("POST", path, json_body=body if form is None else None, form=form)

    def info(self):
        return {"configured": self.configured, "base_url": self.base_url, "alias": self.alias,
                "ca_pinned": bool(self.ca_path), "fingerprint_pinned": bool(self.fingerprint),
                "verify_tls": self.verify_tls}

    # ---------- read endpoints ----------
    def system_status(self):
        return self.get("core/system/status")

    def firmware_status(self):
        return self.get("core/firmware/status")

    def interfaces_overview(self, details=True):
        return self.get("interfaces/overview/interfaces_info/%d" % (1 if details else 0))

    def gateways_status(self):
        return self.get("routes/gateway/status")

    def host_discovery(self, rows=-1):
        return self.get("hostdiscovery/service/search", rowCount=rows, current=1)

    def dhcp_leases(self):
        """Dnsmasq (the 26.x default) first, then Kea."""
        if not self.configured:
            return self._not_configured()
        r = self.get("dnsmasq/leases/search", rowCount=-1, current=1)
        if r.get("ok") and isinstance(r.get("data"), dict) and r["data"].get("rows") is not None:
            r["server"] = "dnsmasq"
            if r["data"]["rows"]:
                return r
        k = self.get("kea/leases4/search", rowCount=-1, current=1)
        if k.get("ok") and isinstance(k.get("data"), dict) and k["data"].get("rows"):
            k["server"] = "kea"
            return k
        if r.get("ok"):
            return r  # dnsmasq answered, just no leases
        k.setdefault("server", "kea")
        return k

    def ids_alerts(self, rows=100, page=1, search=""):
        return self.post("ids/service/query_alerts",
                         form={"rowCount": rows, "current": page, "searchPhrase": search})

    def alias_list(self, alias=None):
        return self.get("firewall/alias_util/list/%s" % (alias or self.alias))

    # ---------- guarded mutations ----------
    @staticmethod
    def check_target(ip):
        """Returns normalized ip or raises ValueError for invalid/protected targets."""
        try:
            a = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            raise ValueError("not an IP address: %r" % ip)
        s = str(a)
        if s in protected_ips():
            raise ValueError("refusing protected IP %s" % s)
        if a.is_loopback or a.is_multicast or a.is_unspecified:
            raise ValueError("refusing special address %s" % s)
        return s

    def _mutate(self, desc, ip, fn, dry_run):
        try:
            ip = self.check_target(ip)
        except ValueError as e:
            return {"ok": False, "refused": True, "error": str(e), "dry_run": dry_run}
        if dry_run:
            return {"ok": True, "dry_run": True, "would": desc % ip,
                    "configured": self.configured}
        r = fn(ip)
        r["dry_run"] = False
        return r

    def alias_add(self, ip, alias=None, dry_run=True):
        a = alias or self.alias
        return self._mutate("POST firewall/alias_util/add/%s {address: %%s}" % a, ip,
                            lambda x: self.post("firewall/alias_util/add/%s" % a, {"address": x}),
                            dry_run)

    def alias_delete(self, ip, alias=None, dry_run=True):
        a = alias or self.alias
        return self._mutate("POST firewall/alias_util/delete/%s {address: %%s}" % a, ip,
                            lambda x: self.post("firewall/alias_util/delete/%s" % a, {"address": x}),
                            dry_run)

    def kill_states(self, ip, dry_run=True):
        # The controller sanitizes `filter` as a "query" string and passes it to
        # `configctl filter kill states`, which matches the src or dst address.
        return self._mutate("POST diagnostics/firewall/kill_states filter=%s", ip,
                            lambda x: self.post("diagnostics/firewall/kill_states", form={"filter": x}),
                            dry_run)

    def quarantine(self, ip, dry_run=True):
        """alias_add followed by kill_states, so existing flows die too."""
        a = self.alias_add(ip, dry_run=dry_run)
        if not a.get("ok"):
            return a
        k = self.kill_states(ip, dry_run=dry_run)
        return {"ok": bool(k.get("ok")), "dry_run": dry_run, "alias": a, "kill_states": k}


def client():
    return OPNsense()


if __name__ == "__main__":
    c = OPNsense()
    print(json.dumps(c.info(), indent=1))
    if c.configured:
        print(json.dumps(c.system_status(), indent=1, default=str)[:2000])
