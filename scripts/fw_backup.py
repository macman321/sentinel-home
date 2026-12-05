"""Firewall configuration backup: downloads OPNsense's config.xml through its API into <data>/backups/.

The folder and files are owner-only (the file holds password hashes and keys). Skips the save when nothing
changed since the last copy and keeps the newest firewall_backup.keep files. With --loop it repeats once a day.
Runs only when firewall_backup.enabled and opnsense.enabled are true. Read-only on the firewall.
Restore: OPNsense > System > Configuration > Backups > Restore, pick the file.
"""
import hashlib
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sentinel_home import config  # noqa: E402
from ingest import opnsense  # noqa: E402

DIR = config.data_dir() / "backups"


def log(m):
    print(time.strftime("%Y-%m-%dT%H:%M:%S"), "fw-backup", m, flush=True)


def backup_once(fw=None, directory=None, keep=None):
    """Returns the saved Path, or None when unchanged or failed."""
    directory = Path(directory or DIR)
    keep = max(1, int(keep or config.get()["firewall_backup"]["keep"]))
    fw = fw or opnsense.OPNsense(timeout=60)
    # Ask for the newest entry in the config history by name: a bare download can return a stale copy.
    items = (fw.get("core/backup/backups/this").get("data") or {}).get("items") or []
    if not items:
        log("the firewall's config history is empty")
        return None
    r = fw._sess().get(fw.base_url + "/api/core/backup/download/this/" + str(items[0]["id"]), timeout=60)
    if r.status_code != 200 or not r.content.lstrip().startswith(b"<?xml"):
        log(f"download failed: HTTP {r.status_code}")
        return None
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    old = sorted(directory.glob("opnsense-*.xml"))
    body = r.content
    if old and hashlib.sha256(old[-1].read_bytes()).digest() == hashlib.sha256(body).digest():
        log(f"unchanged since {old[-1].name}")
        return None
    out = directory / time.strftime("opnsense-%Y%m%d-%H%M%S.xml")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(body)
    log(f"saved {out.name} ({len(body)} bytes)")
    for f in sorted(directory.glob("opnsense-*.xml"))[:-keep]:
        f.unlink()
    return out


def main():
    if config.demo() or not (config.get()["firewall_backup"]["enabled"] and config.get()["opnsense"]["enabled"]):
        log("off: needs firewall_backup.enabled and opnsense.enabled (and never runs in demo mode)")
        return
    fw = opnsense.OPNsense(timeout=60)
    if not fw.configured:
        log("not started: " + fw.why_not())
        return
    while True:
        try:
            backup_once(fw)
        except Exception as e:
            log(f"backup failed ({type(e).__name__})")
        if "--loop" not in sys.argv:
            return
        time.sleep(86400)


if __name__ == "__main__":
    main()
