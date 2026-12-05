#!/usr/bin/env python3
"""Rolling packet buffer (packet_capture section) + Zeek archive pruning.

SENSITIVE: this records your household's network traffic. It is off by default; only turn it on for a network
you own, and tell the people who use it. It never runs in demo mode.

Two tcpdump streams on packet_capture.interface, 5-minute files in the ring folder:
  ring-full-*.pcap  every packet EXCEPT port 443, full length (DNS, HTTP, SMB, IoT protocols,
                    anything clear-text: this is where forensic value lives)
  ring-enc-*.pcap   port 443 (TLS + QUIC) truncated to 128 bytes per packet: all headers,
                    timing, sizes, TCP/QUIC headers, without the encrypted payload. A
                    ClientHello is longer than 128 bytes, so SNI/JA4 come from Zeek's
                    ssl.log (zeek_tls), not from these files. Port 443 is usually most of the
                    bytes on a home network, so truncating it lets a whole day fit in modest space.
Every minute it deletes files older than packet_capture.hours or beyond packet_capture.max_gb
(whichever bites first, oldest first), and keeps packet_capture.min_free_gb free on the disk. Also prunes
<data>/zeek/archive/ after zeek.archive_days.

Writes <data>/pcap/ring_status.json (files, bytes, oldest/newest, drop counters) for the
dashboard. Capture needs permission to open the interface without root (macOS: Wireshark's ChmodBPF;
Linux: setcap cap_net_raw on tcpdump). Do not run this as root.

  pcap_ring.py                 run the ring (started by `python -m sentinel_home run` when enabled)
  pcap_ring.py extract ...     carve packets for one host / time window into <data>/captures/
"""
import argparse
import glob
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from sentinel_home import config  # noqa: E402

_pc = config.get()["packet_capture"]
DATA = str(config.data_dir())
# packet_capture.directory may point at another disk. If that disk is a removable volume, set VOLUME (env
# SENTINEL_PCAP_VOLUME) to its mount point: when it is unplugged recording stops instead of silently filling
# the system disk (an unmounted mount point is just a folder on the boot disk).
VOLUME = os.environ.get("SENTINEL_PCAP_VOLUME", "")
RING = str(_pc["directory"] or "") or os.path.join(DATA, "pcap", "ring")
STATUS = os.path.join(DATA, "pcap", "ring_status.json")
CAPTURES = os.path.join(DATA, "captures")
ZEEK_ARCHIVE = os.path.join(DATA, "zeek", "archive")
IFACE = str(_pc["interface"] or "")
ENC_SNAPLEN = int(_pc["encrypted_snaplen"])
ENC_FILTER = "tcp port 443 or udp port 443"
STREAMS = [("full", 0, "not (%s)" % ENC_FILTER), ("enc", ENC_SNAPLEN, ENC_FILTER)]
HOURS = float(_pc["hours"])
MAX_BYTES = float(_pc["max_gb"]) * 1e9
ZEEK_DAYS = float(config.get()["zeek"]["archive_days"])
MIN_FREE = float(_pc["min_free_gb"]) * 1e9
ROTATE_S = 300
NAME_RE = re.compile(r"ring-(?:(full|enc)-)?(\d{8}-\d{6})\.pcap$")


def volume_ok():
    return not VOLUME or os.path.ismount(VOLUME)


def free_bytes(path=None):
    try:
        st = os.statvfs(path or RING)
        return st.f_bavail * st.f_frsize
    except OSError:
        return None


def ring_files():
    out = []
    for p in glob.glob(os.path.join(RING, "ring-*.pcap")):
        m = NAME_RE.search(p)
        if not m:
            continue
        try:
            st = os.stat(p)
        except OSError:
            continue
        start = time.mktime(time.strptime(m.group(2), "%Y%m%d-%H%M%S"))
        out.append({"path": p, "name": os.path.basename(p), "stream": m.group(1) or "full", "start": start,
                    "mtime": st.st_mtime, "size": st.st_size})
    out.sort(key=lambda f: f["start"])
    return out


def prune(now=None, hours=HOURS, max_bytes=MAX_BYTES, min_free=None, free=None):
    """Delete ring files whose newest packet is older than the window, then enforce the byte cap.
    The newest file of each stream (being written) is never removed."""
    now = now or time.time()
    files = ring_files()
    newest = {}
    for f in files:
        newest[f["stream"]] = f["path"]
    live = set(newest.values())
    removed = []
    keep = []
    for f in files:
        if f["path"] not in live and f["mtime"] < now - hours * 3600:
            removed.append(f)
        else:
            keep.append(f)
    total = sum(f["size"] for f in keep)
    if min_free is None:
        min_free = MIN_FREE
    if free is None:
        free = free_bytes() if keep else None
    for f in list(keep):  # oldest first
        if total <= max_bytes and (free is None or free >= min_free):
            break
        if f["path"] in live:
            continue
        keep.remove(f)
        total -= f["size"]
        if free is not None:
            free += f["size"]
        removed.append(f)
    for f in removed:
        try:
            os.remove(f["path"])
        except OSError:
            pass
    return keep, removed


def prune_zeek_archive(now=None, days=ZEEK_DAYS):
    now = now or time.time()
    n = 0
    for p in glob.glob(os.path.join(ZEEK_ARCHIVE, "*")):
        try:
            if os.path.isfile(p) and os.stat(p).st_mtime < now - days * 86400:
                os.remove(p)
                n += 1
        except OSError:
            pass
    return n


def write_status(state):
    files = ring_files()
    st = {"updated": time.time(), "iface": IFACE, "window_h": HOURS, "cap_bytes": MAX_BYTES,
          "rotate_s": ROTATE_S, "files": len(files), "bytes": sum(f["size"] for f in files),
          "streams": {s: {"files": sum(1 for f in files if f["stream"] == s),
                          "bytes": sum(f["size"] for f in files if f["stream"] == s),
                          "snaplen": snap or "full", "filter": flt} for s, snap, flt in STREAMS},
          "oldest": files[0]["start"] if files else None,
          "newest": files[-1]["mtime"] if files else None, **state}
    st["dir"] = RING
    st["volume"] = VOLUME
    st["volume_mounted"] = volume_ok()
    st["min_free"] = MIN_FREE
    st["disk_free"] = free_bytes() if volume_ok() else None
    tmp = STATUS + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(st, fh)
    os.replace(tmp, STATUS)


def _prepare_dir():
    os.makedirs(RING, mode=0o700, exist_ok=True)
    marker = os.path.join(RING, ".metadata_never_index")  # keep Spotlight off the pcaps
    if not os.path.exists(marker):
        open(marker, "w").close()
    if shutil.which("tmutil"):  # macOS: keep the ring out of Time Machine backups
        subprocess.run(["tmutil", "addexclusion", RING], capture_output=True)


def run():
    if config.demo() or not _pc["enabled"]:
        print("Packet capture is off (packet_capture.enabled) and never runs in demo mode.", flush=True)
        return
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,32}", IFACE):
        print("Set packet_capture.interface in sentinel.config.yaml.", flush=True)
        return
    if not shutil.which("tcpdump"):
        print("Packet capture needs tcpdump, which is not installed.", flush=True)
        return
    os.makedirs(os.path.dirname(STATUS), exist_ok=True)
    os.umask(0o077)
    while not volume_ok():  # volume unplugged: report and wait, never fall back to the system disk
        print("waiting for %s to be mounted" % VOLUME, flush=True)
        write_status({"running": False, "last_error": {"ts": time.time(), "msg": "%s not mounted" % VOLUME}})
        time.sleep(30)
    _prepare_dir()
    cmds = {s: ["tcpdump", "-i", IFACE, "-n", "-U", "-s", str(snap), "-G", str(ROTATE_S),
                "-w", os.path.join(RING, "ring-%s-%%Y%%m%%d-%%H%%M%%S.pcap" % s), flt]
            for s, snap, flt in STREAMS}
    state = {"pids": {}, "started": time.time(), "restarts": 0, "last_error": None, "removed_total": 0}
    stop = {"v": False}

    def _stop(*_):
        stop["v"] = True
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGALRM):
        signal.signal(s, _stop)

    procs = {}
    last_prune = 0
    while not stop["v"]:
        if not volume_ok():  # volume went away mid-run: stop tcpdump, wait for it to come back
            for proc in procs.values():
                if proc.poll() is None:
                    proc.terminate()
            procs.clear()
            state["last_error"] = {"ts": time.time(), "msg": "%s not mounted" % VOLUME}
            write_status({**state, "running": False})
            time.sleep(30)
            if volume_ok():
                _prepare_dir()
            continue
        for s, cmd in cmds.items():
            proc = procs.get(s)
            if proc is None or proc.poll() is not None:
                if proc is not None:
                    proc.stderr.seek(0)
                    err = proc.stderr.read().decode(errors="replace")[-400:]
                    state["restarts"] += 1
                    state["last_error"] = {"ts": time.time(), "stream": s, "rc": proc.returncode, "msg": err.strip()}
                    print("tcpdump[%s] exited rc=%s %s" % (s, proc.returncode, err.strip()), flush=True)
                    time.sleep(min(60, 5 * state["restarts"]))
                # stderr to a file, not a pipe: tcpdump writes a line per rotation and a full pipe would block it
                errf = open(os.path.join(DATA, "pcap", "tcpdump-%s.err" % s), "w+b")
                proc = procs[s] = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=errf)
                proc.stderr = errf
                state["pids"][s] = proc.pid
                print("tcpdump[%s] pid %s on %s" % (s, proc.pid, IFACE), flush=True)
        if time.time() - last_prune >= 60:
            _, removed = prune()
            state["removed_total"] += len(removed)
            state["zeek_archive_removed"] = state.get("zeek_archive_removed", 0) + prune_zeek_archive()
            last_prune = time.time()
        write_status({**state, "running": all(p.poll() is None for p in procs.values())})
        time.sleep(5)
    for s, proc in procs.items():
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
        # tcpdump prints its packet/drop counters on exit
        proc.stderr.seek(0)
        m = re.search(r"(\d+) packets dropped by kernel", proc.stderr.read().decode(errors="replace"))
        if m:
            state.setdefault("kernel_drops_last_run", {})[s] = int(m.group(1))
    write_status({**state, "running": False})


def extract(host, since, until, out=None, bpf=None):
    """Carve packets for `host` between epoch since/until out of the ring into <data>/captures/.
    `host` must be a literal IP address (it goes into a capture filter)."""
    import ipaddress
    try:
        host = str(ipaddress.ip_address(str(host)))
    except ValueError:
        return None, "host must be an IP address"
    if not shutil.which("tcpdump"):
        return None, "tcpdump is not installed"
    files = [f for f in ring_files() if f["mtime"] >= since and f["start"] <= until]
    if not files:
        return None, "no ring files cover that window"
    os.makedirs(CAPTURES, mode=0o700, exist_ok=True)
    out = out or os.path.join(CAPTURES, "ring-%s-%s-%dm-%s.pcap" % (
        re.sub(r"[^0-9a-fA-F.:]", "", host).replace(":", "_"), time.strftime("%Y%m%d-%H%M%S", time.localtime(since)),
        round((until - since) / 60), time.strftime("%H%M%S")))
    flt = "host %s" % host + (" and (%s)" % bpf if bpf else "")
    parts = []
    for i, f in enumerate(files):
        part = out + ".part%d" % i
        r = subprocess.run(["tcpdump", "-n", "-r", f["path"], "-w", part, flt],
                           capture_output=True, text=True)
        if r.returncode == 0 and os.path.exists(part):
            parts.append(part)
    if not parts:
        return None, "tcpdump extract failed"
    mergecap = shutil.which("mergecap")   # ships with Wireshark
    if len(parts) == 1:
        os.replace(parts[0], out)
    elif not mergecap:
        os.replace(parts[-1], out)        # without mergecap keep the newest slice only
        for p in parts[:-1]:
            os.remove(p)
    else:
        subprocess.run([mergecap, "-w", out] + parts, check=True)
        for p in parts:
            os.remove(p)
    # time-window trim (editcap -A/-B) when available
    editcap = shutil.which("editcap")
    if editcap:
        fmt = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))
        tmp = out + ".trim"
        if subprocess.run([editcap, "-A", fmt(since), "-B", fmt(until), out, tmp],
                          capture_output=True).returncode == 0:
            os.replace(tmp, out)
    return out, None


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    ex = sub.add_parser("extract")
    ex.add_argument("host")
    ex.add_argument("--minutes", type=float, default=15)
    ex.add_argument("--until", type=float, default=None)
    ex.add_argument("--bpf")
    a = ap.parse_args(argv)
    if a.cmd == "extract":
        until = a.until or time.time()
        path, err = extract(a.host, until - a.minutes * 60, until, bpf=a.bpf)
        print(path or err)
        return 0 if path else 1
    run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
