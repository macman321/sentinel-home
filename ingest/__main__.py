"""python -m ingest  — run the enabled collectors in one process (the single SQLite writer).

Normally started for you by `python -m sentinel_home run`, which reads sentinel.config.yaml and passes
the matching options. Each part only runs when its integration is enabled:

  * syslog receiver (UDP+TCP)                         syslog.enabled
  * goflow2 JSON-lines tailer -> flows_minute         netflow.enabled
  * Zeek JSON log tailer -> zeek_* tables             zeek.enabled
  * threat-intel refresh (daily) + live matching      threat_intel.enabled
  * retention pruning (hourly), <data>/ingest_status.json every 5 s

Options (defaults come from the config file):
  --syslog-host / --syslog-port          where the syslog receiver listens
  --no-syslog / --no-netflow / --no-zeek skip that collector
  --flows-file                           goflow2 output file (<data>/goflow2.jsonl)
  --db                                   telemetry database (<data>/telemetry.sqlite)
  --no-intel-refresh                     skip downloads (lookups still work)
  --allow-peer IP (repeatable)           only accept syslog from these IPs
"""
import argparse
import asyncio
import logging
import os
import signal
import time
import warnings

# macOS system Python links LibreSSL; urllib3 v2 warns but works for our HTTPS feeds.
warnings.filterwarnings("ignore", message=".*urllib3 v2 only supports OpenSSL.*")

from . import DATA_DIR, intel
from .netflow import NetflowTailer, make_flow_intel_matcher
from .status import Status
from .store import Store
from .syslog_server import SyslogIngest, make_intel_matcher
from .zeek import ZeekTailer, make_zeek_intel_matcher, prune as zeek_prune

log = logging.getLogger("ingest")


def parse_args(argv=None):
    from sentinel_home import config
    cfg = config.get()
    p = argparse.ArgumentParser(prog="python -m ingest")
    p.add_argument("--syslog-host", default=os.environ.get("SENTINEL_SYSLOG_HOST", cfg["syslog"]["host"]))
    p.add_argument("--syslog-port", type=int, default=int(os.environ.get("SENTINEL_SYSLOG_PORT", cfg["syslog"]["port"])))
    p.add_argument("--no-syslog", action="store_true", default=not config.really_enabled("syslog"))
    p.add_argument("--syslog", dest="no_syslog", action="store_false", help="force the syslog receiver on")
    p.add_argument("--no-netflow", action="store_true", default=not config.really_enabled("netflow"))
    p.add_argument("--netflow", dest="no_netflow", action="store_false", help="force the goflow2 tailer on")
    p.add_argument("--no-zeek", action="store_true", default=not config.really_enabled("zeek"))
    p.add_argument("--zeek", dest="no_zeek", action="store_false", help="force the Zeek tailer on")
    p.add_argument("--network-device", action="append", default=list(cfg["syslog"]["network_devices"] or []))
    p.add_argument("--flows-file", default=os.environ.get("SENTINEL_FLOWS_FILE",
                                                          os.path.join(DATA_DIR, "goflow2.jsonl")))
    p.add_argument("--db", default=os.environ.get("SENTINEL_DB", os.path.join(DATA_DIR, "telemetry.sqlite")))
    p.add_argument("--status-file", default=os.path.join(DATA_DIR, "ingest_status.json"))
    p.add_argument("--no-intel-refresh", action="store_true", default=not config.really_enabled("threat_intel"))
    p.add_argument("--allow-peer", action="append", default=list(cfg["syslog"]["allow_peers"] or []))
    p.add_argument("--status-interval", type=float, default=5.0)
    return p.parse_args(argv)


async def _intel_loop(status):
    loop = asyncio.get_running_loop()
    while True:
        try:
            res = await loop.run_in_executor(None, intel.refresh_all)
            status.set_info("intel_refresh", {"ts": time.time(), "results": res})
            s = await loop.run_in_executor(None, intel.summary)
            status.set_info("intel_counts", s["counts"])
            status.seen("intel_refresh")
            for k, v in res.items():
                if str(v).startswith("error"):
                    status.error("intel_refresh", "%s: %s" % (k, v))
        except Exception as e:
            status.error("intel_refresh", repr(e))
        await asyncio.sleep(3600)  # refresh_all itself only re-downloads feeds older than 1 day


async def _prune_loop(store, status):
    loop = asyncio.get_running_loop()
    while True:
        try:
            res = await loop.run_in_executor(None, store.prune)
            res.update(await loop.run_in_executor(None, zeek_prune, store))
            status.set_info("last_prune", {"ts": time.time(), "deleted": res})
        except Exception as e:
            status.error("prune", repr(e))
        await asyncio.sleep(3600)


async def _netflow_loop(tailer, status):
    while True:
        try:
            tailer.poll()
        except Exception as e:
            status.error("netflow", repr(e))
        await asyncio.sleep(1.0)


async def _zeek_loop(tailer, status):
    while True:
        try:
            tailer.poll()
        except Exception as e:
            status.error("zeek", repr(e))
        await asyncio.sleep(2.0)


async def _status_loop(status, store, interval):
    while True:
        try:
            status.set_info("db", {"path": store.path,
                                   "size_mb": round(os.path.getsize(store.path) / 1e6, 2)})
            status.write()
        except Exception as e:
            log.warning("status write failed: %s", e)
        await asyncio.sleep(interval)


async def run(args):
    os.makedirs(DATA_DIR, exist_ok=True)
    status = Status(args.status_file)
    store = Store(args.db)
    status.set_info("version", "1")
    syslog = tailer = ztail = None
    tasks = []
    if not args.no_syslog:
        syslog = SyslogIngest(store, status, args.syslog_host, args.syslog_port,
                              intel_matcher=make_intel_matcher(store, status),
                              allowed_peers=args.allow_peer)
        if args.network_device:
            from . import parsers
            syslog.dispatch = parsers.Dispatcher(network_devices=args.network_device)
        await syslog.start()
    if not args.no_netflow:
        tailer = NetflowTailer(store, status, args.flows_file, args.flows_file + ".offset",
                               intel_matcher=make_flow_intel_matcher(store, status))
        tasks.append(asyncio.ensure_future(_netflow_loop(tailer, status)))
    if not args.no_zeek:
        ztail = ZeekTailer(store, status, intel_matcher=make_zeek_intel_matcher(store, status))
        tasks.append(asyncio.ensure_future(_zeek_loop(ztail, status)))
    else:
        from .zeek import init_schema
        init_schema(store)   # tables exist even when the sensor is off, so dashboard queries stay simple
    tasks += [asyncio.ensure_future(_prune_loop(store, status)),
              asyncio.ensure_future(_status_loop(status, store, args.status_interval))]
    if not args.no_intel_refresh:
        tasks.append(asyncio.ensure_future(_intel_loop(status)))
    else:
        status.set_info("intel_counts", intel.summary()["counts"])

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM):
        loop.add_signal_handler(sig, stop.set)
    log.info("ingest running (pid %s)", os.getpid())
    await stop.wait()
    log.info("shutting down")
    for t in tasks:
        t.cancel()
    if syslog:
        await syslog.stop()
    if tailer:
        tailer.poll()
        tailer.tailer.close()
    if ztail:
        ztail.poll()
        ztail.close()
    status.set_info("stopped", time.time())
    status.write()
    store.close()


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    asyncio.run(run(parse_args(argv)))


if __name__ == "__main__":
    main()
