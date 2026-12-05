"""Sentinel Home ingest: syslog/NetFlow/Zeek receivers, threat intel, OPNsense client.

It is the single writer to <data>/telemetry.sqlite.
The dashboard (app/) only reads that DB and <data>/ingest_status.json.
The data directory comes from the config (paths.data_dir) or the SENTINEL_DATA environment variable.
"""
import os
import sys

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

from sentinel_home import config as _config  # noqa: E402

DATA_DIR = str(_config.data_dir())

__all__ = ["PROJECT", "DATA_DIR"]
