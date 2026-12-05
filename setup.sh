#!/usr/bin/env sh
# First-run setup for Sentinel Home: private Python environment, dependencies, config file, password.
# Safe to run again: it never overwrites your config file and asks before changing the password.
set -eu
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "Python 3.10 or newer is needed but '$PY' was not found. Install Python, then run ./setup.sh again." >&2
  exit 1
fi
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "Python 3.10 or newer is needed. Found: $("$PY" --version 2>&1)" >&2
  exit 1
fi

if [ ! -x .venv/bin/python ]; then
  echo "Creating a private Python environment in .venv ..."
  "$PY" -m venv .venv
fi
echo "Installing dependencies (a minute or two the first time) ..."
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements.txt

exec .venv/bin/python -m sentinel_home setup "$@"
