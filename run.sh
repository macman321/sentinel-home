#!/usr/bin/env sh
# Start Sentinel Home: the dashboard plus the collectors enabled in sentinel.config.yaml.
#   ./run.sh           your network
#   ./run.sh --demo    made-up data only; nothing on your network is touched
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "Run ./setup.sh first." >&2
  exit 1
fi
exec .venv/bin/python -m sentinel_home run "$@"
