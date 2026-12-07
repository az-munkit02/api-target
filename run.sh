#!/usr/bin/env bash
# Start the vuln API on the host (port 8000). Keep it running, then use scan.sh.
set -e
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
./.venv/bin/pip install -q -r requirements.txt
exec ./.venv/bin/python -m uvicorn app:app --host 0.0.0.0 --port 8000
