#!/usr/bin/env bash
# Restart the vuln app fresh, generate the spec FILE, then run ZAP api-scan against it.
# Spec file is the only input. Restarting each run guarantees clean in-memory state.
set -e
cd "$(dirname "$0")"

# --- venv (macOS Homebrew python is externally-managed, no system pip) ---
[ -d .venv ] || python3 -m venv .venv
./.venv/bin/pip install -q -r requirements.txt

# --- restart the app on :8000 ---
echo "restarting app on :8000..."
lsof -ti tcp:8000 | xargs kill -9 2>/dev/null || true
./.venv/bin/python -m uvicorn app:app --host 0.0.0.0 --port 8000 > result/app.log 2>&1 &
APP_PID=$!

# wait until it answers (max ~15s)
for i in $(seq 1 30); do
  curl -sf http://127.0.0.1:8000/info >/dev/null 2>&1 && break
  sleep 0.5
done
echo "app up (pid $APP_PID)"

./.venv/bin/python gen_spec.py

# -t openapi.json resolves under /zap/wrk (mounted result/); -a adds alpha passive rules
docker run --rm \
  -v "$(pwd)/result:/zap/wrk/:rw" \
  ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py \
  -t openapi.json -f openapi \
  -a -d \
  -r report.html -w report.md -J report.json \
  || true   # ZAP exits non-zero when it finds issues; expected

echo "Reports in result/: report.html report.md report.json"
