#!/usr/bin/env bash
# Bootstrap the vuln API target for hosting, then point the OpenAPI spec file
# (result/openapi.json) at the URL the scanner will actually reach.
#
#   ./setup.sh                                  # local test: run on :8000, spec -> localhost:8000
#   PORT=9000 ./setup.sh                        # pick the port
#   BASE_URL=https://target.example.com ./setup.sh   # hosted: spec servers = that public URL
#
# Prefers Docker (one container = the unit to host); falls back to a local venv
# when Docker is absent. The scanner consumes the FILE result/openapi.json; its
# "servers" URL must match where the app is reachable, which is the only thing
# that changes per host — so we rewrite it in place, no source/fastapi needed.
set -euo pipefail
cd "$(dirname "$0")"

PORT="${PORT:-8000}"
BASE_URL="${BASE_URL:-http://localhost:${PORT}}"
IMAGE=vuln-api-target

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo "[setup] Docker build + run on :${PORT}"
  docker build -t "$IMAGE" .
  docker rm -f "$IMAGE" >/dev/null 2>&1 || true
  docker run -d --name "$IMAGE" -p "${PORT}:8000" -e BASE_URL="$BASE_URL" "$IMAGE"
else
  echo "[setup] no Docker -> local venv on :${PORT}"
  [ -d .venv ] || python3 -m venv .venv
  ./.venv/bin/pip install -q -r requirements.txt
  lsof -ti "tcp:${PORT}" | xargs kill -9 2>/dev/null || true
  BASE_URL="$BASE_URL" nohup ./.venv/bin/python -m uvicorn app:app --host 0.0.0.0 --port "$PORT" > app.log 2>&1 &
fi

# health gate: fail loudly if the app never comes up
up=
for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${PORT}/info" >/dev/null 2>&1; then up=1; break; fi
  sleep 0.5
done
[ -n "$up" ] || { echo "[setup] ERROR: app did not come up on :${PORT}" >&2; exit 1; }

# point the shipped spec file at the reachable URL (only per-host change)
python3 - "$BASE_URL" <<'PY'
import json, sys
p = "result/openapi.json"
d = json.load(open(p))
d["servers"] = [{"url": sys.argv[1].rstrip("/")}]
json.dump(d, open(p, "w"), indent=2)
print("[setup] spec servers ->", d["servers"][0]["url"])
PY

echo "[setup] app up at ${BASE_URL}"
echo "[setup] feed this file to the API-scan platform: $(pwd)/result/openapi.json"
