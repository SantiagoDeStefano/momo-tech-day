#!/usr/bin/env bash
# Run the API and the page-inspection sandbox together, locally. Ctrl+C stops both.
#
#   bash scripts/dev.sh           # API on :8000, sandbox on :8081
#   bash scripts/dev.sh --demo    # also fake scam pages on :8099, reachable by the sandbox (see README)
#
# First time: pip install -r requirements-dev.txt && python -m playwright install --with-deps chromium
# Without Chromium the sandbox still runs, in HTML-only mode.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python}

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

if [[ "${1:-}" == "--demo" ]]; then
  # The demo pages live on 127.0.0.1, which the sandbox refuses unless told otherwise.
  # This flag is for a local demo only. Never set it anywhere else.
  export SANDBOX_ALLOW_PRIVATE=1
  "$PY" scripts/demo_pages.py 8099 & pids+=($!)
fi

"$PY" -m uvicorn --app-dir sandbox app:app --host 127.0.0.1 --port 8081 & pids+=($!)
for _ in $(seq 1 30); do curl -sf http://127.0.0.1:8081/health >/dev/null 2>&1 && break; sleep 0.5; done
echo "sandbox: $(curl -s http://127.0.0.1:8081/health || echo 'not responding')"

SANDBOX_URL=http://127.0.0.1:8081 "$PY" -m uvicorn api.main:app --port 8000 & pids+=($!)
echo "app: http://localhost:8000"
wait
