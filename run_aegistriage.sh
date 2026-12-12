#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ -x "./venv/bin/python" ]]; then
    PY_EXE="./venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PY_EXE="python3"
else
    echo "[ERROR] Neither ./venv/bin/python nor python3 found."
    exit 1
fi

WATCH_FLAG="--dry-run"
if [[ "${1:-}" == "--live" ]]; then
    WATCH_FLAG=""
    echo "[AEGISTRIAGE] Starting in LIVE containment mode (requires sudo/root)..."
else
    echo "[AEGISTRIAGE] Starting in safe --dry-run mode (pass --live for active firewall blocking)..."
fi

"$PY_EXE" -u main.py --watch $WATCH_FLAG &
ENGINE_PID=$!

cleanup() {
    echo ""
    echo "[AEGISTRIAGE] Stopping engine (PID $ENGINE_PID)..."
    kill "$ENGINE_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sleep 2
exec "$PY_EXE" -m streamlit run dashboard.py --server.port 8501 --server.headless true
