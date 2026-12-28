#!/usr/bin/env bash
# One-command setup for Linux / macOS / Raspberry Pi:
#   ./setup.sh            create .venv, install requirements.lock, write config.json, download lists
#   ./setup.sh --doctor   also run `netblock doctor` at the end
set -euo pipefail
cd "$(dirname "$0")"

MIN_PY="3.12"
VER_CHECK='import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'

find_python() {
    for cand in python3.14 python3.13 python3.12 python3 python; do
        if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "$VER_CHECK" 2>/dev/null; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}

if [ ! -d ".venv" ]; then
    PY="$(find_python || true)"
    if [ -z "$PY" ]; then
        echo "Setup FAILED: Python $MIN_PY or newer was not found." >&2
        echo "Install Python 3.12+ (e.g. apt install python3.12 python3.12-venv, brew install python@3.12) and re-run ./setup.sh" >&2
        exit 1
    fi
    echo "Creating virtual environment with $PY..."
    "$PY" -m venv .venv
fi

VENV_PY="./.venv/bin/python"
if [ ! -x "$VENV_PY" ]; then
    echo "Setup FAILED: $VENV_PY is missing. Remove .venv and run ./setup.sh again." >&2
    exit 1
fi
if ! "$VENV_PY" -c "$VER_CHECK" 2>/dev/null; then
    echo "Setup FAILED: existing .venv uses Python older than $MIN_PY. Remove .venv and run ./setup.sh again." >&2
    exit 1
fi

echo "Installing dependencies from requirements.lock..."
"$VENV_PY" -m pip install --quiet -r requirements.lock

DATA_ROOT="${NETBLOCK_HOME:-$PWD}"
mkdir -p "$DATA_ROOT"
if [ ! -f "$DATA_ROOT/config.json" ]; then
    printf '{}' > "$DATA_ROOT/config.json"
fi

echo "Downloading block lists..."
if ! "$VENV_PY" -m netblock.lists; then
    echo "WARNING: block lists could not be downloaded right now. The DNS server retries automatically when started." >&2
fi

if [ "${1:-}" = "--doctor" ]; then
    "$VENV_PY" -m netblock doctor || true
fi

echo ""
echo "Setup done."
echo "  Run DNS filter : sudo ./.venv/bin/python -m netblock run dns"
echo "  Run Proxy      : ./.venv/bin/python -m netblock run proxy"
echo "  Check system   : ./.venv/bin/python -m netblock doctor"
echo "  Or via Docker  : docker compose up -d"
