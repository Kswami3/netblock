#!/usr/bin/env bash
# One gate for local use (git pre-push hook) AND CI: lint -> tests -> dependency audit.
# NETBLOCK_CI=1 requires Ruff and a completed dependency audit.
# For local work only, NETBLOCK_SKIP_AUDIT=1 skips the online step and outages produce a warning.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in .venv/Scripts/python.exe .venv/bin/python python3 python; do
    if [ -x "$c" ] || command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
  done
fi
echo "using: $PY"
required="${NETBLOCK_CI:-0}"

echo "==> lint (ruff: syntax errors + pyflakes, see pyproject.toml)"
if "$PY" -m ruff --version >/dev/null 2>&1; then
  "$PY" -m ruff check .
elif [ "$required" = "1" ]; then
  echo "FAILED: CI requires ruff"
  exit 1
else
  echo "    ruff not installed - falling back to byte-compiling every module (pip install ruff for the real check)"
  "$PY" -m compileall -q netblock tests
fi

echo "==> tests (offline)"
NETBLOCK_ONLINE=0 "$PY" -m unittest discover -s tests

echo "==> dependency audit (pip-audit on requirements.lock)"
if [ "${NETBLOCK_SKIP_AUDIT:-0}" = "1" ]; then
  if [ "$required" = "1" ]; then
    echo "FAILED: NETBLOCK_SKIP_AUDIT is unavailable in CI"
    exit 1
  fi
  echo "    skipped: NETBLOCK_SKIP_AUDIT=1"
elif "$PY" -m pip_audit --version >/dev/null 2>&1; then
  # Resolve transitive dependencies and fail on incomplete collection.
  audit_rc=0
  audit_out="$("$PY" -m pip_audit -r requirements.lock --strict 2>&1)" || audit_rc=$?
  printf '%s\n' "$audit_out"
  if [ "$audit_rc" -ne 0 ]; then
    if grep -Eqi 'known vulnerabilit|^Name +Version +ID' <<< "$audit_out"; then
      echo "FAILED: pip-audit found vulnerable dependencies"
      exit 1
    elif [ "$required" != "1" ] && grep -Eqi 'ConnectionError|Connection aborted|Connection refused|Max retries exceeded|NewConnectionError|Name or service not known|getaddrinfo|Temporary failure in name resolution|timed out|ReadTimeout|ConnectTimeout|ProxyError|SSLError|Failed to resolve|Network is unreachable' <<< "$audit_out"; then
      echo "WARNING: the dependency audit could not reach its vulnerability service (offline?) - NOT checked this time."
    else
      echo "FAILED: pip-audit exited with code $audit_rc"
      exit 1
    fi
  fi
elif [ "$required" = "1" ]; then
  echo "FAILED: CI requires pip-audit"
  exit 1
else
  echo "    pip-audit not installed - skipped (pip install pip-audit)"
fi
echo "OK - all checks passed."
