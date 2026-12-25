#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
MODE="${INPUT_MODE:-config}"
TARGET="${INPUT_TARGET:?target input is required}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
SARIF_FILE="${INPUT_SARIF_FILE:-}"
WARN_DAYS="${INPUT_WARN_DAYS:-30}"
ARGS=("$MODE" "$TARGET" "--fail-on" "$FAIL_ON")
if [[ "$MODE" == "cert" || "$MODE" == "check" ]]; then
  ARGS+=("--warn-days" "$WARN_DAYS")
fi
if [[ -n "$SARIF_FILE" ]]; then
  python3 -m remmap_tls_audit "${ARGS[@]}" --format sarif --output "$SARIF_FILE"
else
  python3 -m remmap_tls_audit "${ARGS[@]}"
fi
