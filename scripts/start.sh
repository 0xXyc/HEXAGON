#!/usr/bin/env bash
# Launch HEXAGON-CYBER TUI.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! curl -fsS http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
  nohup ollama serve > "$ROOT/logs/ollama.log" 2>&1 &
  sleep 2
fi

# shellcheck disable=SC1091
source "$ROOT/.venv/bin/activate"
exec python -m interface.cli "$@"
