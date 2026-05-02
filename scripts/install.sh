#!/usr/bin/env bash
# HEXAGON-CYBER installer
# Sets up Python venv, installs deps, ensures Ollama running, builds the
# hexagon model from the Modelfile, and verifies models are present.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

YELLOW=$'\e[33m'; GREEN=$'\e[32m'; RED=$'\e[31m'; CYAN=$'\e[36m'; NC=$'\e[0m'
say() { printf "%s[HEXAGON]%s %s\n" "$CYAN" "$NC" "$1"; }
die() { printf "%s[FATAL]%s %s\n" "$RED" "$NC" "$1" >&2; exit 1; }

command -v ollama >/dev/null || die "ollama not found. Install: brew install ollama"
command -v python3 >/dev/null || die "python3 not found"

if [ ! -d "$ROOT/.venv" ]; then
  say "creating python venv"
  python3 -m venv "$ROOT/.venv"
fi
# shellcheck disable=SC1091
source "$ROOT/.venv/bin/activate"

say "installing python deps"
pip install -q --upgrade pip
pip install -q -r "$ROOT/requirements.txt"

if ! pgrep -x ollama >/dev/null && ! curl -fsS http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
  say "starting ollama daemon"
  nohup ollama serve > "$ROOT/logs/ollama.log" 2>&1 &
  sleep 2
fi

curl -fsS http://127.0.0.1:11434/api/version >/dev/null \
  || die "ollama daemon not reachable on 127.0.0.1:11434"

# Required models for the router. Pull anything missing.
NEEDED=(
  "WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-8B:latest"
  "qwen2.5-coder:32b"
  "nomic-embed-text:latest"
)
HAVE=$(ollama list | awk 'NR>1 {print $1}')
for m in "${NEEDED[@]}"; do
  if ! grep -qx "$m" <<<"$HAVE"; then
    say "pulling $m"
    ollama pull "$m"
  else
    printf "  %s✓%s %s\n" "$GREEN" "$NC" "$m"
  fi
done

say "building hexagon model from Modelfile"
ollama create hexagon -f "$ROOT/modelfiles/Modelfile"

say "smoke test: hexagon"
echo "ping" | ollama run hexagon --verbose=false 2>/dev/null | head -c 200 || true
echo

say "done. start with:  ./scripts/start.sh"
