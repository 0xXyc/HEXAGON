#!/bin/bash
# HEXAGON-CYBER Launcher
#
# Usage:
#   hexagon                              Interactive TUI
#   hexagon "how do I...?"               One-shot question, prints answer and exits
#   hexagon --ask "question"             Same, explicit
#   hexagon --resume <session_id>        Resume a past session
#   hexagon --ingest <path>              Ingest a file/dir into vector memory
#   hexagon --webui                      Launch Open WebUI (browser frontend) instead
#   hexagon --rebuild                    Rebuild the hexagon Ollama model
#   hexagon --update                     Pull latest Python deps & re-run install
#   hexagon --status                     Show daemon, models, and memory stats
#   hexagon --help                       This help
#
# Environment:
#   HEXAGON_PRIMARY    override primary model (default: hexagon)
#   HEXAGON_CODE       override code model   (default: qwen2.5-coder:32b)
#   HEXAGON_NUM_CTX    override context window (default: 16384)

set -euo pipefail

HEXAGON_ROOT="/Users/Shared/gsd-workspace/hexagon-cyber"
VENV="$HEXAGON_ROOT/.venv"
OLLAMA_URL="${OLLAMA_URL:-http://127.0.0.1:11434}"

YELLOW=$'\e[33m'; GREEN=$'\e[32m'; RED=$'\e[31m'
CYAN=$'\e[36m'; MAGENTA=$'\e[35m'; DIM=$'\e[2m'; NC=$'\e[0m'
say()  { printf "%s[HEX]%s %s\n" "$MAGENTA" "$NC" "$1"; }
warn() { printf "%s[HEX]%s %s\n" "$YELLOW"  "$NC" "$1" >&2; }
die()  { printf "%s[HEX]%s %s\n" "$RED"     "$NC" "$1" >&2; exit 1; }

ensure_workspace() {
  [ -d "$HEXAGON_ROOT" ] || die "workspace missing: $HEXAGON_ROOT"
}

ensure_ollama() {
  if curl -fsS "$OLLAMA_URL/api/version" >/dev/null 2>&1; then
    return
  fi
  say "starting ollama daemon"
  nohup ollama serve > "$HEXAGON_ROOT/logs/ollama.log" 2>&1 &
  for _ in 1 2 3 4 5 6 7 8; do
    sleep 0.5
    curl -fsS "$OLLAMA_URL/api/version" >/dev/null 2>&1 && return
  done
  die "ollama daemon did not start. check $HEXAGON_ROOT/logs/ollama.log"
}

ensure_venv() {
  if [ ! -d "$VENV" ]; then
    say "first-run setup: creating venv + installing deps (one-time, ~30s)"
    python3 -m venv "$VENV"
    # shellcheck disable=SC1091
    source "$VENV/bin/activate"
    pip install -q --upgrade pip
    pip install -q -r "$HEXAGON_ROOT/requirements.txt"
  fi
}

ensure_model() {
  if ! ollama list 2>/dev/null | awk 'NR>1 {print $1}' | grep -q '^hexagon:latest$'; then
    say "building hexagon model (one-time)"
    ollama create hexagon -f "$HEXAGON_ROOT/modelfiles/Modelfile" >/dev/null
  fi
}

banner() {
  # Banner is owned by the Python TUI now - launcher stays quiet to avoid duplication.
  :
}

cmd_help() {
  sed -n '2,/^set -e/p' "$0" | sed -n '2,/^set -e/p' | sed 's/^# \?//'
}

cmd_status() {
  printf "%sHEXAGON-CYBER%s   %sstatus%s\n\n" "$MAGENTA" "$NC" "$DIM" "$NC"
  printf "%s ollama:%s   " "$CYAN" "$NC"
  if curl -fsS "$OLLAMA_URL/api/version" >/dev/null 2>&1; then
    printf "%sup%s @ %s\n" "$GREEN" "$NC" "$OLLAMA_URL"
  else
    printf "%sdown%s\n" "$RED" "$NC"
  fi
  printf "%s models:%s\n" "$CYAN" "$NC"
  ollama list 2>/dev/null | sed 's/^/   /'
  printf "%s claude:%s   " "$CYAN" "$NC"
  if command -v claude >/dev/null 2>&1; then
    printf "%s%s%s\n" "$GREEN" "$(claude --version 2>/dev/null | head -1)" "$NC"
  else
    printf "%snot installed%s\n" "$RED" "$NC"
  fi
  printf "%s workspace:%s %s\n" "$CYAN" "$NC" "$HEXAGON_ROOT"
}

cmd_rebuild() {
  ensure_ollama
  say "rebuilding hexagon from Modelfile"
  ollama create hexagon -f "$HEXAGON_ROOT/modelfiles/Modelfile"
}

cmd_update() {
  ensure_venv
  # shellcheck disable=SC1091
  source "$VENV/bin/activate"
  say "upgrading python deps"
  pip install -q --upgrade -r "$HEXAGON_ROOT/requirements.txt"
}

cmd_webui() {
  ensure_ollama
  if ! command -v docker >/dev/null 2>&1; then
    die "docker required for --webui. install Docker Desktop or use the TUI instead."
  fi
  say "starting Open WebUI on http://localhost:8765"
  cd "$HEXAGON_ROOT" && docker compose -f "$HEXAGON_ROOT/docker-compose.yml" up -d
  printf "open: %shttp://localhost:8765%s\n" "$CYAN" "$NC"
}

cmd_ingest() {
  local target="$1"
  [ -n "$target" ] || die "usage: hexagon --ingest <path>"
  ensure_venv; ensure_ollama
  # shellcheck disable=SC1091
  source "$VENV/bin/activate"
  cd "$HEXAGON_ROOT"
  python -m memory.ingest "$target"
}

cmd_run() {
  ensure_workspace
  ensure_ollama
  ensure_venv
  ensure_model
  # shellcheck disable=SC1091
  source "$VENV/bin/activate"
  cd "$HEXAGON_ROOT"
  exec python -m interface.cli "$@"
}

# ---------- arg parse ----------
[ $# -eq 0 ] && cmd_run && exit 0

case "${1:-}" in
  -h|--help)     cmd_help ;;
  --status)      cmd_status ;;
  --rebuild)     cmd_rebuild ;;
  --update)      cmd_update ;;
  --webui)       cmd_webui ;;
  --ingest)      shift; cmd_ingest "${1:-}" ;;
  --resume)      shift; cmd_run --resume "${1:-}" ;;
  --ask|-a)      shift; cmd_run --ask "$*" ;;
  --*)           die "unknown flag: $1   (try --help)" ;;
  *)             cmd_run --ask "$*" ;;
esac
