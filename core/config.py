from __future__ import annotations
import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

@dataclass(frozen=True)
class Config:
    ollama_url: str = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
    primary_model: str = os.environ.get("HEXAGON_PRIMARY", "hexagon")
    code_model: str = os.environ.get("HEXAGON_CODE", "qwen2.5-coder:32b")
    # Large offsec-tuned model for heavy lifting (RE summary, source vuln review,
    # complex exploit chain reasoning). Slow on M3 Max (swaps), fast on M5 Max 128GB.
    heavy_model: str = os.environ.get("HEXAGON_HEAVY", "WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-70B:latest")
    fallback_model: str = os.environ.get("HEXAGON_FALLBACK", "WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-8B:latest")
    embed_model: str = os.environ.get("HEXAGON_EMBED", "nomic-embed-text")

    # Claude bridge is OPT-IN. Calling Claude via the local `claude` CLI consumes API
    # tokens (or your Claude subscription's daily limits). To enable, either:
    #   - export HEXAGON_BRIDGE=on
    #   - or `/bridge on` from inside the TUI
    bridge_enabled: bool = os.environ.get("HEXAGON_BRIDGE", "off").lower() in ("on", "1", "true", "yes")
    claude_cmd: str = os.environ.get("HEXAGON_CLAUDE_CMD", "claude")
    claude_model_arg: str = os.environ.get("HEXAGON_CLAUDE_MODEL", "")

    # Free local-only "second brain" model used by /second (no API, no cost).
    # Routes the same way as /claude but to a different *local* model so you get a
    # cross-check from a different parameter set / training distribution.
    second_model: str = os.environ.get("HEXAGON_SECOND", "qwen2.5-coder:32b")

    db_path: Path = field(default_factory=lambda: ROOT / "data" / "conversations.db")
    chroma_path: Path = field(default_factory=lambda: ROOT / "data" / "chroma")
    shared_context: Path = field(default_factory=lambda: ROOT / "memory" / "shared_context.jsonl")
    log_dir: Path = field(default_factory=lambda: ROOT / "logs")

    num_ctx: int = int(os.environ.get("HEXAGON_NUM_CTX", "16384"))
    request_timeout: float = float(os.environ.get("HEXAGON_TIMEOUT", "300"))

CFG = Config()

for p in (CFG.db_path.parent, CFG.chroma_path, CFG.shared_context.parent, CFG.log_dir):
    p.mkdir(parents=True, exist_ok=True)
