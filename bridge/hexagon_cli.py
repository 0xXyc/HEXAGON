"""Companion CLI for the *other* direction of the bridge.

Run from a Claude Code session (or any external context) to push a note into
HEXAGON-CYBER's shared context, or to ask HEXAGON-CYBER a question and get its
answer streamed to stdout. This is what makes the link bidirectional.

Usage:
    python -m bridge.hexagon_cli push "found suspicious base64 in /tmp/x"
    python -m bridge.hexagon_cli ask  "what does this shellcode do?  $(xxd -p shell.bin)"
"""
from __future__ import annotations
import asyncio
import json
import sys
import time
from pathlib import Path

# Allow running as a script from anywhere.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.config import CFG  # noqa: E402
from core.ollama_client import OllamaClient  # noqa: E402


def push(text: str) -> None:
    CFG.shared_context.parent.mkdir(parents=True, exist_ok=True)
    with CFG.shared_context.open("a") as f:
        f.write(json.dumps({"ts": time.time(), "from": "claude", "content": text}) + "\n")
    print(f"pushed {len(text)} chars to shared context")


async def _ask(text: str) -> None:
    # Pull the last bits of shared context so HEXAGON has continuity.
    ctx = []
    if CFG.shared_context.exists():
        for line in CFG.shared_context.read_text().splitlines()[-15:]:
            try:
                ctx.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    ctx_block = "\n".join(f"[{e.get('from','?')}] {e.get('content','')[:400]}" for e in ctx)
    user = (
        "[from: claude]\n"
        + (ctx_block + "\n\n" if ctx_block else "")
        + text
    )
    client = OllamaClient()
    msgs = [{"role": "user", "content": user}]
    out: list[str] = []
    async for chunk in client.chat_stream(CFG.primary_model, msgs):
        sys.stdout.write(chunk)
        sys.stdout.flush()
        out.append(chunk)
    sys.stdout.write("\n")
    full = "".join(out).strip()
    if full:
        with CFG.shared_context.open("a") as f:
            f.write(json.dumps({"ts": time.time(), "from": "hexagon", "content": full}) + "\n")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    action, *rest = argv[1:]
    payload = " ".join(rest) if rest else sys.stdin.read()
    if action == "push":
        push(payload)
        return 0
    if action == "ask":
        asyncio.run(_ask(payload))
        return 0
    print(f"unknown action: {action}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
