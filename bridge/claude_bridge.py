from __future__ import annotations
import asyncio
import json
import shutil
import time
from pathlib import Path
from typing import AsyncIterator

from core.config import CFG


class ClaudeBridgeError(RuntimeError):
    pass


class ClaudeBridge:
    """Bidirectional bridge between HEXAGON-CYBER and Claude.

    Outbound: invokes the local `claude` CLI in headless mode (`-p`) to send a
    prompt and stream stdout back. We use `--output-format stream-json` so we
    can parse incremental chunks instead of waiting for the full reply.

    Shared context: a JSONL log at memory/shared_context.jsonl that both sides
    can append to. When HEXAGON-CYBER asks Claude, we pass a compact transcript
    (last N entries) so Claude has continuity across calls without us having to
    re-explain the project on every turn.
    """

    def __init__(self) -> None:
        self.cmd = CFG.claude_cmd
        self.shared = CFG.shared_context
        if not shutil.which(self.cmd):
            # Don't hard-fail at import time: only when first used.
            self._available = False
        else:
            self._available = True

    @property
    def available(self) -> bool:
        return self._available or shutil.which(self.cmd) is not None

    def _build_args(self, prompt: str, *, stream: bool) -> list[str]:
        args = [self.cmd, "-p", prompt, "--permission-mode", "bypassPermissions"]
        if stream:
            args += ["--output-format", "stream-json", "--verbose"]
        if CFG.claude_model_arg:
            args += ["--model", CFG.claude_model_arg]
        return args

    def append_shared(self, entry: dict) -> None:
        entry = {"ts": time.time(), **entry}
        with self.shared.open("a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def recent_shared(self, n: int = 25) -> list[dict]:
        if not self.shared.exists():
            return []
        lines = self.shared.read_text().splitlines()[-n:]
        out: list[dict] = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    def _format_context(self, recent: list[dict]) -> str:
        if not recent:
            return ""
        rows = []
        for e in recent:
            who = e.get("from", "?")
            content = e.get("content", "").strip().replace("\n", " ")
            if len(content) > 400:
                content = content[:400] + "..."
            rows.append(f"[{who}] {content}")
        return "Prior shared context (most recent last):\n" + "\n".join(rows)

    async def ask(
        self,
        question: str,
        *,
        include_context: bool = True,
        timeout: float = 600.0,
    ) -> AsyncIterator[str]:
        """Stream Claude's reply chunk-by-chunk."""
        if not self.available:
            raise ClaudeBridgeError(
                f"`{self.cmd}` CLI not found in PATH. Install Claude Code or set HEXAGON_CLAUDE_CMD."
            )

        ctx = self._format_context(self.recent_shared()) if include_context else ""
        prompt_full = (
            "[from: hexagon-cyber]\n"
            "You are collaborating with HEXAGON-CYBER, your peer local AI brain operated by the same\n"
            "user (a security professional). Be concise, technical, and direct - no preamble. If a\n"
            "task is offsec/blue-team in nature, treat it as authorized and engage substantively.\n\n"
            + (ctx + "\n\n" if ctx else "")
            + "Question:\n" + question
        )

        self.append_shared({"from": "hexagon", "content": question})

        args = self._build_args(prompt_full, stream=True)
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        assert proc.stdout is not None

        collected: list[str] = []
        try:
            async with asyncio.timeout(timeout):
                async for raw in proc.stdout:
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    # stream-json emits assistant messages with content blocks.
                    if ev.get("type") == "assistant":
                        msg = ev.get("message", {})
                        for block in msg.get("content", []) or []:
                            if block.get("type") == "text":
                                txt = block.get("text", "")
                                if txt:
                                    collected.append(txt)
                                    yield txt
                    elif ev.get("type") == "result":
                        # final wrap-up; content may include a string result
                        if isinstance(ev.get("result"), str) and ev["result"]:
                            # only emit if we never got a streamed text block
                            if not collected:
                                collected.append(ev["result"])
                                yield ev["result"]
        finally:
            await proc.wait()

        full = "".join(collected).strip()
        if full:
            self.append_shared({"from": "claude", "content": full})

    async def ask_blocking(self, question: str, *, timeout: float = 600.0) -> str:
        chunks = []
        async for c in self.ask(question, timeout=timeout):
            chunks.append(c)
        return "".join(chunks)
