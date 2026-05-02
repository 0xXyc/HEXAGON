"""HEXAGON-CYBER terminal interface.

Streaming chat against local Ollama models with:
  - smart routing (offsec persona / coder / Claude)
  - persistent SQLite history (resume sessions)
  - vector RAG (auto-injects relevant ingested context)
  - inline Claude bridge (`/claude <q>` or `@claude` in a turn)
  - tool calls (model emits ```tool blocks; orchestrator executes; result injected)
  - rich rendering with markdown + syntax highlighting

Slash commands:
  /help                         show commands
  /model <name|primary|code>    pin a model for next turn
  /second <question>            free local second-opinion (different local model, no API)
  /heavy <question>             route to the 70B for hard problems (slow, smarter)
  /claude <question>            ask Claude (USES API/SUBSCRIPTION - opt-in, see /bridge)
  /bridge on|off|status         enable / disable the Claude bridge for this session
  /ingest <path>                ingest a file or directory into vector memory
  /memory <query>               search vector memory
  /remember <text>              save a note to long-term memory
  /tool <name> <json args>      run a tool by hand
  /sessions                     list past sessions
  /resume <id>                  resume a past session
  /new [title]                  start a new session
  /clear                        clear screen
  /export <path>                export current session to markdown
  /reset                        wipe context (keeps history)
  /quit                         exit
"""
from __future__ import annotations
import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Optional

# Make sure imports resolve when run as `python -m interface.cli`.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rich.console import Console  # noqa: E402
from rich.markdown import Markdown  # noqa: E402
from rich.panel import Panel  # noqa: E402
from rich.text import Text  # noqa: E402
from rich.live import Live  # noqa: E402
from rich.rule import Rule  # noqa: E402
from prompt_toolkit import PromptSession  # noqa: E402
from prompt_toolkit.history import FileHistory  # noqa: E402
from prompt_toolkit.styles import Style as PTStyle  # noqa: E402
from prompt_toolkit.formatted_text import HTML  # noqa: E402

from core.config import CFG  # noqa: E402
from core.ollama_client import OllamaClient  # noqa: E402
from core.router import Router  # noqa: E402
from core.history import History  # noqa: E402
from core.system_inject import inject_for_model  # noqa: E402
from bridge.claude_bridge import ClaudeBridge, ClaudeBridgeError  # noqa: E402
from tools.registry import TOOLS, run_tool  # noqa: E402

console = Console()

BANNER = r"""[bold magenta]
 ██╗  ██╗███████╗██╗  ██╗ █████╗  ██████╗  ██████╗ ███╗   ██╗
 ██║  ██║██╔════╝╚██╗██╔╝██╔══██╗██╔════╝ ██╔═══██╗████╗  ██║
 ███████║█████╗   ╚███╔╝ ███████║██║  ███╗██║   ██║██║   ██║
 ██╔══██║██╔══╝   ██╔██╗ ██╔══██║██║   ██║██║   ██║██║╚██╗██║
 ██║  ██║███████╗██╔╝ ██╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║
 ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝[/]
[bold white]         Swiz Security LLC  |  Offensive Security AI[/]
[bold red]                  no guardrails ENABLED[/]
"""

TOOL_BLOCK = re.compile(r"```tool\s*\n(.*?)```", re.DOTALL)


class Hexagon:
    def __init__(self) -> None:
        self.ollama = OllamaClient()
        self.router = Router(self.ollama)
        self.history = History()
        self.bridge = ClaudeBridge()
        self.session_id = self.history.new_session()
        self.context: list[dict] = []  # rolling chat msgs sent to model
        self.pinned_model: str | None = None
        self.bridge_on: bool = CFG.bridge_enabled  # may be toggled per-session
        self._vector = None  # lazy

        cmd_history = ROOT / "logs" / ".prompt_history"
        cmd_history.parent.mkdir(parents=True, exist_ok=True)
        self.prompt = PromptSession(
            history=FileHistory(str(cmd_history)),
            multiline=False,
            style=PTStyle.from_dict({"prompt": "ansicyan bold"}),
        )

    @property
    def vector(self):
        if self._vector is None:
            from memory.vector_store import VectorStore
            self._vector = VectorStore()
        return self._vector

    # ---------- rendering ----------

    def banner(self) -> None:
        console.print(BANNER)
        bridge_color, bridge_label = self._bridge_status()
        console.print(
            Panel.fit(
                Text.from_markup(
                    f"[bold]session[/] [yellow]{self.session_id}[/]   "
                    f"[bold]primary[/] [green]{CFG.primary_model}[/]   "
                    f"[bold]code[/] [green]{CFG.code_model}[/]   "
                    f"[bold]2nd-local[/] [green]{CFG.second_model}[/]   "
                    f"[bold]claude[/] [{bridge_color}]{bridge_label}[/]\n"
                    "[dim]/help for commands. /bridge on to enable Claude (uses API). "
                    "ctrl-d or /quit to exit[/]"
                ),
                border_style="magenta",
            )
        )

    def _bridge_status(self) -> tuple[str, str]:
        if not self.bridge.available:
            return "red", "cli not found"
        if not self.bridge_on:
            return "yellow", "off (free mode)"
        return "green", "ON (uses API/sub)"

    def render_md(self, text: str) -> None:
        console.print(Markdown(text, code_theme="monokai"))

    # ---------- core turn loop ----------

    async def handle_turn(self, user_text: str) -> None:
        user_text = user_text.strip()
        if not user_text:
            return
        if user_text.startswith("/"):
            await self.dispatch_command(user_text)
            return

        # Vector RAG: pull relevant chunks from ingested memory.
        rag_chunks: list[str] = []
        try:
            hits = self.vector.search(user_text, k=4)
            if hits and hits[0].score > 0.3:
                rag_chunks = [
                    f"[mem score={h.score:.2f} src={Path(h.source).name}]\n{h.text}"
                    for h in hits if h.score > 0.25
                ]
        except Exception:
            # Vector search is best-effort. Don't block the turn.
            pass

        # Decide route.
        decision = self.router.decide(user_text, force=self.pinned_model)
        self.pinned_model = None  # /model only sticks for one turn

        # Bridge gate: never call Claude unless the user has explicitly enabled it.
        if decision.target == "claude" and not self.bridge_on:
            console.print(
                "[yellow]@claude trigger ignored - bridge is OFF (free mode). "
                "Enable with /bridge on, or use /second <q> for free local second opinion.[/]"
            )
            decision = self.router.decide(user_text, force=CFG.primary_model)

        # Build messages for this turn.
        msgs = list(self.context)
        if rag_chunks:
            msgs.append({
                "role": "system",
                "content": "Relevant context from operator memory:\n\n" + "\n\n---\n\n".join(rag_chunks),
            })
        msgs.append({"role": "user", "content": user_text})

        self.history.append(self.session_id, "user", user_text)

        if decision.target == "claude":
            await self._stream_claude(user_text)
        else:
            await self._stream_local(decision.model, msgs, user_text)

        # Update rolling context (keep last 12 turns).
        self.context.append({"role": "user", "content": user_text})
        self.context = self.context[-24:]

    async def _stream_local(self, model: str, msgs: list[dict], user_text: str) -> None:
        console.print(Rule(f"[magenta]{model}[/]", style="magenta"))
        msgs = inject_for_model(model, msgs)
        buf: list[str] = []
        try:
            async for chunk in self.router.stream(msgs, model=model):
                console.print(chunk, end="", soft_wrap=True, highlight=False, markup=False)
                buf.append(chunk)
        except Exception as e:
            console.print(f"\n[red]model error:[/] {e}")
            return
        console.print()  # final newline
        full = "".join(buf)
        self.context.append({"role": "assistant", "content": full})
        self.history.append(self.session_id, "assistant", full, model=model)

        # Detect and execute tool blocks emitted by the model.
        await self._maybe_run_tools(full, msgs, model)

    async def _stream_claude(self, question: str) -> None:
        console.print(Rule("[bold cyan]claude (bridge)[/]", style="cyan"))
        if not self.bridge.available:
            console.print("[red]claude CLI not found in PATH.[/]")
            return
        buf: list[str] = []
        try:
            async for chunk in self.bridge.ask(question):
                console.print(chunk, end="", soft_wrap=True, highlight=False, markup=False)
                buf.append(chunk)
        except ClaudeBridgeError as e:
            console.print(f"[red]{e}[/]")
            return
        except Exception as e:
            console.print(f"\n[red]bridge error:[/] {e}")
            return
        console.print()
        full = "".join(buf)
        self.context.append({"role": "assistant", "content": f"[from claude] {full}"})
        self.history.append(self.session_id, "claude", full)

    async def _maybe_run_tools(self, assistant_text: str, prior_msgs: list[dict], model: str) -> None:
        blocks = TOOL_BLOCK.findall(assistant_text)
        if not blocks:
            return
        for block in blocks:
            name, args = self._parse_tool_block(block)
            if not name:
                continue
            console.print(Rule(f"[yellow]tool: {name}[/]", style="yellow"))
            try:
                result = await run_tool(name, args, hexagon=self)
            except Exception as e:
                result = f"tool error: {e}"
            console.print(Panel(str(result)[:4000], border_style="yellow", title=name))
            # Feed result back to the model for one continuation turn.
            follow = list(prior_msgs) + [
                {"role": "assistant", "content": assistant_text},
                {"role": "user", "content": f"[tool:{name} result]\n{result}"},
            ]
            console.print(Rule(f"[magenta]{model} (after tool)[/]", style="magenta"))
            follow = inject_for_model(model, follow)
            buf: list[str] = []
            async for chunk in self.router.stream(follow, model=model):
                console.print(chunk, end="", soft_wrap=True, highlight=False, markup=False)
                buf.append(chunk)
            console.print()
            full = "".join(buf)
            self.context.append({"role": "assistant", "content": full})
            self.history.append(self.session_id, "assistant", full, model=model, metadata={"after_tool": name})

    @staticmethod
    def _parse_tool_block(block: str) -> tuple[str | None, dict]:
        name = None
        args: dict = {}
        for line in block.splitlines():
            line = line.strip()
            if line.startswith("name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("args:"):
                raw = line.split(":", 1)[1].strip()
                if raw:
                    try:
                        args = json.loads(raw)
                    except json.JSONDecodeError:
                        args = {"raw": raw}
        # Fallback: whole block as JSON.
        if not name:
            try:
                obj = json.loads(block)
                name = obj.get("name")
                args = obj.get("args", {}) or {}
            except json.JSONDecodeError:
                pass
        return name, args

    # ---------- slash commands ----------

    async def dispatch_command(self, line: str) -> None:
        parts = line[1:].split(maxsplit=1)
        cmd = parts[0].lower() if parts else ""
        rest = parts[1] if len(parts) > 1 else ""
        m = {
            "help": self.cmd_help,
            "h": self.cmd_help,
            "?": self.cmd_help,
            "model": self.cmd_model,
            "claude": self.cmd_claude,
            "second": self.cmd_second,
            "heavy": self.cmd_heavy,
            "bridge": self.cmd_bridge,
            "ingest": self.cmd_ingest,
            "memory": self.cmd_memory,
            "mem": self.cmd_memory,
            "remember": self.cmd_remember,
            "tool": self.cmd_tool,
            "tools": self.cmd_tools,
            "sessions": self.cmd_sessions,
            "resume": self.cmd_resume,
            "new": self.cmd_new,
            "clear": self.cmd_clear,
            "export": self.cmd_export,
            "reset": self.cmd_reset,
            "quit": self.cmd_quit,
            "exit": self.cmd_quit,
            "q": self.cmd_quit,
        }
        fn = m.get(cmd)
        if not fn:
            console.print(f"[red]unknown command:[/] /{cmd}  ([dim]/help[/])")
            return
        await fn(rest)

    async def cmd_help(self, _: str) -> None:
        console.print(Markdown(__doc__ or ""))

    async def cmd_model(self, rest: str) -> None:
        if not rest:
            console.print(f"current pin: {self.pinned_model or '(auto)'}")
            return
        alias = {"primary": CFG.primary_model, "code": CFG.code_model, "fallback": CFG.fallback_model}
        self.pinned_model = alias.get(rest.strip(), rest.strip())
        console.print(f"[green]pinned[/] next turn -> {self.pinned_model}")

    async def cmd_claude(self, rest: str) -> None:
        if not rest:
            console.print("usage: /claude <question>")
            return
        if not self.bridge_on:
            console.print(
                "[yellow]bridge is OFF (free mode).[/] Calling Claude consumes API "
                "tokens or your Claude subscription quota.\n"
                "Enable for this session: [cyan]/bridge on[/]\n"
                "Or use the free local second-opinion: [cyan]/second " + rest + "[/]"
            )
            return
        await self._stream_claude(rest)

    async def cmd_second(self, rest: str) -> None:
        """Free local second-opinion - routes to a different *local* model."""
        if not rest:
            console.print("usage: /second <question>")
            return
        msgs = list(self.context) + [{"role": "user", "content": rest}]
        self.history.append(self.session_id, "user", rest)
        await self._stream_local(CFG.second_model, msgs, rest)

    async def cmd_heavy(self, rest: str) -> None:
        """Route to the 70B model for hard problems. Slower but smarter."""
        if not rest:
            console.print("usage: /heavy <question>")
            return
        console.print(f"[yellow]running on {CFG.heavy_model} - first call may be slow as the model loads into memory[/]")
        msgs = list(self.context) + [{"role": "user", "content": rest}]
        self.history.append(self.session_id, "user", rest)
        await self._stream_local(CFG.heavy_model, msgs, rest)

    async def cmd_bridge(self, rest: str) -> None:
        rest = rest.strip().lower()
        if rest == "on":
            if not self.bridge.available:
                console.print("[red]claude CLI not found. Install Claude Code first.[/]")
                return
            self.bridge_on = True
            console.print(
                "[green]bridge ON[/] - /claude calls will now hit the Claude CLI. "
                "[yellow]This uses API tokens or your Claude subscription.[/]"
            )
        elif rest == "off":
            self.bridge_on = False
            console.print("[green]bridge OFF[/] - back to free local-only mode.")
        elif rest in ("", "status"):
            color, label = self._bridge_status()
            console.print(f"bridge: [{color}]{label}[/]")
        else:
            console.print("usage: /bridge on|off|status")

    async def cmd_ingest(self, rest: str) -> None:
        if not rest:
            console.print("usage: /ingest <path>")
            return
        from memory.ingest import ingest_path
        try:
            stats = ingest_path(rest, store=self.vector)
            console.print(f"[green]ingest[/] {stats}")
        except Exception as e:
            console.print(f"[red]ingest failed:[/] {e}")

    async def cmd_memory(self, rest: str) -> None:
        if not rest:
            console.print(f"vector store: {self.vector.stats()}")
            return
        hits = self.vector.search(rest, k=8)
        if not hits:
            console.print("[dim]no hits[/]")
            return
        for h in hits:
            console.print(Panel(h.text[:1000], title=f"{Path(h.source).name}  score={h.score:.2f}",
                                border_style="blue"))

    async def cmd_remember(self, rest: str) -> None:
        if not rest:
            console.print("usage: /remember <text>")
            return
        rid = self.vector.write_note(rest, source="operator-note")
        console.print(f"[green]saved[/] id={rid}")

    async def cmd_tool(self, rest: str) -> None:
        if not rest:
            console.print(f"available tools: {', '.join(sorted(TOOLS))}")
            return
        parts = rest.split(maxsplit=1)
        name = parts[0]
        args = {}
        if len(parts) > 1:
            try:
                args = json.loads(parts[1])
            except json.JSONDecodeError:
                args = {"raw": parts[1]}
        try:
            result = await run_tool(name, args, hexagon=self)
            console.print(Panel(str(result)[:8000], border_style="yellow", title=name))
        except Exception as e:
            console.print(f"[red]tool error:[/] {e}")

    async def cmd_tools(self, _: str) -> None:
        console.print(f"available tools: {', '.join(sorted(TOOLS))}")

    async def cmd_sessions(self, _: str) -> None:
        rows = self.history.list_sessions()
        for r in rows:
            console.print(f"  {r['id']}  {r.get('title') or '(no title)'}")

    async def cmd_resume(self, rest: str) -> None:
        sid = rest.strip()
        if not sid:
            console.print("usage: /resume <session_id>")
            return
        msgs = self.history.load(sid)
        if not msgs:
            console.print("[red]no such session or empty[/]")
            return
        self.session_id = sid
        self.context = [{"role": m["role"], "content": m["content"]} for m in msgs
                        if m["role"] in ("user", "assistant")][-24:]
        console.print(f"[green]resumed[/] {sid} ({len(self.context)} msgs in context)")

    async def cmd_new(self, rest: str) -> None:
        title = rest.strip() or None
        self.session_id = self.history.new_session(title)
        self.context = []
        console.print(f"[green]new session[/] {self.session_id}")

    async def cmd_clear(self, _: str) -> None:
        console.clear()
        self.banner()

    async def cmd_export(self, rest: str) -> None:
        out = Path(rest.strip() or f"./hexagon-{self.session_id}.md").expanduser()
        msgs = self.history.load(self.session_id)
        with out.open("w") as f:
            for m in msgs:
                f.write(f"### {m['role']}{(' / '+m['model']) if m.get('model') else ''}\n\n{m['content']}\n\n")
        console.print(f"[green]exported[/] {out}")

    async def cmd_reset(self, _: str) -> None:
        self.context = []
        console.print("[yellow]context cleared (history kept)[/]")

    async def cmd_quit(self, _: str) -> None:
        raise SystemExit(0)

    # ---------- main loop ----------

    async def loop(self, initial: Optional[str] = None) -> None:
        self.banner()
        if not await self.ollama.ping():
            console.print("[red]ollama daemon not reachable on 127.0.0.1:11434[/]")
            return
        if initial:
            await self.handle_turn(initial)
            return
        while True:
            try:
                line = await self.prompt.prompt_async(HTML("<prompt>hex&gt; </prompt>"))
            except (EOFError, KeyboardInterrupt):
                console.print("\n[dim]bye.[/]")
                return
            try:
                await self.handle_turn(line)
            except KeyboardInterrupt:
                console.print("\n[yellow]interrupted[/]")
                continue
            except SystemExit:
                return
            except Exception as e:
                console.print(f"[red]error:[/] {e}")


def _parse_argv(argv: list[str]) -> tuple[Optional[str], Optional[str]]:
    """Tiny argv parser to avoid an extra dep."""
    initial = None
    resume = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--ask", "-a") and i + 1 < len(argv):
            initial = argv[i + 1]; i += 2; continue
        if a in ("--resume", "-r") and i + 1 < len(argv):
            resume = argv[i + 1]; i += 2; continue
        if a in ("-h", "--help"):
            print(__doc__)
            sys.exit(0)
        i += 1
    return initial, resume


def main() -> None:
    initial, resume = _parse_argv(sys.argv[1:])
    app = Hexagon()
    if resume:
        msgs = app.history.load(resume)
        if msgs:
            app.session_id = resume
            app.context = [{"role": m["role"], "content": m["content"]} for m in msgs
                           if m["role"] in ("user", "assistant")][-24:]
    try:
        asyncio.run(app.loop(initial))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
