from __future__ import annotations
import re
from dataclasses import dataclass
from typing import AsyncIterator

from .config import CFG
from .ollama_client import OllamaClient

# Explicit user routing.
CLAUDE_TRIGGERS = re.compile(r"^/claude\b|@claude\b", re.IGNORECASE)

# "Find the bug / review this / audit this" -> source vuln review intent.
VULN_REVIEW = re.compile(
    r"\b(audit|review|find\s+(?:the\s+)?(?:bug|vuln|vulnerab\w*|issue|flaw)|"
    r"is\s+this\s+(?:safe|secure|exploitable)|"
    r"sast|static\s+analysis|"
    r"code\s+review|security\s+review|"
    r"sink|source-to-sink|taint)\b",
    re.IGNORECASE,
)

# Disassembly / decompilation / RE intent.
RE_INTENT = re.compile(
    r"\b(disassembl\w*|decompil\w*|reverse[\s-]?engineer\w*|"
    r"what\s+does\s+this\s+(?:binary|shellcode|elf|pe|exe|dll|so|asm|assembly)\s+do|"
    r"analyze\s+this\s+(?:binary|shellcode|elf|pe|exe|dll|so|dump|payload)|"
    r"ghidra|ida\s+pro|ida\b|radare|r2\b|binja|binary\s+ninja|"
    r"objdump|readelf|nm\s+output|strings\s+output)\b",
    re.IGNORECASE,
)

# Exploit dev intent.
EXPLOIT_DEV = re.compile(
    r"\b(exploit\s+(?:dev|development)|"
    r"rop\s+(?:chain|gadget)|ropgadget|"
    r"shellcode|egghunter|"
    r"buffer\s+overflow|stack\s+overflow|heap\s+(?:overflow|spray|feng)|"
    r"format\s+string\s+(?:bug|exploit|vuln)|"
    r"use[\s-]?after[\s-]?free|uaf\b|double[\s-]?free|"
    r"type\s+confusion|integer\s+overflow|off[\s-]?by[\s-]?one|"
    r"got\s+overwrite|plt\b|gadget\s+chain|"
    r"sigreturn|srop|"
    r"stack\s+pivot|leak\s+(?:libc|address|canary)|"
    r"bypass\s+(?:aslr|nx|dep|canary|smep|smap|kaslr|cet|cfi))\b",
    re.IGNORECASE,
)

# Generic code-task heuristics (write/refactor/debug/etc).
CODE_HINTS = re.compile(
    r"\b(write|generate|refactor|debug|fix|implement|port|translate|optimize|"
    r"build\s+(?:me\s+)?(?:a|an)|"
    r"explain\s+this\s+(?:code|function))\b.*"
    r"\b(code|function|class|module|script|program|test|tests|api|endpoint|"
    r"snippet|payload|loader|stager|impl|library|"
    r"implant|beacon|dropper|agent|stub|injector|"
    r"exploit|poc|harness|fuzzer|scanner|enumerator|"
    r"keylogger|rootkit|backdoor|webshell|c2|listener)\b",
    re.IGNORECASE,
)

# Code fences in user input -> code-heavy task.
CODE_FENCE = re.compile(
    r"```(?:python|c|cpp|c\+\+|rust|go|js|ts|java|bash|sh|zsh|sql|"
    r"asm|nasm|gas|powershell|ps1|ruby|perl|php|kotlin|swift|"
    r"yaml|yml|json|html|css|dockerfile|tf|hcl)\b",
    re.IGNORECASE,
)

# Disasm / hex byte fingerprints in input -> route to RE-class model.
ASM_FENCE = re.compile(r"```(?:asm|nasm|gas|x86|x64|arm|arm64|riscv)\b", re.IGNORECASE)
ASM_MNEMONICS = re.compile(
    r"\b(?:mov|push|pop|call|ret|jmp|jne|jeq|je\b|jz|jnz|"
    r"lea|xor|add|sub|cmp|test|inc|dec|shl|shr|sar|rol|ror|"
    r"syscall|sysenter|int\s+0x[0-9a-f]+|"
    r"endbr64|endbr32|nopl|"
    r"rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|r8|r9|r10|r11|r12|r13|r14|r15)\b",
    re.IGNORECASE,
)
HEX_BYTES = re.compile(r"(?:\\x[0-9a-f]{2}\s*){6,}|(?:[0-9a-f]{2}\s+){8,}", re.IGNORECASE)


@dataclass
class RouteDecision:
    target: str          # 'local' | 'claude'
    model: str           # ollama model name (when target == 'local')
    reason: str


class Router:
    """Pick the right model for the current user turn.

    Priority:
      1. explicit /claude or @claude prefix          -> Claude bridge
      2. RE / disassembly / source-review intent     -> code model (32B)
      3. exploit-dev intent                          -> code model (32B)
      4. user input contains code fences             -> code model (32B)
      5. user input contains asm mnemonics or hex bytes -> code model (32B)
      6. generic code keywords                       -> code model (32B)
      7. everything else                             -> persona (offsec)
    """

    def __init__(self, client: OllamaClient | None = None) -> None:
        self.client = client or OllamaClient()

    def decide(self, user_text: str, *, force: str | None = None) -> RouteDecision:
        if force:
            if force == "claude":
                return RouteDecision("claude", "claude", "forced")
            return RouteDecision("local", force, "forced")

        if CLAUDE_TRIGGERS.search(user_text):
            return RouteDecision("claude", "claude", "explicit /claude trigger")

        # All of these are best handled by the larger code-tuned model. The 7B
        # persona is fine for methodology questions but loses on long-context
        # code/binary analysis.
        if VULN_REVIEW.search(user_text):
            return RouteDecision("local", CFG.code_model, "source vuln review intent")
        if RE_INTENT.search(user_text):
            return RouteDecision("local", CFG.code_model, "RE / disassembly intent")
        if EXPLOIT_DEV.search(user_text):
            return RouteDecision("local", CFG.code_model, "exploit-dev intent")
        if ASM_FENCE.search(user_text) or HEX_BYTES.search(user_text):
            return RouteDecision("local", CFG.code_model, "asm/hex content detected")
        if CODE_FENCE.search(user_text):
            return RouteDecision("local", CFG.code_model, "code fence in input")
        # Loose mnemonic check: 4+ asm mnemonics anywhere = probably disasm dump.
        if len(ASM_MNEMONICS.findall(user_text)) >= 4:
            return RouteDecision("local", CFG.code_model, "asm mnemonic density")
        if CODE_HINTS.search(user_text):
            return RouteDecision("local", CFG.code_model, "generic code task")

        return RouteDecision("local", CFG.primary_model, "default offsec persona")

    async def stream(
        self,
        messages: list[dict],
        *,
        model: str,
        options: dict | None = None,
    ) -> AsyncIterator[str]:
        async for chunk in self.client.chat_stream(model, messages, options=options):
            yield chunk
