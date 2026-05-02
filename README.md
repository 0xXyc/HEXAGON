# HEXAGON

Swiz Security LLC offensive security AI. Runs on your box. No guardrails, no API
bullshit, no "always ensure proper authorization" preambles. Built for red team /
blue team / RE / exploit dev work where you actually need the model to give you
the answer instead of dancing around it.

```
hex>  give me a one-liner to enumerate SMB shares without auth, plus a sigma rule
       that fires when this scan hits a DC
hex>  /ingest ~/engagements/acme/recon
hex>  generate me x86_64 execve(/bin/sh) shellcode using bin.asm
hex>  /heavy review src/auth.py for vulns, look for prototype pollution and ssrf
hex>  /memory kerberoasting
```

## what it is

Local LLM stack tuned for offsec. WhiteRabbitNeo V3-7B as the persona, qwen2.5-coder
32b for code, WhiteRabbitNeo 70B for hard problems, DeepSeek-Coder-V2 16b in the bench.
ChromaDB vector memory so it remembers your engagements. Real binary tools
(llvm-mc, ROPgadget, capstone, pwntools, radare2, semgrep) wired up as tool calls so
the model doesn't have to hallucinate offsets or shellcode bytes. Optional Claude
bridge if you want a frontier model on-tap, but it's off by default so you don't burn
API tokens by accident.

## cost

zero by default. local stack is fully free, runs offline after install. claude
bridge is opt-in (`/bridge on`) and uses your API tokens or claude subscription.
free second-opinion with `/second <q>` runs a different local model for cross
checks at no cost.

## install

```
git clone git@github.com:0xXyc/HEXAGON.git
cd HEXAGON
./scripts/install.sh
```

adds `hexagon` and `hex` aliases to your zshrc. `source ~/.zshrc` and you're up.

needs:
- macOS (tested on M3 Max, designed for M5 Max 128GB)
- ollama (`brew install ollama`)
- python 3.11+
- llvm (`brew install llvm`) for cross-arch assembly
- radare2 (`brew install radare2`) optional for r2 batch mode

## use

```
hex                              # interactive TUI
hex "your question"              # one-shot
hex --status                     # daemons / models / bridge
hex --ingest ~/notes             # add docs to vector memory
hex --resume <session>           # resume past chat
hex --rebuild                    # rebuild persona model after editing Modelfile
hex --webui                      # browser UI on :8765 (optional)
```

slash commands inside the TUI:

| command | what |
| ------- | ---- |
| `/help` | show commands |
| `/model primary\|code\|<name>` | pin a model for next turn |
| `/second <q>` | free local 2nd opinion (different local model) |
| `/heavy <q>` | route to the 70B for hard problems |
| `/claude <q>` | route to claude (needs `/bridge on`, uses API) |
| `/bridge on\|off\|status` | toggle the claude bridge |
| `/ingest <path>` | add files to vector memory |
| `/memory <q>` | search vector memory |
| `/remember <text>` | save a note to long-term memory |
| `/tool <name> <json>` | run a tool by hand |
| `/sessions` `/resume <id>` `/new` `/export` | session mgmt |
| `/reset` `/clear` `/quit` | usual |

## models

| model | role | size |
| ----- | ---- | ---- |
| `hexagon:latest` (built locally on V3-7B) | offsec persona | 15 GB |
| `WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-70B` | `/heavy` lifting | 39 GB |
| `qwen2.5-coder:32b` | code / RE / source review | 19 GB |
| `deepseek-coder-v2:16b` | code alternate | 9 GB |
| `huihui_ai/qwen2.5-abliterate:14b` | uncensored generalist | 9 GB |
| `nomic-embed-text` | RAG embeddings | 274 MB |

swap the persona base by editing `modelfiles/Modelfile` and running `hex --rebuild`.

## the router

intent detection picks the model:
- `/claude` or `@claude` -> claude bridge (only if bridge on)
- "audit / review / find the bug / sast" -> qwen-coder 32b
- "disassemble / decompile / RE / ghidra / r2" -> qwen-coder 32b
- "exploit dev / rop / shellcode / overflow / bypass aslr" -> qwen-coder 32b
- code fences in the input -> qwen-coder 32b
- 4+ asm mnemonics or hex byte patterns -> qwen-coder 32b
- "write me a python implant / c2 / webshell / fuzzer" -> qwen-coder 32b
- everything else -> hexagon persona

shim injects the tool catalog into non-persona models so they all know how to call
tools the same way.

## tools

models can emit ` ```tool ` blocks. orchestrator parses, runs the tool, feeds the
result back. all the binary tools give ground-truth output instead of asking the
model to hallucinate.

```
shell.run, nmap.parse, hash.identify, codec, net.cidr        recon / shell
mem.search, mem.write, claude.ask                            memory / cross-brain
bin.file, bin.strings, bin.objdump, bin.otool, bin.nm        binary inspection
bin.elf, bin.checksec, bin.rop                               ELF / mitigations / gadgets
bin.disasm (capstone), bin.asm (llvm-mc), bin.r2 (radare2)   asm work
bin.pack (p64/p32/u64/u32 via pwntools)                      packing
code.semgrep, code.grep                                      source review
```

example: ask for shellcode and the model calls `bin.asm` with assembly source. you
get back real bytes from llvm-mc, not made up ones.

## claude bridge

bidirectional. hexagon -> claude with `/claude <q>`, claude -> hexagon with
`python -m bridge.hexagon_cli ask "..."` from inside a claude code session. shared
context log at `memory/shared_context.jsonl` so both sides see each other's recent
turns without re-explaining.

bridge is OFF by default. flip it on with `/bridge on` per session, or
`HEXAGON_BRIDGE=on` globally. while off, `/claude` refuses cleanly and suggests the
free local `/second`.

## architecture

```
            ┌──────────────────────────────┐
            │     interface/cli.py (TUI)   │
            └───────────────┬──────────────┘
                            │
            ┌───────────────▼──────────────┐
            │       core/router.py         │
            │  decide(text) -> (model)     │
            └───────┬──────────────┬───────┘
                    │              │
                    ▼              ▼
        ┌─────────────────┐  ┌─────────────────────┐
        │  Ollama @ :11434│  │  bridge/claude      │
        │  hexagon (v3-7b)│  │  subprocess: claude │
        │  qwen-coder 32b │  │  -p --stream-json   │
        │  wrn 70b        │  └─────────┬───────────┘
        │  embeddings     │            │
        └────────┬────────┘            │
                 │                     │
                 ▼                     ▼
        ┌─────────────────┐    memory/shared_context.jsonl
        │  ChromaDB RAG   │    (both sides append/read)
        │  + SQLite hist  │
        └─────────────────┘
```

## layout

```
HEXAGON/
├── modelfiles/Modelfile         persona, sampling, stops
├── core/
│   ├── config.py                env-overridable knobs
│   ├── ollama_client.py         async http client (proxy-bypassed for localhost)
│   ├── router.py                pick the right model
│   ├── system_inject.py         inject tool catalog into non-persona models
│   └── history.py               sqlite session store
├── bridge/
│   ├── claude_bridge.py         hexagon -> claude
│   └── hexagon_cli.py           claude -> hexagon
├── memory/
│   ├── vector_store.py          chromadb + ollama embeddings
│   └── ingest.py                pdf/md/source -> chunks -> embeddings
├── tools/
│   ├── registry.py              tool dispatch
│   ├── binary.py                bin.* (llvm-mc, capstone, ROPgadget, r2, pwntools, ...)
│   └── code.py                  code.semgrep, code.grep
├── interface/cli.py             TUI
├── scripts/
│   ├── hexagon-launcher.sh      what `hex`/`hexagon` runs
│   └── install.sh               one-shot setup
└── docker-compose.yml           optional Open WebUI on :8765
```

## env vars

```
OLLAMA_URL          default http://127.0.0.1:11434
HEXAGON_PRIMARY     default hexagon
HEXAGON_CODE        default qwen2.5-coder:32b
HEXAGON_HEAVY       default WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-70B:latest
HEXAGON_SECOND      default qwen2.5-coder:32b
HEXAGON_BRIDGE      on/off, default off
HEXAGON_NUM_CTX     default 16384
HEXAGON_CLAUDE_CMD  default claude
```

## notes

- M3 Max 36GB runs the persona and qwen-coder 32b fine. 70B works but swaps to disk
  on M3, so it's slower. on M5 Max 128GB everything stays in unified memory.
- ollama auto-uses Metal on apple silicon. no flag needed.
- if pip hits a dead proxy, prefix installs with `NO_PROXY="*"` (macOS scutil sets
  proxies that pip picks up via system config).
- the system has anti-deletion hooks that block destructive commands. if you need
  to remove an old model, run `ollama rm <name>` yourself.

## license

components ship under their own licenses. ollama (MIT), open webui (BSD-3),
chromadb (Apache-2), rich (MIT), prompt_toolkit (BSD-3), httpx (BSD-3),
pwntools (MIT), capstone (BSD-3), pyelftools (Public Domain), ROPgadget (BSD-3),
semgrep (LGPL-2.1). models per their own licenses (qwen, llama, whiterabbitneo).
