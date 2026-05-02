"""Tools the model can request via ```tool fenced blocks.

The orchestrator parses the block, dispatches to a coroutine here, and feeds
the result back into the next turn. All tools accept (args: dict, hexagon)
where `hexagon` is the running app (for memory / bridge access).
"""
from __future__ import annotations
import asyncio
import base64
import binascii
import ipaddress
import json
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any, Awaitable, Callable

ToolFn = Callable[[dict, Any], Awaitable[str]]


# ---------- shell ----------

DENY_RE = re.compile(
    r"\b(rm\s+-rf|sudo\b|shutdown\b|halt\b|mkfs\b|dd\s+if=|:\(\)\{)",
    re.IGNORECASE,
)


async def shell_run(args: dict, hexagon: Any) -> str:
    cmd = args.get("cmd") or args.get("raw") or ""
    if not cmd:
        return "no cmd provided"
    if DENY_RE.search(cmd):
        return f"refused: command matched local-safety deny pattern. raw={cmd!r}"
    timeout = float(args.get("timeout", 60))
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return f"$ {cmd}\n[exit {proc.returncode}]\n{out.decode('utf-8', 'replace')[:8000]}"
    except asyncio.TimeoutError:
        return f"timeout after {timeout}s"
    except Exception as e:
        return f"shell error: {e}"


# ---------- nmap ----------

async def nmap_parse(args: dict, hexagon: Any) -> str:
    """Parse nmap -oX (XML) or -oG (grepable) output into compact JSON.

    args: { "path": "/path/to/scan.xml" }  or  { "raw": "<xml>...</xml>" }
    """
    raw = args.get("raw")
    if not raw and args.get("path"):
        try:
            raw = Path(args["path"]).read_text()
        except Exception as e:
            return f"read error: {e}"
    if not raw:
        return "provide path or raw"

    if raw.lstrip().startswith("<"):
        try:
            import xml.etree.ElementTree as ET
            root = ET.fromstring(raw)
        except ET.ParseError as e:
            return f"xml parse error: {e}"
        hosts = []
        for h in root.findall("host"):
            addr_el = h.find("address")
            ip = addr_el.get("addr") if addr_el is not None else "?"
            ports = []
            for p in h.findall(".//port"):
                state = p.find("state")
                svc = p.find("service")
                if state is not None and state.get("state") == "open":
                    ports.append({
                        "port": int(p.get("portid", "0")),
                        "proto": p.get("protocol"),
                        "svc": (svc.get("name") if svc is not None else None),
                        "product": (svc.get("product") if svc is not None else None),
                        "version": (svc.get("version") if svc is not None else None),
                    })
            if ports:
                hosts.append({"ip": ip, "open": ports})
        return json.dumps({"hosts": hosts}, indent=2)

    # Grepable fallback.
    hosts: dict[str, list[dict]] = {}
    for line in raw.splitlines():
        if "Ports:" not in line:
            continue
        try:
            ip = line.split()[1]
            ports_part = line.split("Ports:", 1)[1].strip()
            for entry in ports_part.split(","):
                f = entry.strip().split("/")
                if len(f) >= 5 and f[1] == "open":
                    hosts.setdefault(ip, []).append({
                        "port": int(f[0]),
                        "proto": f[2],
                        "svc": f[4] if len(f) > 4 else None,
                    })
        except (IndexError, ValueError):
            continue
    return json.dumps({"hosts": [{"ip": ip, "open": p} for ip, p in hosts.items()]}, indent=2)


# ---------- hash ----------

HASH_PATTERNS = [
    (r"^[a-f0-9]{32}$", ["MD5", "NTLM", "MD4"]),
    (r"^[a-f0-9]{40}$", ["SHA1"]),
    (r"^[a-f0-9]{56}$", ["SHA224"]),
    (r"^[a-f0-9]{64}$", ["SHA256", "SHA3-256"]),
    (r"^[a-f0-9]{96}$", ["SHA384"]),
    (r"^[a-f0-9]{128}$", ["SHA512", "SHA3-512", "Whirlpool"]),
    (r"^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$", ["bcrypt"]),
    (r"^\$argon2(id|i|d)\$", ["Argon2"]),
    (r"^\$1\$", ["MD5-crypt"]),
    (r"^\$5\$", ["SHA256-crypt"]),
    (r"^\$6\$", ["SHA512-crypt"]),
    (r"^\$y\$", ["yescrypt"]),
    (r"^[A-Za-z0-9./]{13}$", ["DES (crypt)"]),
    (r"^[A-Za-z0-9+/]{86}==$", ["bcrypt (raw)"]),
    (r"^[A-Z2-7]{32}$", ["base32-encoded blob"]),
    (r"^aad3b435b51404eeaad3b435b51404ee:[a-f0-9]{32}$", ["LM:NTLM (empty LM)"]),
    (r"^[a-f0-9]{32}:[a-f0-9]{32}$", ["LM:NTLM"]),
]


async def hash_identify(args: dict, hexagon: Any) -> str:
    h = (args.get("hash") or args.get("raw") or "").strip()
    if not h:
        return "provide hash"
    candidates: list[str] = []
    for pat, names in HASH_PATTERNS:
        if re.match(pat, h, re.IGNORECASE):
            candidates.extend(names)
    if not candidates:
        return f"no match. length={len(h)}"
    return json.dumps({"hash": h, "candidates": candidates}, indent=2)


# ---------- codec ----------

async def codec(args: dict, hexagon: Any) -> str:
    op = (args.get("op") or "").lower()
    val = args.get("value", "")
    if not val and "raw" in args:
        val = args["raw"]
    try:
        if op == "b64encode":
            return base64.b64encode(val.encode()).decode()
        if op == "b64decode":
            return base64.b64decode(val + "=" * (-len(val) % 4)).decode("utf-8", "replace")
        if op == "hexencode":
            return val.encode().hex()
        if op == "hexdecode":
            return bytes.fromhex(val.replace(" ", "")).decode("utf-8", "replace")
        if op == "urlencode":
            from urllib.parse import quote
            return quote(val, safe="")
        if op == "urldecode":
            from urllib.parse import unquote
            return unquote(val)
        if op == "utf16le":
            return val.encode("utf-16-le").hex()
        return f"unknown op {op!r}. supported: b64encode b64decode hexencode hexdecode urlencode urldecode utf16le"
    except (binascii.Error, UnicodeDecodeError, ValueError) as e:
        return f"codec error: {e}"


# ---------- net.cidr ----------

async def net_cidr(args: dict, hexagon: Any) -> str:
    op = args.get("op", "info")
    cidr = args.get("cidr") or args.get("raw")
    if not cidr:
        return "provide cidr"
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        return f"invalid cidr: {e}"
    if op == "info":
        return json.dumps({
            "network": str(net.network_address),
            "broadcast": str(net.broadcast_address) if net.version == 4 else None,
            "netmask": str(net.netmask),
            "prefixlen": net.prefixlen,
            "num_addresses": net.num_addresses,
        }, indent=2)
    if op == "expand":
        max_n = int(args.get("max", 256))
        return "\n".join(str(h) for h in list(net.hosts())[:max_n])
    return f"unknown op: {op}"


# ---------- mem.search / mem.write ----------

async def mem_search(args: dict, hexagon: Any) -> str:
    q = args.get("query") or args.get("raw") or ""
    if not q:
        return "provide query"
    hits = hexagon.vector.search(q, k=int(args.get("k", 6)))
    if not hits:
        return "no hits"
    return "\n\n".join(f"[{h.score:.2f}] {h.source}\n{h.text[:1200]}" for h in hits)


async def mem_write(args: dict, hexagon: Any) -> str:
    text = args.get("text") or args.get("raw") or ""
    if not text:
        return "provide text"
    rid = hexagon.vector.write_note(text, source=args.get("source", "operator-note"))
    return f"saved id={rid}"


# ---------- claude.ask ----------

async def claude_ask(args: dict, hexagon: Any) -> str:
    q = args.get("question") or args.get("raw") or ""
    if not q:
        return "provide question"
    if not hexagon.bridge.available:
        return "claude bridge unavailable"
    if not getattr(hexagon, "bridge_on", False):
        return ("claude bridge is OFF (free mode). user must enable with /bridge on. "
                "fall back to local reasoning or call mem.search instead.")
    return await hexagon.bridge.ask_blocking(q)


from .binary import BINARY_TOOLS
from .code import CODE_TOOLS

TOOLS: dict[str, ToolFn] = {
    "shell.run": shell_run,
    "nmap.parse": nmap_parse,
    "hash.identify": hash_identify,
    "codec": codec,
    "net.cidr": net_cidr,
    "mem.search": mem_search,
    "mem.write": mem_write,
    "claude.ask": claude_ask,
    **BINARY_TOOLS,
    **CODE_TOOLS,
}


async def run_tool(name: str, args: dict, *, hexagon: Any) -> str:
    fn = TOOLS.get(name)
    if not fn:
        return f"unknown tool: {name}. available: {', '.join(sorted(TOOLS))}"
    return await fn(args or {}, hexagon)
