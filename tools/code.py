"""Source code analysis tools."""
from __future__ import annotations
import asyncio
import json
import shlex
import shutil
from pathlib import Path
from typing import Any


async def code_semgrep(args: dict, hexagon: Any) -> str:
    """Run semgrep on a path. args: path, config (default 'auto'), max (default 60).

    Examples:
      {"path": "src/", "config": "p/security-audit"}
      {"path": "src/login.py", "config": "auto"}
    """
    target = args.get("path") or args.get("raw")
    if not target:
        return "provide path"
    p = Path(target).expanduser().resolve()
    if not p.exists():
        return f"path does not exist: {p}"
    if not shutil.which("semgrep"):
        return "semgrep not installed"
    config = args.get("config", "auto")
    max_n = int(args.get("max", 60))
    cmd = (
        f"semgrep --config {shlex.quote(config)} --json --quiet --metrics=off "
        f"--timeout 60 {shlex.quote(str(p))}"
    )
    proc = await asyncio.create_subprocess_shell(
        cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=180)
    except asyncio.TimeoutError:
        proc.kill()
        return "semgrep timeout (180s)"
    try:
        data = json.loads(out.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return f"semgrep failed:\n{err.decode('utf-8', errors='replace')[:2000]}"
    findings = data.get("results", [])
    if not findings:
        return "no findings"
    rows = []
    for f in findings[:max_n]:
        sev = f.get("extra", {}).get("severity", "?")
        rule = f.get("check_id", "?")
        path = f.get("path", "?")
        line = f.get("start", {}).get("line", "?")
        msg = (f.get("extra", {}).get("message") or "").splitlines()[0][:200]
        rows.append(f"[{sev}] {path}:{line}  {rule}\n  {msg}")
    extra = f"\n\n[{len(findings) - max_n} more findings truncated]" if len(findings) > max_n else ""
    return "\n\n".join(rows) + extra


async def code_grep(args: dict, hexagon: Any) -> str:
    """ripgrep-equivalent recursive search. args: pattern, path (default cwd), max (default 80).
    Falls back to grep -r if rg is missing."""
    pat = args.get("pattern") or args.get("raw")
    if not pat:
        return "provide pattern"
    path = args.get("path", ".")
    max_n = int(args.get("max", 80))
    tool = "rg --no-heading -n" if shutil.which("rg") else "grep -rn"
    cmd = f"{tool} {shlex.quote(pat)} {shlex.quote(path)}"
    proc = await asyncio.create_subprocess_shell(
        cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    out, _ = await proc.communicate()
    lines = out.decode("utf-8", errors="replace").splitlines()
    return "\n".join(lines[:max_n] + ([f"[... {len(lines) - max_n} more matches]"] if len(lines) > max_n else []))


CODE_TOOLS = {
    "code.semgrep": code_semgrep,
    "code.grep": code_grep,
}
