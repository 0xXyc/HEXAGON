"""Binary analysis and exploit-dev tool calls.

These give the model ground-truth output from real tools instead of letting it
hallucinate offsets, gadgets, or mitigations. Most are thin wrappers over CLI
tools that ship on macOS or via pwntools/ROPgadget/pyelftools (installed in
the venv).
"""
from __future__ import annotations
import asyncio
import shlex
import shutil
from pathlib import Path
from typing import Any


def _ok_path(p: str | None) -> Path | None:
    if not p:
        return None
    pp = Path(p).expanduser().resolve()
    return pp if pp.is_file() else None


async def _sh(cmd: str, *, timeout: float = 60.0) -> str:
    proc = await asyncio.create_subprocess_shell(
        cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return f"timeout after {timeout}s: {cmd}"
    return out.decode("utf-8", errors="replace")


async def bin_file(args: dict, hexagon: Any) -> str:
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    return await _sh(f"file {shlex.quote(str(p))}")


async def bin_strings(args: dict, hexagon: Any) -> str:
    """Extract printable strings. args: path, min_len (default 6), max_lines (default 200)."""
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    n = int(args.get("min_len", 6))
    max_lines = int(args.get("max_lines", 200))
    out = await _sh(f"strings -n {n} {shlex.quote(str(p))}")
    lines = out.splitlines()
    snip = "\n".join(lines[:max_lines])
    if len(lines) > max_lines:
        snip += f"\n[... {len(lines) - max_lines} more strings truncated]"
    return snip


async def bin_objdump(args: dict, hexagon: Any) -> str:
    """Disassemble. args: path, sym (symbol or address to focus), arch (x86-64/arm64),
    intel (true/false, default true)."""
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    intel = args.get("intel", True)
    flags = "-d -M intel" if intel else "-d"
    sym = args.get("sym")
    if sym:
        flags = f"{flags} --disassemble={shlex.quote(str(sym))}"
    arch = args.get("arch")
    if arch:
        flags = f"{flags} -m {shlex.quote(str(arch))}"
    out = await _sh(f"objdump {flags} {shlex.quote(str(p))}", timeout=90)
    # Trim head/tail for huge binaries.
    lines = out.splitlines()
    if len(lines) > 800:
        out = "\n".join(lines[:600] + [f"[... {len(lines) - 700} lines truncated ...]"] + lines[-100:])
    return out


async def bin_otool(args: dict, hexagon: Any) -> str:
    """macOS Mach-O introspection. args: path, op = headers|libs|disasm|loadcmds."""
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    op = args.get("op", "headers")
    flag = {
        "headers": "-h",
        "libs": "-L",
        "disasm": "-tV",
        "loadcmds": "-l",
        "strings": "-s __TEXT __cstring",
    }.get(op, "-h")
    return await _sh(f"otool {flag} {shlex.quote(str(p))}", timeout=60)


async def bin_nm(args: dict, hexagon: Any) -> str:
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    return await _sh(f"nm -an {shlex.quote(str(p))}")


async def bin_elf(args: dict, hexagon: Any) -> str:
    """ELF metadata via pyelftools. args: path, op = info|sections|symbols|relocs|dyn|notes."""
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return "pyelftools not installed in venv"
    op = args.get("op", "info")
    try:
        with p.open("rb") as f:
            elf = ELFFile(f)
            if op == "info":
                hdr = elf.header
                interp_sec = elf.get_section_by_name(".interp")
                interp = interp_sec.data().rstrip(b"\x00").decode() if interp_sec else "none"
                return (
                    f"class={elf.elfclass}\n"
                    f"machine={hdr.e_machine}\n"
                    f"type={hdr.e_type}\n"
                    f"entry=0x{hdr.e_entry:x}\n"
                    f"sections={elf.num_sections()}\n"
                    f"segments={elf.num_segments()}\n"
                    f"interp={interp}"
                )
            if op == "sections":
                rows = [f"{s.name:24s} {s['sh_type']:14s} 0x{s['sh_addr']:08x} 0x{s['sh_size']:06x}" for s in elf.iter_sections()]
                return "\n".join(rows[:200])
            if op == "symbols":
                from elftools.elf.sections import SymbolTableSection
                rows = []
                for s in elf.iter_sections():
                    if isinstance(s, SymbolTableSection):
                        for sym in s.iter_symbols():
                            if sym.name:
                                rows.append(f"0x{sym['st_value']:08x} {sym['st_info']['type']:10s} {sym.name}")
                return "\n".join(rows[:300])
            if op == "dyn":
                from elftools.elf.dynamic import DynamicSection
                for s in elf.iter_sections():
                    if isinstance(s, DynamicSection):
                        return "\n".join(f"{tag.entry.d_tag} {getattr(tag, 'needed', '') or hex(tag.entry.d_val)}" for tag in s.iter_tags())
                return "no DYNAMIC section"
            return f"unknown op: {op}"
    except Exception as e:
        return f"elf parse error: {e}"


async def bin_checksec(args: dict, hexagon: Any) -> str:
    """Check binary mitigations via pwntools.ELF (Linux) or otool/codesign (macOS)."""
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    # Try pwntools first - it's the most thorough.
    try:
        from pwnlib.elf import ELF
        elf = ELF(str(p), checksec=False)
        return (
            f"arch={elf.arch}  bits={elf.bits}  endian={elf.endian}\n"
            f"RELRO:    {'Full' if elf.relro == 'Full' else 'Partial' if elf.relro else 'None'}\n"
            f"Stack:    {'Canary found' if elf.canary else 'No canary'}\n"
            f"NX:       {'enabled' if elf.nx else 'disabled (RWX stack)'}\n"
            f"PIE:      {'enabled' if elf.pie else 'disabled (No PIE)'}\n"
            f"FORTIFY:  {'yes' if elf.fortify else 'no'}\n"
            f"RPATH:    {elf.rpath or 'none'}\n"
            f"RUNPATH:  {elf.runpath or 'none'}\n"
            f"sym(__stack_chk_fail): {'yes' if '__stack_chk_fail' in elf.symbols else 'no'}"
        )
    except Exception:
        pass
    # macOS Mach-O fallback.
    out = await _sh(f"otool -hv {shlex.quote(str(p))} 2>&1; codesign -dv {shlex.quote(str(p))} 2>&1")
    return out


async def bin_rop(args: dict, hexagon: Any) -> str:
    """ROPgadget search. args: path, filter (regex on gadget asm), max (default 80)."""
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    if not shutil.which("ROPgadget"):
        return "ROPgadget not installed (pip install ropgadget)"
    filt = args.get("filter") or args.get("query") or ""
    max_n = int(args.get("max", 80))
    cmd = f"ROPgadget --binary {shlex.quote(str(p))}"
    if filt:
        cmd += f" --re {shlex.quote(filt)}"
    out = await _sh(cmd, timeout=120)
    lines = out.splitlines()
    return "\n".join(lines[:max_n] + ([f"[... {len(lines) - max_n} more]"] if len(lines) > max_n else []))


async def bin_disasm(args: dict, hexagon: Any) -> str:
    """Disassemble raw hex bytes via capstone. args: bytes (hex string), arch, mode, addr."""
    raw = (args.get("bytes") or args.get("raw") or "").replace(" ", "").replace("\\x", "")
    if not raw:
        return "provide bytes (hex)"
    try:
        data = bytes.fromhex(raw)
    except ValueError as e:
        return f"hex parse error: {e}"
    try:
        import capstone as _cs
    except ImportError as e:
        return f"capstone not installed: {e}"
    # capstone >= 6 renamed CS_ARCH_ARM64 -> CS_ARCH_AARCH64. Support both.
    arch64 = getattr(_cs, "CS_ARCH_AARCH64", getattr(_cs, "CS_ARCH_ARM64", None))
    arch = args.get("arch", "x86")
    mode = args.get("mode", "64")
    arch_map = {"x86": _cs.CS_ARCH_X86, "arm64": arch64, "aarch64": arch64, "arm": _cs.CS_ARCH_ARM}
    mode_map = {"64": _cs.CS_MODE_64, "32": _cs.CS_MODE_32, "arm": _cs.CS_MODE_ARM}
    Cs = _cs.Cs
    md = Cs(arch_map.get(arch, _cs.CS_ARCH_X86), mode_map.get(mode, _cs.CS_MODE_64))
    md.detail = False
    addr = int(args.get("addr", "0x1000"), 0) if isinstance(args.get("addr"), str) else int(args.get("addr", 0x1000))
    rows = [f"0x{i.address:08x}:  {i.bytes.hex():20s}  {i.mnemonic} {i.op_str}" for i in md.disasm(data, addr)]
    return "\n".join(rows) or "no instructions decoded"


_LLVM_MC = "/opt/homebrew/opt/llvm/bin/llvm-mc"


async def bin_asm(args: dict, hexagon: Any) -> str:
    """Assemble source via llvm-mc. Multi-arch via triple. args: src,
    arch (x86_64/i386/aarch64/arm/riscv64, default x86_64),
    syntax (intel/att, default intel for x86, att otherwise),
    os (linux/darwin, default linux)."""
    src = args.get("src") or args.get("raw") or ""
    if not src:
        return "provide src"
    if not Path(_LLVM_MC).exists() and not shutil.which("llvm-mc"):
        return "llvm-mc not found. install: brew install llvm"
    mc = _LLVM_MC if Path(_LLVM_MC).exists() else "llvm-mc"
    arch = args.get("arch", "x86_64")
    os_ = args.get("os", "linux")
    syntax = args.get("syntax")
    triple = f"{arch}-pc-{os_}"
    asm_args = f"--triple={triple} --show-encoding --filetype=asm"
    if arch in ("x86_64", "i386") and (syntax or "intel") == "intel":
        asm_args += " -x86-asm-syntax=intel --output-asm-variant=1"
    proc = await asyncio.create_subprocess_shell(
        f"{mc} {asm_args}",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate(input=src.encode())
    if proc.returncode != 0:
        return f"asm error:\n{err.decode('utf-8', 'replace')}"
    text = out.decode("utf-8", "replace")
    # llvm-mc prints encodings as comments like:  # encoding: [0x48,0xc7,...]
    import re as _re
    by = []
    for m in _re.finditer(r"encoding:\s*\[([0x0-9a-fA-F,\s]+)\]", text):
        for tok in m.group(1).split(","):
            tok = tok.strip()
            if tok:
                by.append(int(tok, 0))
    if not by:
        return f"no encoding found. raw output:\n{text[:1500]}"
    b = bytes(by)
    sc = "".join("\\x" + format(x, "02x") for x in b)
    return f"bytes: {b.hex()}\nlen: {len(b)}\nshellcode: {sc}"


async def bin_r2(args: dict, hexagon: Any) -> str:
    """Run radare2 in batch mode. args: path, cmd (e.g. 'aaa; afl' or 'pdf @ main')."""
    p = _ok_path(args.get("path"))
    if not p:
        return "provide path"
    if not shutil.which("r2"):
        return "radare2 not installed"
    cmd = args.get("cmd", "aa; afl")
    return await _sh(f"r2 -q -c {shlex.quote(cmd)} {shlex.quote(str(p))}", timeout=120)


async def bin_pack(args: dict, hexagon: Any) -> str:
    """Pack/unpack ints via pwntools. args: op (p64/p32/u64/u32), value."""
    try:
        from pwnlib.util.packing import p64, p32, u64, u32
    except ImportError:
        return "pwntools not installed"
    op = args.get("op", "p64")
    val = args.get("value")
    if val is None:
        return "provide value"
    fns = {"p64": p64, "p32": p32, "u64": u64, "u32": u32}
    if op not in fns:
        return f"op must be one of {list(fns)}"
    try:
        if op.startswith("p"):
            v = int(val, 0) if isinstance(val, str) else int(val)
            b = fns[op](v)
            sc = "".join("\\x" + format(x, "02x") for x in b)
            return f"hex: {b.hex()}\nshellcode: {sc}"
        else:
            if isinstance(val, str):
                val = bytes.fromhex(val.replace(" ", "").replace("\\x", ""))
            return hex(fns[op](val))
    except Exception as e:
        return f"pack error: {e}"


BINARY_TOOLS = {
    "bin.file": bin_file,
    "bin.strings": bin_strings,
    "bin.objdump": bin_objdump,
    "bin.otool": bin_otool,
    "bin.nm": bin_nm,
    "bin.elf": bin_elf,
    "bin.checksec": bin_checksec,
    "bin.rop": bin_rop,
    "bin.disasm": bin_disasm,
    "bin.asm": bin_asm,
    "bin.r2": bin_r2,
    "bin.pack": bin_pack,
}
