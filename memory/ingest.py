"""Ingestion pipeline.

Reads files (PDFs, markdown, text, source code, logs), splits into chunks, and
adds them to the vector store. Skips binaries (other than PDFs we can parse).
"""
from __future__ import annotations
import sys
from pathlib import Path

from .vector_store import VectorStore

ROOT = Path(__file__).resolve().parent.parent

TEXT_EXT = {
    ".md", ".txt", ".rst", ".log", ".csv", ".json", ".yaml", ".yml",
    ".py", ".sh", ".bash", ".zsh", ".rb", ".pl", ".php",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".go", ".java", ".kt",
    ".js", ".jsx", ".ts", ".tsx", ".cs", ".asm", ".s", ".lua",
    ".html", ".css", ".sql", ".tf", ".dockerfile",
    ".rules", ".yara", ".yar", ".sigma", ".conf",
}
PDF_EXT = {".pdf"}

CHUNK_CHARS = 1400
CHUNK_OVERLAP = 200


def _read_pdf(p: Path) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        return ""
    try:
        reader = PdfReader(str(p))
        return "\n\n".join((page.extract_text() or "") for page in reader.pages)
    except Exception as e:
        print(f"  ! pdf parse failed for {p}: {e}", file=sys.stderr)
        return ""


def _read_text(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def _chunk(text: str) -> list[str]:
    text = text.strip()
    if len(text) <= CHUNK_CHARS:
        return [text] if text else []
    out: list[str] = []
    i = 0
    while i < len(text):
        j = min(len(text), i + CHUNK_CHARS)
        # Snap to nearest paragraph break for cleaner chunks.
        if j < len(text):
            cut = text.rfind("\n\n", i, j)
            if cut > i + CHUNK_CHARS // 2:
                j = cut
        out.append(text[i:j].strip())
        if j == len(text):
            break
        i = max(j - CHUNK_OVERLAP, i + 1)
    return [c for c in out if c]


def ingest_path(path: Path | str, *, store: VectorStore | None = None) -> dict:
    """Walk a file or directory, add chunks to the vector store. Returns stats."""
    store = store or VectorStore()
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(p)

    files: list[Path] = []
    if p.is_file():
        files = [p]
    else:
        for f in p.rglob("*"):
            if not f.is_file():
                continue
            if any(part.startswith(".") for part in f.parts):
                continue
            ext = f.suffix.lower()
            if ext in TEXT_EXT or ext in PDF_EXT:
                files.append(f)

    total_chunks = 0
    files_processed = 0
    for f in files:
        ext = f.suffix.lower()
        raw = _read_pdf(f) if ext in PDF_EXT else _read_text(f)
        if not raw.strip():
            continue
        chunks = _chunk(raw)
        if not chunks:
            continue
        added = store.add([(c, str(f)) for c in chunks])
        total_chunks += added
        files_processed += 1
        print(f"  + {f.name}: {added} new chunks")

    return {"files": files_processed, "chunks_added": total_chunks, "store": store.stats()}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python -m memory.ingest <path>")
        sys.exit(2)
    print(ingest_path(sys.argv[1]))
