from __future__ import annotations
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .config import CFG

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    title TEXT
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts REAL NOT NULL,
    role TEXT NOT NULL,         -- system | user | assistant | tool | claude
    model TEXT,
    content TEXT NOT NULL,
    metadata TEXT,
    FOREIGN KEY(session_id) REFERENCES sessions(id)
);
CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, ts);
"""


class History:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or CFG.db_path
        with self._conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def new_session(self, title: str | None = None) -> str:
        sid = uuid.uuid4().hex[:12]
        with self._conn() as c:
            c.execute(
                "INSERT INTO sessions(id, created_at, title) VALUES (?, ?, ?)",
                (sid, time.time(), title),
            )
        return sid

    def append(
        self,
        session_id: str,
        role: str,
        content: str,
        *,
        model: str | None = None,
        metadata: dict | None = None,
    ) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO messages(session_id, ts, role, model, content, metadata) VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, time.time(), role, model, content, json.dumps(metadata) if metadata else None),
            )

    def load(self, session_id: str, *, limit: int | None = None) -> list[dict]:
        q = "SELECT role, content, model, metadata FROM messages WHERE session_id = ? ORDER BY ts ASC"
        params: tuple = (session_id,)
        if limit:
            q += " LIMIT ?"
            params = (session_id, limit)
        with self._conn() as c:
            return [dict(row) for row in c.execute(q, params).fetchall()]

    def list_sessions(self, limit: int = 30) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT id, created_at, title FROM sessions ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
