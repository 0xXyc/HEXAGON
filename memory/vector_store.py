from __future__ import annotations
import asyncio
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import chromadb
from chromadb.api.types import EmbeddingFunction, Embeddings

from core.config import CFG
from core.ollama_client import OllamaClient


class OllamaEmbeddings(EmbeddingFunction):
    """Bridge Chroma's expected sync EmbeddingFunction to our async Ollama client."""

    def __init__(self, model: str | None = None) -> None:
        self.model = model or CFG.embed_model
        self._client = OllamaClient()

    def __call__(self, input: Sequence[str]) -> Embeddings:
        async def _run() -> list[list[float]]:
            return await self._client.embed(list(input), model=self.model)

        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # Nested loop: spawn a thread-isolated runner.
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                    return ex.submit(asyncio.run, _run()).result()
        except RuntimeError:
            pass
        return asyncio.run(_run())


@dataclass
class Hit:
    text: str
    source: str
    score: float


class VectorStore:
    """Persistent vector memory backed by Chroma + Ollama embeddings."""

    def __init__(self, collection: str = "hexagon_memory") -> None:
        self.client = chromadb.PersistentClient(path=str(CFG.chroma_path))
        self.collection = self.client.get_or_create_collection(
            name=collection,
            embedding_function=OllamaEmbeddings(),
            metadata={"hnsw:space": "cosine"},
        )

    @staticmethod
    def _id(text: str, source: str) -> str:
        return hashlib.sha1((source + "::" + text).encode("utf-8")).hexdigest()[:24]

    def add(self, chunks: list[tuple[str, str]]) -> int:
        """chunks = [(text, source), ...]; returns count actually added."""
        if not chunks:
            return 0
        ids = [self._id(t, s) for t, s in chunks]
        # Skip duplicates already in the collection.
        existing = set(self.collection.get(ids=ids).get("ids", []))
        new = [(i, t, s) for i, (t, s) in zip(ids, chunks) if i not in existing]
        if not new:
            return 0
        self.collection.add(
            ids=[i for i, _, _ in new],
            documents=[t for _, t, _ in new],
            metadatas=[{"source": s} for _, _, s in new],
        )
        return len(new)

    def search(self, query: str, *, k: int = 6) -> list[Hit]:
        if not query.strip():
            return []
        res = self.collection.query(query_texts=[query], n_results=k)
        out: list[Hit] = []
        docs = (res.get("documents") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]
        for doc, meta, dist in zip(docs, metas, dists):
            out.append(Hit(text=doc, source=(meta or {}).get("source", "?"), score=1.0 - float(dist)))
        return out

    def write_note(self, text: str, source: str = "operator-note") -> str:
        """Append a free-form fact/note to long-term memory."""
        self.add([(text, source)])
        return self._id(text, source)

    def stats(self) -> dict:
        return {"count": self.collection.count()}
