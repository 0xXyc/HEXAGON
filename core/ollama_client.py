from __future__ import annotations
import json
from typing import AsyncIterator, Iterable
import httpx
from .config import CFG


class OllamaClient:
    """Thin async client over the Ollama HTTP API.

    Uses /api/chat for instruction-tuned chat models and /api/embeddings for vectors.
    """

    def __init__(self, base_url: str | None = None, timeout: float | None = None) -> None:
        self._base = (base_url or CFG.ollama_url).rstrip("/")
        self._timeout = timeout or CFG.request_timeout
        # Localhost must bypass any system HTTP proxy. Disable transport-level proxy.
        self._transport_kwargs = {"trust_env": False}

    async def chat_stream(
        self,
        model: str,
        messages: list[dict],
        *,
        options: dict | None = None,
    ) -> AsyncIterator[str]:
        payload = {
            "model": model,
            "messages": messages,
            "stream": True,
            "options": {"num_ctx": CFG.num_ctx, **(options or {})},
        }
        async with httpx.AsyncClient(timeout=self._timeout, trust_env=False) as client:
            async with client.stream("POST", f"{self._base}/api/chat", json=payload) as r:
                r.raise_for_status()
                async for line in r.aiter_lines():
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    msg = obj.get("message") or {}
                    chunk = msg.get("content")
                    if chunk:
                        yield chunk
                    if obj.get("done"):
                        return

    async def chat(self, model: str, messages: list[dict], *, options: dict | None = None) -> str:
        out: list[str] = []
        async for chunk in self.chat_stream(model, messages, options=options):
            out.append(chunk)
        return "".join(out)

    async def embed(self, text: str | Iterable[str], *, model: str | None = None) -> list[list[float]]:
        if isinstance(text, str):
            inputs = [text]
        else:
            inputs = list(text)
        async with httpx.AsyncClient(timeout=self._timeout, trust_env=False) as client:
            r = await client.post(
                f"{self._base}/api/embed",
                json={"model": model or CFG.embed_model, "input": inputs},
            )
            r.raise_for_status()
            return r.json().get("embeddings", [])

    async def list_models(self) -> list[str]:
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            r = await client.get(f"{self._base}/api/tags")
            r.raise_for_status()
            return [m["name"] for m in r.json().get("models", [])]

    async def ping(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
                r = await client.get(f"{self._base}/api/version")
                return r.status_code == 200
        except Exception:
            return False
