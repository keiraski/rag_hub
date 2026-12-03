"""Провайдеры эмбеддингов: GigaChat (облако) и hash (локальный, офлайн, детерминированный)."""
from __future__ import annotations

import hashlib
import math
from functools import lru_cache

from ..config import get_settings
from ..retrieval.text import tokenize


class Embedder:
    model_name: str = "base"

    def embed(self, texts: list[str]) -> list[list[float]]:
        raise NotImplementedError


class HashEmbedder(Embedder):
    """Feature hashing по словам (со стеммингом) и символьным триграммам. Не семантика уровня
    нейросети, но позволяет демо и тестам работать без сети и без GPU."""

    def __init__(self, dim: int = 512):
        self.dim = dim
        self.model_name = f"hash-{dim}"

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        feats: list[tuple[str, float]] = []
        for tok in tokenize(text):
            feats.append(("w:" + tok, 1.0))
            padded = f"#{tok}#"
            feats += [("c:" + padded[i:i + 3], 0.3) for i in range(len(padded) - 2)]
        for f, w in feats:
            h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "little")
            v[h % self.dim] += w if (h >> 63) & 1 else -w
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]


class GigaChatEmbedder(Embedder):
    batch = 16

    def __init__(self):
        from .gigachat import get_client

        s = get_settings()
        self.client = get_client(s)
        self.model_name = f"gigachat:{s.gigachat_embeddings_model}"

    def embed(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), self.batch):
            out.extend(self.client.embeddings(texts[i:i + self.batch]))
        return out


@lru_cache
def get_embedder() -> Embedder:
    s = get_settings()
    if s.embeddings_provider == "gigachat" and s.gigachat_auth_key:
        return GigaChatEmbedder()
    return HashEmbedder(s.hash_embedding_dim)
