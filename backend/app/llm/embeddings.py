"""Эмбеддинги — гибридный профиль: GigaChat Embeddings API (основной), multilingual-e5-small на CPU
(локальный резерв, работает без интернета после первой загрузки модели) и hash (только тесты/разработка).

Мягкая деградация: если провайдер недоступен, индексация идёт без векторов, а поиск переключается
в режим bm25_graph_fallback (HTTP 200, без падения)."""
from __future__ import annotations

import hashlib
import logging
import math
import threading
from functools import lru_cache

from ..config import get_settings
from ..retrieval.text import tokenize

log = logging.getLogger("raghub.embeddings")


class EmbeddingUnavailable(RuntimeError):
    pass


class Embedder:
    model_name: str = "base"

    def embed(self, texts: list[str], kind: str = "passage") -> list[list[float]]:
        raise NotImplementedError


class HashEmbedder(Embedder):
    """Feature hashing по леммам и символьным триграммам — детерминированно и офлайн (для тестов)."""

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

    def embed(self, texts: list[str], kind: str = "passage") -> list[list[float]]:
        return [self._vec(t) for t in texts]


class GigaChatEmbedder(Embedder):
    batch = 16

    def __init__(self):
        from .gigachat import get_client

        s = get_settings()
        self.client = get_client(s)
        self.model_name = f"gigachat:{s.gigachat_embeddings_model}"

    def embed(self, texts: list[str], kind: str = "passage") -> list[list[float]]:
        out: list[list[float]] = []
        try:
            for i in range(0, len(texts), self.batch):
                out.extend(self.client.embeddings(texts[i:i + self.batch]))
        except Exception as exc:  # сеть/ключ/квота
            raise EmbeddingUnavailable(f"GigaChat Embeddings недоступен: {exc}") from exc
        return out


class LocalE5Embedder(Embedder):
    """intfloat/multilingual-e5-small (ONNX, квантованная, ~120 МБ) на CPU: onnxruntime + tokenizers.
    Модель скачивается один раз в MODELS_DIR; префиксы «query: » / «passage: » — по рецепту E5."""

    batch = 16
    max_len = 512

    def __init__(self):
        s = get_settings()
        self.model_name = f"local:{s.local_embedding_model}"
        try:
            import numpy as np
            import onnxruntime as ort
            from huggingface_hub import hf_hub_download
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise EmbeddingUnavailable(f"локальная модель недоступна: {exc}") from exc
        try:
            model_path = hf_hub_download(s.local_embedding_onnx_repo, "onnx/model_quantized.onnx",
                                         cache_dir=s.models_dir)
            tok_path = hf_hub_download(s.local_embedding_onnx_repo, "tokenizer.json", cache_dir=s.models_dir)
        except Exception as exc:  # офлайн и модель ещё не скачана
            raise EmbeddingUnavailable(f"не удалось загрузить {s.local_embedding_onnx_repo}: {exc}") from exc
        self.np = np
        self.tokenizer = Tokenizer.from_file(tok_path)
        self.tokenizer.enable_truncation(self.max_len)
        self.tokenizer.enable_padding(pad_id=1, pad_token="<pad>")
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 2
        self.session = ort.InferenceSession(model_path, opts, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.session.get_inputs()}

    def embed(self, texts: list[str], kind: str = "passage") -> list[list[float]]:
        np = self.np
        prefix = "query: " if kind == "query" else "passage: "
        out: list[list[float]] = []
        for i in range(0, len(texts), self.batch):
            enc = self.tokenizer.encode_batch([prefix + t for t in texts[i:i + self.batch]])
            ids = np.array([e.ids for e in enc], dtype=np.int64)
            mask = np.array([e.attention_mask for e in enc], dtype=np.int64)
            feed = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self.inputs:
                feed["token_type_ids"] = np.zeros_like(ids)
            hidden = self.session.run(None, feed)[0]  # (batch, seq, dim)
            m = mask[..., None].astype(np.float32)
            pooled = (hidden * m).sum(axis=1) / np.clip(m.sum(axis=1), 1e-9, None)
            pooled /= np.clip(np.linalg.norm(pooled, axis=1, keepdims=True), 1e-12, None)
            out.extend(pooled.astype(float).tolist())
        return out


_lock = threading.Lock()
_local: LocalE5Embedder | None = None
_local_error: str | None = None


def local_embedder(load: bool = True) -> LocalE5Embedder | None:
    global _local, _local_error
    if _local is not None or not load:
        return _local
    with _lock:
        if _local is None and _local_error is None:
            try:
                _local = LocalE5Embedder()
                log.info("локальная модель эмбеддингов загружена: %s", _local.model_name)
            except EmbeddingUnavailable as exc:
                _local_error = str(exc)
                log.warning("%s", exc)
    return _local


@lru_cache
def _gigachat() -> GigaChatEmbedder:
    return GigaChatEmbedder()


def get_embedder() -> Embedder | None:
    """Активный профиль. None — векторный канал недоступен (поиск в режиме bm25_graph_fallback)."""
    s = get_settings()
    if s.embeddings_provider == "gigachat" and s.gigachat_auth_key:
        return _gigachat()
    if s.embeddings_provider in ("local", "gigachat"):
        return local_embedder()
    return _hash()


@lru_cache
def _hash() -> HashEmbedder:
    return HashEmbedder(get_settings().hash_embedding_dim)


def embedder_for_model(model: str) -> Embedder | None:
    """Эмбеддер, совместимый с векторами, уже лежащими в индексе (запрос и фрагменты — одной моделью)."""
    s = get_settings()
    if model.startswith("gigachat:") and s.gigachat_auth_key:
        return _gigachat()
    if model.startswith("local:"):
        return local_embedder()
    if model.startswith("hash-"):
        return _hash()
    return None


def embed_passages(texts: list[str]) -> tuple[list[list[float]] | None, str | None, str | None]:
    """Векторизация при индексации с фолбэком: основной профиль → локальная модель → без векторов."""
    primary = get_embedder()
    errors = []
    for emb in [primary, local_embedder() if get_settings().embeddings_provider == "gigachat" else None]:
        if emb is None:
            continue
        try:
            return emb.embed(texts, "passage"), emb.model_name, None
        except EmbeddingUnavailable as exc:
            errors.append(str(exc))
    return None, None, "; ".join(errors) or _local_error or "эмбеддинги отключены"


def status() -> dict:
    s = get_settings()
    e = get_embedder() if s.embeddings_provider != "local" or _local is not None else None
    return {"provider": s.embeddings_provider, "active": e.model_name if e else None,
            "local_loaded": _local is not None, "local_error": _local_error}
