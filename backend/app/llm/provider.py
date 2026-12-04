from __future__ import annotations

import hashlib
import json
import threading

from sqlalchemy.orm import Session

from . import store

_lock = threading.Lock()
_cached: tuple[str, object] | None = None


def _config(db: Session | None) -> dict:
    if db is not None:
        return store.load(db)
    from ..db import SessionLocal

    with SessionLocal() as s:
        return store.load(s)


def llm_status(db: Session | None = None) -> str:
    """Имя активного LLM-провайдера для /health и UI ("none" — экстрактивный ответ)."""
    return store.status(_config(db))


def get_llm(db: Session | None = None):
    """Клиент с методом chat(messages) -> {"content", "model", "usage"}; None — LLM не настроена,
    RAG-ответ строится экстрактивно. Клиент пересоздаётся, когда администратор меняет настройки."""
    global _cached
    cfg = _config(db)
    fp = hashlib.sha256(json.dumps({k: cfg[k] for k in ("provider", *store.FIELDS)}, sort_keys=True,
                                   default=str).encode()).hexdigest()
    with _lock:
        if _cached is None or _cached[0] != fp:
            _cached = (fp, store.build_client(cfg))
        return _cached[1]
