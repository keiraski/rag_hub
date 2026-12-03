from __future__ import annotations

from ..config import get_settings
from .gigachat import GigaChatClient, get_client


def get_llm() -> GigaChatClient | None:
    """None → LLM не настроена, RAG-ответ строится экстрактивно."""
    s = get_settings()
    if s.llm_provider == "gigachat" and s.gigachat_auth_key:
        return get_client(s)
    return None
