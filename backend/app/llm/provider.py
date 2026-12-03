from __future__ import annotations

from ..config import get_settings


def llm_status() -> str:
    """Имя активного LLM-провайдера для /health и UI ("none" — экстрактивный ответ)."""
    s = get_settings()
    if s.llm_provider == "gigachat" and s.gigachat_auth_key:
        return "gigachat"
    if s.llm_provider == "anthropic" and s.anthropic_api_key:
        return f"anthropic:{s.anthropic_model}"
    return "none"


def get_llm():
    """Клиент с методом chat(messages) -> {"content", "model", "usage"}; None — LLM не настроена,
    RAG-ответ строится экстрактивно."""
    s = get_settings()
    if s.llm_provider == "gigachat" and s.gigachat_auth_key:
        from .gigachat import get_client

        return get_client(s)
    if s.llm_provider == "anthropic" and s.anthropic_api_key:
        from .anthropic_llm import get_client

        return get_client(s)
    return None
