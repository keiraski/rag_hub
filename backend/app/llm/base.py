"""Общий тип ошибки LLM-провайдеров: сбой превращается в ответ из фрагментов, а не в 500."""
from __future__ import annotations


class LLMError(RuntimeError):
    pass
