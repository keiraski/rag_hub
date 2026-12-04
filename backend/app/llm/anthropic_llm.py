"""Claude (Anthropic Messages API) как облачная LLM для демо-ответа.

В модель уходит только то, что уже прошло DLP: замаскированный вопрос и замаскированные фрагменты.
Интерфейс chat(messages) -> {"content", "model", "usage"}.
"""
from __future__ import annotations

import logging

import anthropic

from ..config import Settings
from .base import LLMError

log = logging.getLogger("raghub.anthropic")


class AnthropicLLMError(LLMError):
    pass


def _detail(exc: anthropic.APIStatusError) -> str:
    """Текст ошибки от API (без ключа и тела запроса)."""
    body = exc.body if isinstance(exc.body, dict) else {}
    err = body.get("error") if isinstance(body.get("error"), dict) else {}
    return str(err.get("message") or exc.message)[:300]


class AnthropicClient:
    def __init__(self, settings: Settings):
        if not settings.anthropic_api_key:
            raise AnthropicLLMError("ANTHROPIC_API_KEY не задан")
        self.s = settings
        self.client = anthropic.Anthropic(api_key=settings.anthropic_api_key, timeout=settings.anthropic_timeout,
                                          max_retries=2)

    def chat(self, messages: list[dict], **_: object) -> dict:
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        turns = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]
        kwargs: dict = {
            "model": self.s.anthropic_model,
            "max_tokens": self.s.anthropic_max_tokens,
            "system": system,
            "messages": turns,
            "output_config": {"effort": self.s.anthropic_effort},
        }
        try:
            if self.s.anthropic_fallbacks:
                # при отказе по политике безопасности API само повторит запрос на резервной модели
                r = self.client.beta.messages.create(betas=["server-side-fallback-2026-07-01"],
                                                     fallbacks="default", **kwargs)
            else:
                r = self.client.messages.create(**kwargs)
        except anthropic.AuthenticationError as exc:
            raise AnthropicLLMError("Anthropic: неверный ANTHROPIC_API_KEY") from exc
        except anthropic.PermissionDeniedError as exc:
            # 403: организации/воркспейсу запрещён запрос (регион, верификация, настройки воркспейса) —
            # точную причину пишет API, её и показываем
            raise AnthropicLLMError(f"Anthropic 403 (запрос запрещён для этого ключа): {_detail(exc)}") from exc
        except anthropic.NotFoundError as exc:
            raise AnthropicLLMError(f"Anthropic: модель {self.s.anthropic_model} не найдена или недоступна "
                                    f"организации: {_detail(exc)}") from exc
        except anthropic.RateLimitError as exc:
            raise AnthropicLLMError("Anthropic: превышен лимит запросов (429)") from exc
        except anthropic.APIStatusError as exc:
            raise AnthropicLLMError(f"Anthropic: HTTP {exc.status_code} {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise AnthropicLLMError(f"Anthropic недоступен: {exc}") from exc

        if r.stop_reason == "refusal":
            category = getattr(getattr(r, "stop_details", None), "category", None)
            raise AnthropicLLMError(f"Claude отклонил запрос (refusal, категория {category})")
        text = "".join(b.text for b in r.content if b.type == "text").strip()
        if not text:
            raise AnthropicLLMError(f"Claude вернул пустой ответ (stop_reason={r.stop_reason})")
        usage = {"prompt_tokens": r.usage.input_tokens, "completion_tokens": r.usage.output_tokens,
                 "total_tokens": r.usage.input_tokens + r.usage.output_tokens}
        return {"content": text, "finish_reason": r.stop_reason, "model": r.model, "usage": usage}


_client: AnthropicClient | None = None


def get_client(settings: Settings) -> AnthropicClient:
    global _client
    if _client is None:
        _client = AnthropicClient(settings)
    return _client
