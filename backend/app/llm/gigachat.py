"""Клиент GigaChat API: OAuth-токен (30 мин, с кешем), chat/completions, embeddings."""
from __future__ import annotations

import logging
import os
import threading
import time
import uuid

import httpx

from ..config import Settings


log = logging.getLogger("raghub.gigachat")


class GigaChatError(RuntimeError):
    pass


class GigaChatClient:
    def __init__(self, settings: Settings):
        if not settings.gigachat_auth_key:
            raise GigaChatError("GIGACHAT_AUTH_KEY не задан")
        self.s = settings
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = threading.Lock()
        verify: bool | str = settings.gigachat_verify_ssl
        if settings.gigachat_ca_bundle:
            if os.path.isfile(settings.gigachat_ca_bundle):
                verify = settings.gigachat_ca_bundle
            else:
                log.warning("GIGACHAT_CA_BUNDLE=%s не найден — используется GIGACHAT_VERIFY_SSL=%s",
                            settings.gigachat_ca_bundle, settings.gigachat_verify_ssl)
        self._http = httpx.Client(timeout=settings.gigachat_timeout, verify=verify)

    def _get_token(self, force: bool = False) -> str:
        try:
            return self._get_token_raw(force)
        except GigaChatError:
            raise
        except (httpx.HTTPError, KeyError, ValueError) as exc:  # сеть, TLS, таймаут, неожиданный ответ
            raise GigaChatError(f"OAuth GigaChat недоступен: {type(exc).__name__}: {exc}") from exc

    def _get_token_raw(self, force: bool = False) -> str:
        with self._lock:
            if not force and self._token and time.time() < self._expires_at - 60:
                return self._token
            r = self._http.post(
                self.s.gigachat_auth_url,
                headers={
                    "Authorization": f"Basic {self.s.gigachat_auth_key}",
                    "RqUID": str(uuid.uuid4()),
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                data={"scope": self.s.gigachat_scope},
            )
            if r.status_code != 200:
                raise GigaChatError(f"OAuth GigaChat: HTTP {r.status_code} {r.text[:200]}")
            data = r.json()
            self._token = data["access_token"]
            # expires_at приходит в миллисекундах epoch
            self._expires_at = float(data.get("expires_at", 0)) / 1000 or time.time() + 1500
            return self._token

    def _post(self, path: str, payload: dict) -> dict:
        try:
            return self._post_raw(path, payload)
        except GigaChatError:
            raise
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise GigaChatError(f"GigaChat {path} недоступен: {type(exc).__name__}: {exc}") from exc

    def _post_raw(self, path: str, payload: dict) -> dict:
        for attempt in (0, 1):
            token = self._get_token(force=attempt == 1)
            r = self._http.post(
                f"{self.s.gigachat_api_url}{path}",
                json=payload,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
            if r.status_code == 401 and attempt == 0:
                continue
            if r.status_code != 200:
                raise GigaChatError(f"GigaChat {path}: HTTP {r.status_code} {r.text[:300]}")
            return r.json()
        raise GigaChatError("GigaChat: не удалось авторизоваться")

    def chat(self, messages: list[dict], temperature: float = 0.1, max_tokens: int = 1024) -> dict:
        data = self._post("/chat/completions", {
            "model": self.s.gigachat_model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        })
        try:
            choice = data["choices"][0]
        except (KeyError, IndexError, TypeError) as exc:
            raise GigaChatError(f"GigaChat: неожиданный ответ chat/completions: {str(data)[:200]}") from exc
        return {
            "content": choice["message"]["content"],
            "finish_reason": choice.get("finish_reason"),
            "model": data.get("model", self.s.gigachat_model),
            "usage": data.get("usage", {}),
        }

    def embeddings(self, texts: list[str]) -> list[list[float]]:
        data = self._post("/embeddings", {"model": self.s.gigachat_embeddings_model, "input": texts})
        items = sorted(data["data"], key=lambda d: d.get("index", 0))
        return [d["embedding"] for d in items]


_client: GigaChatClient | None = None


def get_client(settings: Settings) -> GigaChatClient:
    global _client
    if _client is None:
        _client = GigaChatClient(settings)
    return _client
