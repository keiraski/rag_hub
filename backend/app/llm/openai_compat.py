"""OpenAI-совместимый Chat Completions API (OpenAI, DeepSeek, OpenRouter, YandexGPT, vLLM…) и GigaChat.

GigaChat говорит тем же форматом /chat/completions, но токен доступа получает по OAuth из ключа авторизации
(живёт 30 минут) и работает на сертификате НУЦ Минцифры — он встраивается в образ API при сборке.
В модель уходит только то, что уже прошло DLP. Интерфейс chat(messages) -> {"content", "model", "usage"}.
"""
from __future__ import annotations

import os
import ssl
import threading
import time
import uuid
from pathlib import Path
from typing import Callable

import certifi
import httpx

from .base import LLMError

# корневой сертификат Минцифры (скачивается при сборке образа; без него — проверка обычным набором CA)
RU_CA = os.environ.get("GIGACHAT_CA_BUNDLE") or str(Path(__file__).resolve().parents[2] / "certs"
                                                     / "russian_trusted_root_ca.pem")
GIGACHAT_AUTH_URL = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
GIGACHAT_API_URL = "https://gigachat.devices.sberbank.ru/api/v1"
# транспорт httpx по умолчанию (тесты подменяют его, чтобы не ходить в сеть)
DEFAULT_TRANSPORT: httpx.BaseTransport | None = None


def _error_text(r: httpx.Response) -> str:
    try:
        body = r.json()
    except ValueError:
        return r.text[:200]
    err = body.get("error") if isinstance(body, dict) else None
    if isinstance(err, dict):
        return str(err.get("message") or err)[:300]
    return str((body or {}).get("message") or err or body)[:300] if isinstance(body, dict) else str(body)[:300]


def _http(timeout: float, verify: bool | ssl.SSLContext, transport: httpx.BaseTransport | None) -> httpx.Client:
    """Повтор только при ошибке соединения (в т.ч. разовый сбой DNS) — запрос к модели не дублируется."""
    transport = transport or DEFAULT_TRANSPORT or httpx.HTTPTransport(retries=2, verify=verify)
    return httpx.Client(timeout=timeout, transport=transport)


def tls_verify(verify_ssl: bool) -> bool | ssl.SSLContext:
    if not verify_ssl:
        return False
    if os.path.isfile(RU_CA):
        ctx = ssl.create_default_context(cafile=certifi.where())
        ctx.load_verify_locations(RU_CA)
        return ctx
    return True


class OpenAICompatClient:
    def __init__(self, base_url: str, model: str, api_key: str = "", label: str = "OpenAI-совместимый API",
                 timeout: float = 120.0, verify: bool | ssl.SSLContext = True, max_tokens: int = 2048,
                 auth: Callable[[bool], str] | None = None, transport: httpx.BaseTransport | None = None):
        if not base_url:
            raise LLMError(f"{label}: не задан адрес API (base_url)")
        if not model:
            raise LLMError(f"{label}: не задана модель")
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.model, self.api_key, self.label, self.max_tokens = model, api_key, label, max_tokens
        self.auth = auth
        self.http = _http(timeout, verify, transport)

    def _token(self, force: bool) -> str:
        return self.auth(force) if self.auth else self.api_key

    def chat(self, messages: list[dict], temperature: float = 0.1, max_tokens: int | None = None, **_: object) -> dict:
        payload = {"model": self.model, "messages": messages, "temperature": temperature,
                   "max_tokens": max_tokens or self.max_tokens}
        r = None
        for attempt in (0, 1):
            token = self._token(force=attempt == 1)
            headers = {"Accept": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
            try:
                r = self.http.post(self.url, json=payload, headers=headers)
            except httpx.HTTPError as exc:
                raise LLMError(f"{self.label} недоступен: {type(exc).__name__}: {exc}"[:300]) from exc
            if r.status_code == 401 and self.auth and attempt == 0:
                continue  # токен GigaChat истёк раньше срока — получаем новый и повторяем
            break
        if r.status_code == 401:
            raise LLMError(f"{self.label}: ключ не принят (401): {_error_text(r)}")
        if r.status_code == 404:
            raise LLMError(f"{self.label}: модель {self.model} или адрес API не найдены (404): {_error_text(r)}")
        if r.status_code == 429:
            raise LLMError(f"{self.label}: превышен лимит запросов (429)")
        if r.status_code != 200:
            raise LLMError(f"{self.label}: HTTP {r.status_code}: {_error_text(r)}")
        try:
            data = r.json()
            choice = data["choices"][0]
            text = (choice["message"].get("content") or "").strip()
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise LLMError(f"{self.label}: неожиданный формат ответа: {r.text[:200]}") from exc
        if not text:
            raise LLMError(f"{self.label}: пустой ответ (finish_reason={choice.get('finish_reason')})")
        return {"content": text, "finish_reason": choice.get("finish_reason"),
                "model": data.get("model") or self.model, "usage": data.get("usage") or {}}


class GigaChatAuth:
    """OAuth GigaChat: ключ авторизации (Basic) → access_token на 30 минут, с кешем."""

    def __init__(self, auth_key: str, scope: str, verify: bool | ssl.SSLContext, timeout: float = 30.0,
                 auth_url: str = GIGACHAT_AUTH_URL, transport: httpx.BaseTransport | None = None):
        if not auth_key:
            raise LLMError("GigaChat: не задан ключ авторизации")
        self.auth_key, self.scope, self.auth_url = auth_key.strip(), scope, auth_url
        self.http = _http(timeout, verify, transport)
        self._token, self._expires_at = "", 0.0
        self._lock = threading.Lock()

    def __call__(self, force: bool = False) -> str:
        with self._lock:
            if not force and self._token and time.time() < self._expires_at - 60:
                return self._token
            try:
                r = self.http.post(self.auth_url, data={"scope": self.scope}, headers={
                    "Authorization": f"Basic {self.auth_key}", "RqUID": str(uuid.uuid4()),
                    "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
            except httpx.HTTPError as exc:
                hint = " (проверка TLS: корневой сертификат Минцифры)" if "CERTIFICATE" in str(exc).upper() else ""
                raise LLMError(f"GigaChat OAuth недоступен{hint}: {type(exc).__name__}: {exc}"[:300]) from exc
            if r.status_code != 200:
                raise LLMError(f"GigaChat OAuth: HTTP {r.status_code}: {_error_text(r)} "
                               f"(проверьте ключ авторизации и scope {self.scope})")
            data = r.json()
            self._token = data["access_token"]
            # expires_at — миллисекунды epoch
            self._expires_at = float(data.get("expires_at", 0)) / 1000 or time.time() + 1500
            return self._token


def gigachat_client(auth_key: str, scope: str, model: str, verify_ssl: bool = True, timeout: float = 120.0,
                    api_url: str = GIGACHAT_API_URL, auth_url: str = GIGACHAT_AUTH_URL,
                    transport: httpx.BaseTransport | None = None) -> OpenAICompatClient:
    verify = tls_verify(verify_ssl)
    auth = GigaChatAuth(auth_key, scope, verify, auth_url=auth_url, transport=transport)
    return OpenAICompatClient(api_url, model, label="GigaChat", timeout=timeout, verify=verify, auth=auth,
                              transport=transport)
