"""Настройка LLM из консоли администратора: провайдер, адрес, модель и ключ — в БД, ключи зашифрованы AES-GCM.

Пока администратор ничего не сохранил, действует конфигурация из .env (LLM_PROVIDER, ANTHROPIC_API_KEY).
Ключи наружу не отдаются: API показывает только «задан, …1234».
"""
from __future__ import annotations

import copy
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from ..config import get_settings
from ..crypto import decrypt_json, encrypt_json
from .openai_compat import GIGACHAT_API_URL, GIGACHAT_AUTH_URL

KEY = "llm"
PROVIDERS = ("anthropic", "openai", "gigachat", "none")
SECRETS = {"anthropic": "api_key", "openai": "api_key", "gigachat": "auth_key"}
FIELDS = {
    "anthropic": ("api_key", "model"),
    "openai": ("base_url", "api_key", "model", "label"),
    "gigachat": ("auth_key", "scope", "model", "verify_ssl"),
}
GIGACHAT_SCOPES = ("GIGACHAT_API_PERS", "GIGACHAT_API_B2B", "GIGACHAT_API_CORP")

# подсказки для формы: адреса известных OpenAI-совместимых API (модель администратор вводит сам)
PRESETS = [
    {"id": "openai", "label": "OpenAI", "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini"},
    {"id": "deepseek", "label": "DeepSeek", "base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat"},
    {"id": "openrouter", "label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1", "model": ""},
    {"id": "yandexgpt", "label": "YandexGPT (Yandex Cloud)", "base_url": "https://llm.api.cloud.yandex.net/v1",
     "model": "gpt://<folder_id>/yandexgpt/latest"},
    {"id": "custom", "label": "Другой (vLLM, LiteLLM, корпоративный шлюз)", "base_url": "", "model": ""},
]


def defaults() -> dict:
    s = get_settings()
    return {
        "provider": s.llm_provider if s.llm_provider in PROVIDERS else "none",
        "anthropic": {"api_key": s.anthropic_api_key, "model": s.anthropic_model},
        "openai": {"base_url": "", "api_key": "", "model": "", "label": ""},
        "gigachat": {"auth_key": "", "scope": "GIGACHAT_API_PERS", "model": "GigaChat", "verify_ssl": True},
    }


def load(db: Session) -> dict:
    from ..models import SystemSetting

    cfg = defaults()
    row = db.get(SystemSetting, KEY)
    if row is None:
        return {**cfg, "origin": "env", "updated_at": None, "updated_by": None}
    saved = decrypt_json(row.value_enc)
    for p in FIELDS:
        cfg[p].update({k: v for k, v in (saved.get(p) or {}).items() if k in FIELDS[p]})
    cfg["provider"] = saved.get("provider") if saved.get("provider") in PROVIDERS else "none"
    return {**cfg, "origin": "console", "updated_at": row.updated_at, "updated_by": row.updated_by}


def merge(current: dict, patch: dict) -> dict:
    """Пустой ключ в форме — «оставить сохранённый»; остальные поля заменяются."""
    out = {p: dict(current.get(p) or {}) for p in FIELDS}
    out["provider"] = patch.get("provider") or current.get("provider") or "none"
    for p, fields in FIELDS.items():
        for k, v in (patch.get(p) or {}).items():
            if k not in fields or v is None:
                continue
            if k == SECRETS[p] and v == "":
                continue
            out[p][k] = v.strip() if isinstance(v, str) else v
    return out


def validate(cfg: dict) -> None:
    p = cfg["provider"]
    if p not in PROVIDERS:
        raise ValueError(f"неизвестный провайдер {p}")
    c = cfg.get(p) or {}
    if p == "anthropic" and not c.get("api_key"):
        raise ValueError("Claude: укажите API-ключ")
    if p == "openai":
        if not str(c.get("base_url", "")).startswith(("http://", "https://")):
            raise ValueError("OpenAI-совместимый API: адрес должен начинаться с http:// или https://")
        if not c.get("model"):
            raise ValueError("OpenAI-совместимый API: укажите модель")
    if p == "gigachat":
        if not c.get("auth_key"):
            raise ValueError("GigaChat: укажите ключ авторизации (Authorization key)")
        if c.get("scope") not in GIGACHAT_SCOPES:
            raise ValueError(f"GigaChat: scope — один из {', '.join(GIGACHAT_SCOPES)}")


def save(db: Session, cfg: dict, by: str) -> None:
    from ..models import SystemSetting

    data = {"provider": cfg["provider"], **{p: cfg[p] for p in FIELDS}}
    row = db.get(SystemSetting, KEY)
    if row is None:
        row = SystemSetting(key=KEY)
        db.add(row)
    row.value_enc, row.updated_by, row.updated_at = encrypt_json(data), by, datetime.now(UTC)
    db.commit()


def _hint(secret: str) -> dict:
    return {"set": bool(secret), "hint": f"…{secret[-4:]}" if len(secret) >= 8 else ("задан" if secret else "")}


def public(cfg: dict) -> dict:
    """Без секретов: вместо ключа — признак «задан» и последние 4 символа."""
    out = copy.deepcopy({k: v for k, v in cfg.items() if k != "anthropic" and k not in FIELDS})
    for p in FIELDS:
        c = dict(cfg.get(p) or {})
        c[SECRETS[p]] = _hint(str(c.get(SECRETS[p]) or ""))
        out[p] = c
    return out


def model_of(cfg: dict) -> str:
    p = cfg["provider"]
    return str((cfg.get(p) or {}).get("model") or "") if p != "none" else ""


def status(cfg: dict) -> str:
    """Строка для /health и меню: anthropic:claude-…, openai:gpt-…, gigachat:GigaChat или none."""
    p = cfg["provider"]
    if p == "none":
        return "none"
    c = cfg.get(p) or {}
    if not c.get(SECRETS[p]) and p != "openai":
        return "none"
    if p == "openai" and not (c.get("base_url") and c.get("model")):
        return "none"
    return f"{p}:{model_of(cfg)}"


def build_client(cfg: dict):
    """Клиент chat(messages) или None (ответ из фрагментов)."""
    if status(cfg) == "none":
        return None
    p, c = cfg["provider"], cfg[cfg["provider"]]
    s = get_settings()
    if p == "anthropic":
        from .anthropic_llm import AnthropicClient

        return AnthropicClient(s.model_copy(update={"anthropic_api_key": c["api_key"], "anthropic_model": c["model"]}))
    from .openai_compat import OpenAICompatClient, gigachat_client

    if p == "gigachat":
        return gigachat_client(c["auth_key"], c.get("scope") or "GIGACHAT_API_PERS", c.get("model") or "GigaChat",
                               verify_ssl=bool(c.get("verify_ssl", True)), api_url=GIGACHAT_API_URL,
                               auth_url=GIGACHAT_AUTH_URL)
    return OpenAICompatClient(c["base_url"], c["model"], api_key=c.get("api_key") or "",
                              label=c.get("label") or "OpenAI-совместимый API")
