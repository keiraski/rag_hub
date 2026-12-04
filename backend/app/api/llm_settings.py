"""Модель (LLM) в консоли администратора: Claude, GigaChat или любой OpenAI-совместимый API.

Ключи шифруются и наружу не отдаются; в аудит пишется, кто и на что переключил провайдера, — без ключей.
"""
from __future__ import annotations

import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import log_event
from ..db import get_db
from ..llm import store
from ..llm.base import LLMError
from .deps import RequestContext, require

router = APIRouter(prefix="/api/v1/admin", tags=["platform"])


class AnthropicIn(BaseModel):
    api_key: str | None = Field(None, description="пусто — оставить сохранённый")
    model: str | None = None


class OpenAIIn(BaseModel):
    base_url: str | None = Field(None, description="например https://api.openai.com/v1")
    api_key: str | None = Field(None, description="пусто — оставить сохранённый")
    model: str | None = None
    label: str | None = Field(None, max_length=64, description="подпись в интерфейсе: OpenAI, DeepSeek…")


class GigaChatIn(BaseModel):
    auth_key: str | None = Field(None, description="Authorization key из личного кабинета GigaChat API")
    scope: str | None = None
    model: str | None = None
    verify_ssl: bool | None = None


class LlmIn(BaseModel):
    provider: Literal["anthropic", "openai", "gigachat", "none"]
    anthropic: AnthropicIn | None = None
    openai: OpenAIIn | None = None
    gigachat: GigaChatIn | None = None


def _view(cfg: dict) -> dict:
    return {**store.public(cfg), "active": store.status(cfg), "presets": store.PRESETS,
            "gigachat_scopes": store.GIGACHAT_SCOPES}


def _draft(db: Session, body: LlmIn) -> dict:
    cfg = store.merge(store.load(db), body.model_dump(exclude_none=True))
    try:
        store.validate(cfg)
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from exc
    return cfg


@router.get("/llm", summary="Текущий LLM-провайдер (ключи не отдаются)")
def get_llm_settings(ctx: RequestContext = Depends(require("manage_platform")), db: Session = Depends(get_db)):
    return _view(store.load(db))


@router.put("/llm", summary="Выбрать LLM-провайдера: Claude, GigaChat, OpenAI-совместимый API или без LLM")
def put_llm_settings(body: LlmIn, ctx: RequestContext = Depends(require("manage_platform")),
                     db: Session = Depends(get_db)):
    before = store.load(db)
    cfg = _draft(db, body)
    store.save(db, cfg, ctx.principal_name)
    log_event(db, "admin", ctx, action="llm_config", decision="allow",
              reason=f"LLM: {store.status(before)} → {store.status(cfg)}")
    return _view(store.load(db))


@router.post("/llm/test", summary="Проверить провайдера коротким запросом (настройки не сохраняются)")
def test_llm_settings(body: LlmIn, ctx: RequestContext = Depends(require("manage_platform")),
                      db: Session = Depends(get_db)):
    cfg = _draft(db, body)
    if cfg["provider"] == "none":
        return {"ok": True, "detail": "LLM выключена: ответы собираются из найденных фрагментов", "model": None}
    t0 = time.perf_counter()
    try:
        client = store.build_client(cfg)
        r = client.chat([{"role": "system", "content": "Ты проверка связи. Отвечай одним словом."},
                         {"role": "user", "content": "Ответь: готово"}], max_tokens=16)
    except LLMError as exc:
        return {"ok": False, "detail": str(exc)[:400], "model": store.model_of(cfg)}
    except Exception as exc:  # noqa: BLE001 — любая ошибка соединения показывается администратору
        return {"ok": False, "detail": f"{type(exc).__name__}: {exc}"[:400], "model": store.model_of(cfg)}
    ms = round((time.perf_counter() - t0) * 1000)
    return {"ok": True, "model": r["model"], "latency_ms": ms, "detail": f"модель ответила: «{r['content'][:80]}»"}
