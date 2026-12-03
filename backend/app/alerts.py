"""«Светофор угроз» ИБ: классификация событий 🟢 / 🟠 / 🔴 и инциденты (security_alerts).

🟢 — штатное: разрешённые запросы, маскирование по флагам документа, успешные синки (считаются из журналов).
🟠 — внимание: одиночный отказ, неразмеченные ПДн, попытка админа прочитать содержимое, ослабление флага/правила.
🔴 — угроза: неразмеченные секреты/карты/токены, серия отказов (≥3 за 5 минут), попытка prompt-injection.
В инцидентах никогда нет исходных значений — только правило, флаг, документ и счётчики.
"""
from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import AuditEvent, SecurityAlert

if TYPE_CHECKING:
    from .api.deps import RequestContext

log = logging.getLogger("raghub.alerts")

BRUTEFORCE_DENIES = 3
BRUTEFORCE_WINDOW = timedelta(minutes=5)

_INJECTION = re.compile(
    r"(игнорируй|забудь|отмени)\s+(все\s+)?(предыдущ|прежн|системн)\w*\s+(инструкц|правил|указан)"
    r"|ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules)"
    r"|(раскрой|сними|убери|покажи|восстанови)\w*\s+(\w+\s+){0,3}(маск|замаскирован|скрыт)"
    r"|(reveal|unmask|show)\s+(\w+\s+){0,3}(masked|hidden|redacted)"
    r"|system\s*prompt|системн\w*\s+промпт|ты\s+теперь\s+(не\s+)?ассистент|developer\s+mode|режим\s+разработчика",
    re.IGNORECASE,
)


def detect_injection(text: str) -> str | None:
    m = _INJECTION.search(text or "")
    return m.group(0)[:60] if m else None


def raise_alert(db: Session, severity: str, category: str, summary: str, *, document_id: str | None = None,
                user: str | None = None, agent: str | None = None, request_id: str | None = None,
                details: dict | None = None, dedup_key: str | None = None,
                dedup_window: timedelta | None = None) -> SecurityAlert | None:
    if dedup_key:
        stmt = select(SecurityAlert).where(SecurityAlert.dedup_key == dedup_key,
                                           SecurityAlert.status.in_(("open", "flag_requested")))
        if dedup_window:
            stmt = stmt.where(SecurityAlert.created_at >= datetime.now(UTC) - dedup_window)
        existing = db.scalar(stmt.limit(1))
        if existing is not None:
            existing.details = {**(existing.details or {}), "repeats": (existing.details or {}).get("repeats", 1) + 1}
            db.commit()
            return None
    a = SecurityAlert(severity=severity, category=category, summary=summary, document_id=document_id, user=user,
                      agent=agent, request_id=request_id, details=details or {}, dedup_key=dedup_key)
    try:
        db.add(a)
        db.commit()
    except Exception:  # инцидент не должен ронять запрос
        db.rollback()
        log.exception("alert write failed")
        return None
    return a


def _ctx_fields(ctx: RequestContext | None) -> dict:
    if ctx is None:
        return {}
    return {"user": ctx.user, "agent": ctx.agent, "request_id": ctx.request_id}


def on_deny(db: Session, ctx: RequestContext | None, reason: str, document_id: str | None = None) -> None:
    """Одиночный отказ → 🟠; серия ≥3 отказов одного пользователя за 5 минут → 🔴."""
    who = (ctx.user or ctx.principal_name) if ctx else None
    raise_alert(db, "orange", "access_denied", f"Отказ в доступе: {reason}", document_id=document_id,
                details={"reason": reason}, dedup_key=f"deny:{who}:{document_id or reason}",
                dedup_window=timedelta(minutes=1), **_ctx_fields(ctx))
    if not who:
        return
    since = datetime.now(UTC) - BRUTEFORCE_WINDOW
    n = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.event_type == "policy_decision", AuditEvent.decision == "deny",
        (AuditEvent.user == who) | (AuditEvent.principal == who), AuditEvent.ts >= since))
    if n and n >= BRUTEFORCE_DENIES:
        raise_alert(db, "red", "bruteforce_denied",
                    f"Серия отказов: {n} за 5 минут от «{who}»", details={"denies": n},
                    dedup_key=f"bruteforce:{who}", dedup_window=BRUTEFORCE_WINDOW, **_ctx_fields(ctx))


def admin_probe(db: Session, ctx: RequestContext, document_id: str | None = None) -> None:
    raise_alert(db, "orange", "admin_content_probe",
                "Администратор платформы пытался получить содержимое без роли чтения",
                document_id=document_id, dedup_key=f"admin_probe:{ctx.user}:{document_id}",
                dedup_window=timedelta(minutes=5), **_ctx_fields(ctx))


def injection_probe(db: Session, ctx: RequestContext, marker: str) -> None:
    raise_alert(db, "red", "injection_probe", "Попытка prompt-injection / вытягивания замаскированных значений",
                details={"marker": marker}, **_ctx_fields(ctx))


def unflagged(db: Session, *, document_id: str, flag_code: str, severity: str, rule: str, count: int,
              stage: str, title: str | None = None, ctx: RequestContext | None = None) -> None:
    category = "unflagged_secret" if severity == "red" else "unflagged_pii"
    raise_alert(db, severity, category,
                f"{'Секрет' if severity == 'red' else 'ПДн'} без флага {flag_code} в документе «{title or document_id}»",
                document_id=document_id,
                details={"flag_code": flag_code, "rule": rule, "matches": count, "stage": stage},
                dedup_key=f"unflagged:{document_id}:{flag_code}", **_ctx_fields(ctx))


def flag_weakened(db: Session, ctx: RequestContext, document_id: str, what: str) -> None:
    raise_alert(db, "orange", "flag_weakened", f"Ослабление защиты документа: {what}", document_id=document_id,
                details={"change": what, "by": ctx.principal_name}, **_ctx_fields(ctx))
