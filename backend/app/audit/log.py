"""Журнал аудита. Правило: в событие не пишутся исходные значения чувствительных данных —
только идентификаторы, решения, правила и замаскированный текст запроса."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from sqlalchemy.orm import Session

from ..models import AuditEvent
from . import metrics

if TYPE_CHECKING:
    from ..api.deps import RequestContext

log = logging.getLogger("raghub.audit")


def log_event(db: Session, event_type: str, ctx: RequestContext | None = None, **fields: Any) -> None:
    ev = AuditEvent(event_type=event_type, **fields)
    if ctx is not None:
        ev.request_id = ev.request_id or ctx.request_id
        ev.principal = ctx.principal_name
        ev.agent = ctx.agent
        ev.user = ctx.user
        ev.roles = ctx.perms.roles if ctx.perms else []
        ev.client_id = ctx.client_id
    try:
        db.add(ev)
        db.commit()
    except Exception:  # аудит не должен ронять запрос, но отказ записи — заметное событие
        db.rollback()
        log.exception("audit write failed: %s", event_type)
    metrics.observe_event(ev)
