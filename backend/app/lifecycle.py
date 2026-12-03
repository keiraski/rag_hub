"""Жизненный цикл: ночная физическая очистка корзины (30 дней) и синхронизация источников по расписанию.

Очистка удаляет документ каскадно (версии, фрагменты, упоминания, рёбра графа, заявки на флаги, ACL документа,
правила владельца) и осиротевшие сущности. Журналы аудита, usage, DLP и инциденты сохраняются (мягкие ссылки).
"""
from __future__ import annotations

import logging
import threading
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, exists, select
from sqlalchemy.orm import Session

from .audit import log_event
from .config import get_settings
from .db import SessionLocal
from .models import (
    AclRule,
    Chunk,
    Document,
    DocumentVersion,
    Entity,
    EntityEdge,
    EntityMention,
    FlagRequest,
    MaskingRule,
    Source,
    SyncJob,
)

log = logging.getLogger("raghub.lifecycle")


def purge_expired(db: Session, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    ids = list(db.scalars(select(Document.id).where(Document.deleted_at.is_not(None),
                                                    Document.purge_after <= now)))
    if ids:
        db.execute(delete(EntityMention).where(EntityMention.document_id.in_(ids)))
        db.execute(delete(EntityEdge).where(EntityEdge.document_id.in_(ids)))
        db.execute(delete(Chunk).where(Chunk.document_id.in_(ids)))
        db.execute(delete(DocumentVersion).where(DocumentVersion.document_id.in_(ids)))
        db.execute(delete(FlagRequest).where(FlagRequest.document_id.in_(ids)))
        db.execute(delete(AclRule).where(AclRule.resource_type == "document", AclRule.resource_id.in_(ids)))
        db.execute(delete(MaskingRule).where(MaskingRule.owner_doc_id.in_(ids)))
        db.execute(delete(Document).where(Document.id.in_(ids)))
    orphans = db.execute(delete(Entity).where(~exists().where(EntityMention.entity_id == Entity.id))).rowcount
    db.commit()
    result = {"documents": len(ids), "orphan_entities": orphans or 0}
    log_event(db, "retention", action="purge", status="done", data=result)
    return result


def _due(schedule: str | None, last: datetime | None, now: datetime) -> bool:
    if not schedule or schedule == "manual":
        return False
    if last is not None and last.tzinfo is None:
        last = last.replace(tzinfo=UTC)
    if schedule == "hourly":
        return last is None or now - last >= timedelta(hours=1)
    if schedule == "daily":
        return last is None or now - last >= timedelta(days=1)
    parts = schedule.split()
    if len(parts) == 5:  # упрощённый cron «m h * * *»
        def match(field: str, value: int) -> bool:
            if field == "*":
                return True
            if field.startswith("*/"):
                return value % int(field[2:]) == 0
            return value in {int(x) for x in field.split(",")}
        try:
            fits = match(parts[0], now.minute) and match(parts[1], now.hour)
        except ValueError:
            return False
        return fits and (last is None or now - last >= timedelta(minutes=1))
    return False


class Scheduler:
    def __init__(self):
        self._stop = threading.Event()
        self._last_purge: str | None = None
        self.thread = threading.Thread(target=self._run, name="raghub-scheduler", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self._stop.set()

    def tick(self, now: datetime | None = None) -> None:
        from .ingestion.pipeline import start_sync

        now = now or datetime.now(UTC)
        s = get_settings()
        with SessionLocal() as db:
            day = now.strftime("%Y-%m-%d")
            if now.hour == s.purge_hour and self._last_purge != day:
                self._last_purge = day
                log.info("ночная очистка корзины: %s", purge_expired(db, now))
            for src in db.scalars(select(Source).where(Source.schedule.is_not(None))):
                running = db.scalar(select(SyncJob.id).where(SyncJob.source_id == src.id,
                                                             SyncJob.status.in_(("queued", "running"))).limit(1))
                if not running and src.status != "syncing" and _due(src.schedule, src.last_sync_at, now):
                    log.info("синк по расписанию: %s", src.name)
                    start_sync(db, src)

    def _run(self) -> None:
        while not self._stop.wait(60):
            try:
                self.tick()
            except Exception:
                log.exception("scheduler tick failed")
