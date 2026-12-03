"""Конвейер знаний: RawDocument → нормализация → маскирование (рубеж «индексация») →
чанкинг → эмбеддинги → каталог + индексы. Идемпотентно по content_hash."""
from __future__ import annotations

import hashlib
import logging
import re
import threading
import traceback
from collections import Counter
from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..audit import log_event
from ..config import get_settings
from ..db import SessionLocal
from ..llm.embeddings import get_embedder
from ..masking.engine import MaskingEngine
from ..masking.service import load_engine
from ..models import Chunk, Document, DocumentVersion, Entity, Source, SyncJob
from ..policy import class_level
from .chunking import chunk_text
from .connectors import RawDocument, get_connector
from .normalize import normalize, split_front_matter

log = logging.getLogger("raghub.pipeline")
_ISSUE_KEY = re.compile(r"\b[A-Z][A-Z0-9]{1,9}-\d{1,6}\b")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def ingest_document(db: Session, source: Source, raw: RawDocument, masker: MaskingEngine | None = None) -> str:
    """Возвращает статус: created | updated | unchanged | error."""
    masker = masker or load_engine(db)
    settings = get_settings()
    doc = db.scalar(select(Document).where(Document.source_id == source.id,
                                           Document.external_id == raw.external_id))
    try:
        text = normalize(raw.content, raw.filename, raw.mime)
        meta, text = split_front_matter(text)
        content_hash = _sha(text)
        if doc and doc.content_hash == content_hash and doc.status == "indexed":
            return "unchanged"

        classification = meta.get("classification") or raw.classification or source.default_classification
        title = meta.get("title") or raw.title
        labels = [x.strip() for x in (meta.get("labels") or "").split(",") if x.strip()]
        labels += raw.metadata.get("labels", []) if isinstance(raw.metadata.get("labels"), list) else []

        # рубеж 1: маскирование ДО чанкинга и эмбеддингов — в индексе нет исходных значений
        masked = masker.apply(text, "index")
        masked_title = masker.apply(title, "index").text

        status = "updated" if doc else "created"
        if doc is None:
            doc = Document(source_id=source.id, external_id=raw.external_id, title=masked_title)
            db.add(doc)
            db.flush()
        doc.title = masked_title
        doc.url = raw.url
        doc.mime = raw.mime or raw.filename
        doc.classification = classification
        doc.content_hash = content_hash
        doc.meta = {**{k: v for k, v in raw.metadata.items() if k != "labels"}, "labels": labels}
        doc.source_updated_at = raw.updated_at
        doc.status = "indexed"
        doc.error = None
        dup = db.scalar(select(Document.id).where(Document.content_hash == content_hash, Document.id != doc.id))
        doc.duplicate_of = dup
        doc.current_version = (doc.current_version or 0) + 1

        version = DocumentVersion(document_id=doc.id, version=doc.current_version, content_hash=content_hash,
                                  masked_text=masked.text, chars=len(masked.text), masking_hits=masked.counts())
        db.add(version)
        db.flush()

        # индексируется только текущая версия
        db.execute(delete(Chunk).where(Chunk.document_id == doc.id))
        db.execute(delete(Entity).where(Entity.document_id == doc.id))

        drafts = chunk_text(masked.text, settings.chunk_size, settings.chunk_overlap)
        seen: set[str] = set()
        unique = []
        for d in drafts:
            h = _sha(d.text)
            if h not in seen:
                seen.add(h)
                unique.append((d, h))
        embedder = get_embedder()
        vectors = embedder.embed([f"{masked_title}. {d.heading or ''}\n{d.text}" for d, _ in unique]) if unique else []
        level = class_level(classification)
        for (d, h), vec in zip(unique, vectors, strict=True):
            db.add(Chunk(document_id=doc.id, version_id=version.id, source_id=source.id, class_level=level,
                         position=d.position, heading=d.heading, text=d.text, content_hash=h,
                         embedding=vec, embedding_model=embedder.model_name))

        # сущности: метки, ключи задач, типы скрытых данных (без значений)
        for lb in labels:
            db.add(Entity(document_id=doc.id, type="LABEL", value=lb[:256]))
        for key, cnt in Counter(_ISSUE_KEY.findall(masked.text)).most_common(50):
            db.add(Entity(document_id=doc.id, type="ISSUE_KEY", value=key, count=cnt))
        for etype, cnt in Counter(h.entity_type for h in masked.hits).items():
            db.add(Entity(document_id=doc.id, type=f"MASKED:{etype}", value=None, count=cnt))

        doc.indexed_at = datetime.now(UTC)
        db.commit()
        if masked.hits:
            log_event(db, "masking", action="index", source_id=source.id, document_id=doc.id,
                      data={"stage": "index", "counts": masked.counts(), "errors": masked.errors})
        return status
    except Exception as exc:  # документ с ошибкой не роняет весь синк
        db.rollback()
        log.warning("ingest failed %s: %s", raw.external_id, exc)
        if doc is None:
            doc = Document(source_id=source.id, external_id=raw.external_id, title=raw.title[:500])
            db.add(doc)
        doc.status = "error"
        doc.error = str(exc)[:1000]
        db.commit()
        return "error"


def run_sync(source_id: str, job_id: str) -> None:
    """Синхронизация источника (в фоне). Удалённые в источнике документы помечаются deleted."""
    db = SessionLocal()
    try:
        source = db.get(Source, source_id)
        job = db.get(SyncJob, job_id)
        job.status, job.started_at = "running", datetime.now(UTC)
        source.status = "syncing"
        db.commit()
        connector = get_connector(source)
        masker = load_engine(db)
        stats: Counter = Counter()
        seen: set[str] = set()
        for raw in connector.fetch():
            seen.add(raw.external_id)
            stats[ingest_document(db, source, raw, masker)] += 1
            job.stats = dict(stats)
            db.commit()
        if connector.full_snapshot and (source.type != "files" or (source.config or {}).get("path")):
            stale = db.scalars(select(Document).where(Document.source_id == source.id,
                                                      Document.status != "deleted")).all()
            for d in stale:
                if d.external_id not in seen and (d.meta or {}).get("origin") != "upload":
                    d.status = "deleted"
                    db.execute(delete(Chunk).where(Chunk.document_id == d.id))
                    stats["deleted"] += 1
        job.status, job.progress, job.stats = "done", 1.0, dict(stats)
        job.finished_at = datetime.now(UTC)
        source.status, source.last_sync_at, source.last_error = "ready", datetime.now(UTC), None
        db.commit()
        log_event(db, "sync", action="sync", source_id=source.id, status="done", data=dict(stats))
    except Exception as exc:
        db.rollback()
        job = db.get(SyncJob, job_id)
        source = db.get(Source, source_id)
        if job:
            job.status, job.error, job.finished_at = "failed", str(exc)[:2000], datetime.now(UTC)
        if source:
            source.status, source.last_error = "error", str(exc)[:2000]
        db.commit()
        log.error("sync failed: %s\n%s", exc, traceback.format_exc())
        log_event(db, "sync", action="sync", source_id=source_id, status="failed", reason=str(exc)[:500])
    finally:
        db.close()


def start_sync(db: Session, source: Source, background: bool = True) -> SyncJob:
    job = SyncJob(source_id=source.id)
    db.add(job)
    db.commit()
    if background:
        threading.Thread(target=run_sync, args=(source.id, job.id), daemon=True).start()
    else:
        run_sync(source.id, job.id)
        db.refresh(job)
    return job
