"""Конвейер знаний: RawDocument → нормализация → версия (полный исходный текст) → structure-aware чанкинг →
очищенная копия search_text (гигиена индекса) → эмбеддинги → сущности и граф → первичный DLP-скан.
Идемпотентно по SHA-256 содержимого; новая правка = новая версия, флаги и ACL наследуются."""
from __future__ import annotations

import hashlib
import logging
import threading
import traceback
from collections import Counter
from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..audit import log_event
from ..config import get_settings
from ..db import SessionLocal, ensure_vector_index
from ..llm.embeddings import embed_passages
from ..masking.service import Dlp
from ..models import (
    AclRule,
    Chunk,
    Document,
    DocumentVersion,
    Entity,
    EntityEdge,
    EntityMention,
    Principal,
    Role,
    Source,
    SyncJob,
)
from .chunking import chunk_text
from .connectors import RawDocument, get_connector
from .entities import extract
from .normalize import PAGE_MARK, normalize, split_front_matter

log = logging.getLogger("raghub.pipeline")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _split_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    return [x.strip() for x in str(value or "").strip("[]").split(",") if x.strip()]


def _principal_id(db: Session, name: str | None) -> str | None:
    if not name:
        return None
    return db.scalar(select(Principal.id).where(Principal.name == name))


class _EntityCache:
    def __init__(self, db: Session):
        self.db, self.cache = db, {}

    def get(self, etype: str, canonical: str, display: str, description: str = "") -> Entity:
        key = (etype, canonical)
        e = self.cache.get(key)
        if e is None:
            e = self.db.scalar(select(Entity).where(Entity.entity_type == etype, Entity.canonical_name == canonical))
            if e is None:
                e = Entity(entity_type=etype, canonical_name=canonical[:256], display_name=display[:256],
                           description=description)
                self.db.add(e)
                self.db.flush()
            elif description and not e.description:
                e.description = description
            self.cache[key] = e
        return e


def _index_graph(db: Session, doc: Document, chunks: list[Chunk], tags: list[str]) -> int:
    cache = _EntityCache(db)
    edges: dict[tuple[str, str, str], float] = {}
    mentions = 0
    for i, c in enumerate(chunks):
        found = extract(c.search_text, tags if i == 0 else None)
        ids: list[str] = []
        for f in found.items:
            e = cache.get(f.entity_type, f.canonical, f.display, f.description)
            if f.alias_of:
                main = cache.get(f.alias_of[0], f.alias_of[1], f.alias_of[1].upper())
                e.alias_of = main.id
                a, b = sorted((e.id, main.id))
                edges[(a, b, "ALIAS")] = 1.0
            if e.id not in ids:
                ids.append(e.id)
                db.add(EntityMention(entity_id=e.id, chunk_id=c.id, document_id=doc.id, source_id=doc.source_id))
                mentions += 1
        for x in range(len(ids)):
            for y in range(x + 1, len(ids)):
                a, b = sorted((ids[x], ids[y]))
                edges[(a, b, "CO_OCCURS")] = edges.get((a, b, "CO_OCCURS"), 0.0) + 1.0
    for (a, b, rel), w in edges.items():
        db.add(EntityEdge(from_entity_id=a, to_entity_id=b, relation_type=rel, document_id=doc.id,
                          source_id=doc.source_id, weight=w))
    return mentions


def _apply_front_matter_acl(db: Session, doc: Document, meta: dict) -> None:
    """Импорт прав из метаданных документа (только при первом появлении документа)."""
    for key, effect in (("acl_allow", "allow"), ("acl_deny", "deny")):
        for role_name in _split_list(meta.get(key)):
            role = db.scalar(select(Role).where(Role.name == role_name))
            if role is not None:
                db.add(AclRule(subject_type="role", subject_id=role.id, resource_type="document",
                               resource_id=doc.id, actions=["search", "read"], effect=effect,
                               granted_by="import:front-matter"))


def ingest_document(db: Session, source: Source, raw: RawDocument, dlp: Dlp | None = None,
                    owner_id: str | None = None, flags: list[str] | None = None) -> str:
    """Возвращает статус: created | updated | unchanged | skipped_deleted | error."""
    dlp = dlp or Dlp(db)
    settings = get_settings()
    doc = db.scalar(select(Document).where(Document.source_id == source.id,
                                           Document.external_id == raw.external_id))
    if doc is not None and doc.deleted_at is not None:
        return "skipped_deleted"  # удалён пользователем — синк не воскрешает документ (есть «Восстановить»)
    try:
        text = normalize(raw.content, raw.filename, raw.mime)
        meta, text = split_front_matter(text)
        content_hash = _sha(text)
        new_flags = sorted(set(flags or []) | set(_split_list(meta.get("flags"))))
        if doc and doc.content_hash == content_hash and doc.status == "indexed":
            if new_flags and not set(new_flags) <= set(doc.sensitivity_flags or []):
                doc.sensitivity_flags = sorted(set(doc.sensitivity_flags or []) | set(new_flags))
                db.commit()
            return "unchanged"

        title = meta.get("title") or raw.title
        tags = _split_list(meta.get("labels")) + _split_list(meta.get("tags"))
        tags += raw.metadata.get("labels", []) if isinstance(raw.metadata.get("labels"), list) else []

        status = "updated" if doc else "created"
        if doc is None:
            doc = Document(source_id=source.id, external_id=raw.external_id, title=title[:500],
                           owner_id=owner_id or _principal_id(db, meta.get("owner")) or source.owner_id,
                           sensitivity_flags=new_flags)
            db.add(doc)
            db.flush()
            _apply_front_matter_acl(db, doc, meta)
        else:  # новая версия наследует флаги и ACL, при загрузке можно добавить флаги
            doc.sensitivity_flags = sorted(set(doc.sensitivity_flags or []) | set(new_flags))
        doc.title = title[:500]
        doc.url = raw.url
        doc.mime = raw.mime or raw.filename
        doc.content_hash = content_hash
        doc.tags = sorted(set(tags))
        doc.meta = {k: v for k, v in raw.metadata.items() if k != "labels"}
        doc.source_updated_at = raw.updated_at
        doc.status, doc.error = "indexed", None
        doc.duplicate_of = db.scalar(select(Document.id).where(Document.content_hash == content_hash,
                                                               Document.id != doc.id).limit(1))
        doc.current_version = (doc.current_version or 0) + 1
        pages = len(PAGE_MARK.findall(text)) or None
        version = DocumentVersion(document_id=doc.id, version=doc.current_version, content_hash=content_hash,
                                  raw_content=text, chars=len(text), pages=pages,
                                  meta={"filename": raw.filename, "mime": raw.mime})
        db.add(version)
        db.flush()

        # индексируется только текущая версия: старые фрагменты, упоминания и рёбра заменяются
        db.execute(delete(EntityMention).where(EntityMention.document_id == doc.id))
        db.execute(delete(EntityEdge).where(EntityEdge.document_id == doc.id))
        db.execute(delete(Chunk).where(Chunk.document_id == doc.id))

        drafts, seen = [], set()
        for d in chunk_text(text, settings.chunk_size, settings.chunk_overlap):
            h = _sha(d.text)
            if h not in seen:
                seen.add(h)
                drafts.append((d, h))
        search_texts = [dlp.mask_index(d.text).text for d, _ in drafts]
        vectors, model, emb_error = embed_passages(
            [f"{doc.title}. {d.section_path}\n{st}" for (d, _), st in zip(drafts, search_texts, strict=True)]
        ) if drafts else (None, None, None)
        chunks = []
        for i, ((d, h), st) in enumerate(zip(drafts, search_texts, strict=True)):
            c = Chunk(document_id=doc.id, version_id=version.id, source_id=source.id, position=d.position,
                      section_path=d.section_path, page_number=d.page_number, text=d.text, search_text=st,
                      char_start=d.char_start, char_end=d.char_end, content_hash=h,
                      embedding=vectors[i] if vectors else None, embedding_model=model if vectors else None)
            db.add(c)
            chunks.append(c)
        db.flush()
        mentions = _index_graph(db, doc, chunks, tags)
        if emb_error:
            doc.meta = {**doc.meta, "embedding_error": emb_error[:300]}
        doc.indexed_at = datetime.now(UTC)
        db.commit()
        if vectors and model:
            try:
                ensure_vector_index(model, len(vectors[0]))
            except Exception as exc:  # индекс только ускоряет поиск; документ уже сохранён
                log.warning("HNSW-индекс для %s не создан: %s", model, exc)

        # первичный DLP-скан исходного текста: страховочный контур рождает 🟠/🔴 для неразмеченных данных
        scan = dlp.scan(text, doc)
        dlp.flush(db)
        log_event(db, "ingest", action=status, source_id=source.id, document_id=doc.id, status="indexed",
                  data={"chunks": len(chunks), "mentions": mentions, "pages": pages, "embedding_model": model,
                        "dlp_counts": scan.counts(), "flags": doc.sensitivity_flags})
        return status
    except Exception as exc:  # документ с ошибкой не роняет весь синк
        db.rollback()
        log.warning("ingest failed %s: %s", raw.external_id, exc)
        doc = db.scalar(select(Document).where(Document.source_id == source.id,
                                               Document.external_id == raw.external_id))
        if doc is None:
            doc = Document(source_id=source.id, external_id=raw.external_id, title=raw.title[:500],
                           owner_id=owner_id or source.owner_id)
            db.add(doc)
        doc.status = "error"
        doc.error = str(exc)[:1000]
        db.commit()
        return "error"


def soft_delete(db: Session, doc: Document, by: str | None) -> None:
    """Мгновенно скрывает документ из поиска, графа и API; физически удаляется через N дней."""
    from datetime import timedelta

    now = datetime.now(UTC)
    doc.deleted_at = now
    doc.purge_after = now + timedelta(days=get_settings().soft_delete_retention_days)
    doc.deleted_by = by


def run_sync(source_id: str, job_id: str) -> None:
    """Синхронизация источника (в фоне). Документы, исчезнувшие из источника, мягко удаляются."""
    db = SessionLocal()
    try:
        source = db.get(Source, source_id)
        job = db.get(SyncJob, job_id)
        job.status, job.started_at = "running", datetime.now(UTC)
        source.status, source.progress = "syncing", 0.0
        db.commit()
        connector = get_connector(source)
        dlp = Dlp(db)
        stats: Counter = Counter()
        items = list(connector.fetch())
        seen: set[str] = set()
        for i, raw in enumerate(items, 1):
            seen.add(raw.external_id)
            stats[ingest_document(db, source, raw, dlp)] += 1
            job.stats, job.progress = dict(stats), i / max(1, len(items))
            source.progress = job.progress
            db.commit()
        if connector.full_snapshot and (source.type != "files" or source.config.get("path")):
            stale = db.scalars(select(Document).where(Document.source_id == source.id,
                                                      Document.deleted_at.is_(None))).all()
            for d in stale:
                if d.external_id not in seen and (d.meta or {}).get("origin") != "upload":
                    soft_delete(db, d, "sync")
                    stats["deleted"] += 1
        job.status, job.progress, job.stats = "done", 1.0, dict(stats)
        job.finished_at = datetime.now(UTC)
        source.status, source.progress = "ready", 1.0
        source.last_sync_at, source.last_error = datetime.now(UTC), None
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
