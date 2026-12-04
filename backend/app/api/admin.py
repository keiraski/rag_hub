"""Контур управления: источники, каталог и корзина, флаги и правила владельца, пользователи и агенты,
двухуровневый ACL и симулятор доступа, глобальные DLP-правила. ИБ и мониторинг — в api/secops.py."""
from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from .. import alerts
from ..audit import log_event
from ..db import get_db
from ..ingestion.connectors import CONNECTOR_TYPES, RawDocument
from ..ingestion.connectors.registry import default_secret
from ..ingestion.pipeline import ingest_document, soft_delete, start_sync
from ..ingestion.remote import Item, RemoteError, expand, fetch
from ..lifecycle import purge_expired
from ..masking.engine import RuleSpec, try_rule
from ..masking.presets import FLAG_LABELS
from ..masking.service import Dlp, rule_to_spec
from ..models import (
    AclRule,
    ApiKey,
    Chunk,
    Document,
    DocumentUsageEvent,
    DocumentVersion,
    DlpEvent,
    Entity,
    EntityEdge,
    EntityMention,
    FlagRequest,
    MaskingRule,
    Principal,
    Role,
    SecurityAlert,
    Source,
    SyncJob,
    principal_roles,
)
from ..policy import CONTENT_ISOLATED_ROLES, RESOURCE_ACTIONS, on_behalf
from ..policy import Permissions
from ..policy.service import load_permissions, load_token_permissions
from ..security import hash_password, issue_api_key
from .auth import persona_of
from .deps import RequestContext, get_context, require
from .schemas import (
    AclCellIn,
    AclCheckIn,
    AclRuleIn,
    DocRuleIn,
    FlagsPatch,
    ImportUrlIn,
    KeyIn,
    KeyPatch,
    PreviewIn,
    PrincipalIn,
    PrincipalPatch,
    RoleIn,
    RuleIn,
    RulePatch,
    RuleTestIn,
    SourceCheck,
    SourceIn,
    SourcePatch,
)

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


def _404(what: str):
    raise HTTPException(404, detail=f"{what} не найден(а)")


def _names(db: Session) -> dict[str, str]:
    return dict(db.execute(select(Principal.id, Principal.name)).all())


# ---------------- Источники ----------------

def _source_dict(db: Session, s: Source) -> dict:
    base = select(func.count()).select_from(Document).where(Document.source_id == s.id)
    job = db.scalar(select(SyncJob).where(SyncJob.source_id == s.id).order_by(SyncJob.created_at.desc()))
    return {
        "id": s.id, "name": s.name, "type": s.type, "config": s.config, "has_secret": bool(s.secret),
        "config_encrypted": True, "schedule": s.schedule, "status": s.status, "progress": s.progress,
        "last_sync_at": s.last_sync_at, "last_error": s.last_error, "owner": _names(db).get(s.owner_id or ""),
        "documents": db.scalar(base.where(Document.status == "indexed", Document.deleted_at.is_(None))),
        "deleted": db.scalar(base.where(Document.deleted_at.is_not(None))),
        "errors": db.scalar(base.where(Document.status == "error")),
        "chunks": db.scalar(select(func.count()).select_from(Chunk).where(Chunk.source_id == s.id)),
        "last_job": None if job is None else {"id": job.id, "status": job.status, "stats": job.stats,
                                              "progress": job.progress, "error": job.error,
                                              "started_at": job.started_at, "finished_at": job.finished_at},
    }


@router.get("/sources")
def admin_sources(ctx: RequestContext = Depends(require("manage_sources", "upload_documents", "view_catalog",
                                                        "manage_acl", "view_security")),
                  db: Session = Depends(get_db)):
    return [_source_dict(db, s) for s in db.scalars(select(Source).order_by(Source.created_at))]


@router.get("/connectors")
def connector_types(ctx: RequestContext = Depends(require("manage_sources"))):
    return {
        "files": {"config": {"path": "каталог внутри DEMO_DATA_DIR (необязательно; без него — только загрузка)"}},
        "github": {"config": {"repo": "owner/name", "branch": "необязательно", "paths": ["docs/"],
                              "extensions": [".md", ".txt"], "include_issues": False}, "secret": "PAT (для приватных)"},
        "notion": {"config": {}, "secret": "токен интеграции Notion"},
    }


@router.post("/sources/check")
def check_source(body: SourceCheck, ctx: RequestContext = Depends(require("manage_sources"))):
    try:
        return CONNECTOR_TYPES[body.type](body.config, body.secret or default_secret(body.type)).check()
    except Exception as exc:  # мастер показывает ошибку пользователю
        return {"ok": False, "detail": str(exc)}


@router.post("/sources", status_code=201)
def create_source(body: SourceIn, ctx: RequestContext = Depends(require("manage_sources")),
                  db: Session = Depends(get_db)):
    if db.scalar(select(Source).where(Source.name == body.name)):
        raise HTTPException(409, detail="источник с таким именем уже есть")
    s = Source(name=body.name, type=body.type, schedule=body.schedule, owner_id=ctx.principal.id)
    s.set_config(body.config, body.secret)
    db.add(s)
    db.commit()
    if body.sync_now and (body.type != "files" or body.config.get("path")):
        start_sync(db, s)
    return _source_dict(db, s)


@router.patch("/sources/{source_id}")
def patch_source(source_id: str, body: SourcePatch, ctx: RequestContext = Depends(require("manage_sources")),
                 db: Session = Depends(get_db)):
    s = db.get(Source, source_id) or _404("источник")
    data = body.model_dump(exclude_unset=True)
    if "config" in data or "secret" in data:
        s.set_config(data.get("config"), data.get("secret"))
    for f in ("name", "schedule"):
        if f in data:
            setattr(s, f, data[f])
    db.commit()
    return _source_dict(db, s)


@router.delete("/sources/{source_id}")
def delete_source(source_id: str, ctx: RequestContext = Depends(require("manage_sources")),
                  db: Session = Depends(get_db)):
    s = db.get(Source, source_id) or _404("источник")
    doc_ids = list(db.scalars(select(Document.id).where(Document.source_id == s.id)))
    if doc_ids:
        db.execute(delete(EntityMention).where(EntityMention.document_id.in_(doc_ids)))
        db.execute(delete(EntityEdge).where(EntityEdge.document_id.in_(doc_ids)))
        db.execute(delete(Chunk).where(Chunk.document_id.in_(doc_ids)))
        db.execute(delete(DocumentVersion).where(DocumentVersion.document_id.in_(doc_ids)))
        db.execute(delete(FlagRequest).where(FlagRequest.document_id.in_(doc_ids)))
        db.execute(delete(MaskingRule).where(MaskingRule.owner_doc_id.in_(doc_ids)))
        db.execute(delete(AclRule).where(AclRule.resource_type == "document", AclRule.resource_id.in_(doc_ids)))
    db.execute(delete(Document).where(Document.source_id == s.id))
    db.execute(delete(SyncJob).where(SyncJob.source_id == s.id))
    db.execute(delete(AclRule).where(AclRule.resource_type == "source", AclRule.resource_id == s.id))
    db.delete(s)
    db.commit()
    log_event(db, "admin", ctx, action="delete_source", source_id=source_id, status="done")
    return {"ok": True}


@router.post("/sources/{source_id}/sync")
def sync_source(source_id: str, ctx: RequestContext = Depends(require("manage_sources")),
                db: Session = Depends(get_db)):
    s = db.get(Source, source_id) or _404("источник")
    job = start_sync(db, s)
    return {"job_id": job.id, "status": job.status}


@router.get("/sources/{source_id}/jobs")
def source_jobs(source_id: str, ctx: RequestContext = Depends(require("manage_sources", "view_catalog")),
                db: Session = Depends(get_db)):
    jobs = db.scalars(select(SyncJob).where(SyncJob.source_id == source_id)
                      .order_by(SyncJob.created_at.desc()).limit(20))
    return [{"id": j.id, "status": j.status, "stats": j.stats, "progress": j.progress, "error": j.error,
             "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at} for j in jobs]


@router.post("/sources/{source_id}/upload", summary="Загрузка файлов с флагами чувствительности")
async def upload_files(source_id: str, files: list[UploadFile] = File(...),
                       flags: str = Form("", description="Флаги через запятую: PII_EMAIL,FIN_CARD"),
                       ctx: RequestContext = Depends(require("manage_sources", "upload_documents")),
                       db: Session = Depends(get_db)):
    s = _files_source(db, source_id)
    flag_list = _flags(flags.split(","))
    batches: list[tuple[str, list[Item] | str]] = []
    for f in files:
        name = f.filename or "upload"
        data = await f.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            batches.append((name, f"файл больше {MAX_UPLOAD // 1024 // 1024} МБ"))
            continue
        try:
            batches.append((name, expand(name, data, f.content_type, origin=f"upload://{s.name}/{name}")))
        except RemoteError as exc:
            batches.append((name, str(exc)))
    return _ingest_batches(db, s, ctx, batches, flag_list, action="upload")


MAX_UPLOAD = 100 * 1024 * 1024  # один файл или ZIP-архив за запрос; документ в архиве — до 20 МБ


def _files_source(db: Session, source_id: str) -> Source:
    s = db.get(Source, source_id) or _404("источник")
    if s.type != "files":
        raise HTTPException(400, detail="загрузка документов доступна только для источника типа files")
    return s


def _flags(values: list[str]) -> list[str]:
    return sorted({f.strip().upper() for f in values if f and f.strip()})


def _ingest_batches(db: Session, s: Source, ctx: RequestContext, batches: list[tuple[str, list[Item] | str]],
                    flag_list: list[str], action: str) -> list[dict]:
    """batches: (что загружали — файл или ссылка, документы | текст ошибки). Один ответ на каждый документ."""
    dlp = Dlp(db)
    results: list[dict] = []
    for label, items in batches:
        if isinstance(items, str):
            results.append({"file": label, "source": label, "status": "error", "error": items})
            continue
        for it in items:
            title = PurePosixPath(it.name).stem or it.name
            url = it.url if action == "import_url" else f"upload://{s.name}/{it.name}"
            raw = RawDocument(external_id=it.external_id, title=title, content=it.data, filename=it.name,
                              mime=it.mime, url=url, updated_at=datetime.now(UTC),
                              metadata={**it.meta, "uploaded_by": ctx.principal_name})
            st = ingest_document(db, s, raw, dlp, owner_id=ctx.principal.id, flags=flag_list)
            doc = db.scalar(select(Document).where(Document.source_id == s.id,
                                                   Document.external_id == raw.external_id))
            results.append({"file": it.name, "source": label, "status": st, "document_id": doc.id if doc else None,
                            "error": doc.error if doc and st == "error" else None})
    s.status, s.last_sync_at = "ready", datetime.now(UTC)
    db.commit()
    log_event(db, "sync", ctx, action=action, source_id=s.id, status="done",
              data={"inputs": [b[0] for b in batches][:50], "files": [r["file"] for r in results][:200],
                    "statuses": dict(Counter(r["status"] for r in results)), "flags": flag_list})
    return results


@router.post("/sources/{source_id}/import-url",
             summary="Документы по ссылке: Яндекс Диск, Google Диск/Документы, файл GitHub, прямая ссылка, ZIP")
def import_urls(source_id: str, body: ImportUrlIn,
                ctx: RequestContext = Depends(require("manage_sources", "upload_documents")),
                db: Session = Depends(get_db)):
    s = _files_source(db, source_id)
    batches: list[tuple[str, list[Item] | str]] = []
    for url in dict.fromkeys(u.strip() for u in body.urls if u.strip()):
        try:
            batches.append((url, fetch(url)))
        except RemoteError as exc:
            batches.append((url, str(exc)))
        except httpx.HTTPError as exc:
            batches.append((url, f"не удалось скачать: {type(exc).__name__}"))
    return _ingest_batches(db, s, ctx, batches, _flags(body.flags), action="import_url")


# ---------------- Каталог, карточка, корзина ----------------

def _can_manage_doc(ctx: RequestContext, doc: Document, action: str) -> bool:
    """Владелец документа, админ (manage_acl/manage_flags на все) или ACL-право manage_* на документ/источник."""
    if action in ctx.perms.admin_actions:
        return True
    if doc.owner_id and doc.owner_id == ctx.principal.id:
        return True
    perms = ctx.perms
    return bool(doc.id in perms.allow_doc[action] or doc.source_id in perms.allow_src[action]) and \
        doc.id not in perms.deny_doc[action] and doc.source_id not in perms.deny_src[action]


@router.get("/documents")
def catalog(source_id: str | None = None, status: str | None = None, q: str | None = None,
            deleted: bool = False, mine: bool = False, flag: str | None = None,
            limit: int = Query(200, le=1000), offset: int = 0,
            ctx: RequestContext = Depends(require("view_catalog", "manage_sources", "view_security")),
            db: Session = Depends(get_db)):
    stmt = select(Document, Source.name).join(Source, Source.id == Document.source_id)
    stmt = stmt.where(Document.deleted_at.is_not(None) if deleted else Document.deleted_at.is_(None))
    if source_id:
        stmt = stmt.where(Document.source_id == source_id)
    if status:
        stmt = stmt.where(Document.status == status)
    if q:
        stmt = stmt.where(Document.title.ilike(f"%{q}%"))
    if mine:
        stmt = stmt.where(Document.owner_id == ctx.principal.id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.execute(stmt.order_by(Document.title).limit(limit).offset(offset)).all()
    ids = [d.id for d, _ in rows]
    chunk_counts = dict(db.execute(select(Chunk.document_id, func.count()).where(Chunk.document_id.in_(ids))
                                   .group_by(Chunk.document_id)).all()) if ids else {}
    since = datetime.now(UTC) - timedelta(days=30)
    usage = dict(db.execute(select(DocumentUsageEvent.document_id, func.count()).where(
        DocumentUsageEvent.document_id.in_(ids), DocumentUsageEvent.was_permitted.is_(True),
        DocumentUsageEvent.created_at >= since).group_by(DocumentUsageEvent.document_id)).all()) if ids else {}
    open_alerts = dict(db.execute(select(SecurityAlert.document_id, func.count()).where(
        SecurityAlert.document_id.in_(ids), SecurityAlert.status.in_(("open", "flag_requested")))
        .group_by(SecurityAlert.document_id)).all()) if ids else {}
    names = _names(db)
    items = []
    for d, sname in rows:
        if flag and flag not in (d.sensitivity_flags or []):
            continue
        items.append({
            "id": d.id, "title": d.title, "source_id": d.source_id, "source": sname, "url": d.url,
            "status": d.status, "version": d.current_version, "chunks": chunk_counts.get(d.id, 0),
            "indexed_at": d.indexed_at, "error": d.error, "duplicate_of": d.duplicate_of, "tags": d.tags,
            "flags": d.sensitivity_flags, "owner": names.get(d.owner_id or ""), "blocked": d.blocked,
            "deleted_at": d.deleted_at, "purge_after": d.purge_after, "deleted_by": d.deleted_by,
            "usage_30d": usage.get(d.id, 0), "open_alerts": open_alerts.get(d.id, 0),
            "can_manage": _can_manage_doc(ctx, d, "manage_flags"),
        })
    return {"total": total, "items": items}


@router.get("/documents/{document_id}")
def document_card(document_id: str,
                  ctx: RequestContext = Depends(require("view_catalog", "manage_sources", "view_security")),
                  db: Session = Depends(get_db)):
    d = db.get(Document, document_id) or _404("документ")
    names = _names(db)
    role_names = dict(db.execute(select(Role.id, Role.name)).all())
    ents = db.execute(select(Entity.display_name, Entity.entity_type, func.count())
                      .join(EntityMention, EntityMention.entity_id == Entity.id)
                      .where(EntityMention.document_id == d.id)
                      .group_by(Entity.display_name, Entity.entity_type).order_by(func.count().desc()).limit(40)).all()
    acl = db.scalars(select(AclRule).where(AclRule.resource_type == "document", AclRule.resource_id == d.id)).all()
    own_rules = db.scalars(select(MaskingRule).where(MaskingRule.owner_doc_id == d.id)).all()
    reqs = db.scalars(select(FlagRequest).where(FlagRequest.document_id == d.id)
                      .order_by(FlagRequest.created_at.desc())).all()
    al = db.scalars(select(SecurityAlert).where(SecurityAlert.document_id == d.id)
                    .order_by(SecurityAlert.created_at.desc()).limit(20)).all()
    card = {
        "id": d.id, "title": d.title, "source_id": d.source_id, "url": d.url, "mime": d.mime, "status": d.status,
        "error": d.error, "meta": d.meta, "content_hash": d.content_hash, "duplicate_of": d.duplicate_of,
        "indexed_at": d.indexed_at, "flags": d.sensitivity_flags, "tags": d.tags, "blocked": d.blocked,
        "owner": names.get(d.owner_id or ""), "deleted_at": d.deleted_at, "purge_after": d.purge_after,
        "versions": [{"version": v.version, "content_hash": v.content_hash[:12], "chars": v.chars, "pages": v.pages,
                      "created_at": v.created_at} for v in d.versions],
        "entities": [{"name": n, "type": t, "mentions": c} for n, t, c in ents],
        "acl": [{"id": r.id, "subject_type": r.subject_type, "effect": r.effect, "actions": r.actions,
                 "subject": (role_names if r.subject_type == "role" else names).get(r.subject_id, r.subject_id),
                 "granted_by": r.granted_by} for r in acl],
        "owner_rules": [{"id": r.id, "name": r.name, "pattern": r.pattern, "action": r.action,
                         "action_param": r.action_param, "enabled": r.enabled} for r in own_rules],
        "flag_requests": [{"id": r.id, "flag": r.requested_flag, "reason": r.reason, "status": r.status,
                           "requested_by": r.requested_by, "created_at": r.created_at} for r in reqs],
        "alerts": [{"id": a.id, "severity": a.severity, "category": a.category, "summary": a.summary,
                    "status": a.status, "created_at": a.created_at} for a in al],
        "can_manage_flags": _can_manage_doc(ctx, d, "manage_flags"),
        "can_manage_acl": _can_manage_doc(ctx, d, "manage_acl"),
        "can_delete": "manage_sources" in ctx.perms.admin_actions or d.owner_id == ctx.principal.id,
    }
    # администрирование ≠ чтение знаний: содержимое — только при праве read (админ изолирован)
    decision = ctx.perms.check("read", d.source_id, d.id, d.owner_id)
    if decision.allowed and d.deleted_at is None:
        chunks = db.scalars(select(Chunk).where(Chunk.document_id == d.id).order_by(Chunk.position)).all()
        dlp = Dlp(db)
        card["chunks"] = [{"position": c.position, "section_path": c.section_path, "page_number": c.page_number,
                           "text": dlp.mask(c.text, d, "chunk_text"), "embedding_model": c.embedding_model}
                          for c in chunks]
        dlp.flush(db, ctx)
    else:
        card["chunks"] = None
        card["content_hidden_reason"] = decision.reason
    return card


def _doc_for_change(db: Session, ctx: RequestContext, document_id: str, action: str) -> Document:
    d = db.get(Document, document_id) or _404("документ")
    if not _can_manage_doc(ctx, d, action):
        log_event(db, "policy_decision", ctx, action=action, document_id=d.id, decision="deny",
                  reason="не владелец документа и нет права", rule="default-deny")
        alerts.on_deny(db, ctx, f"{action} на чужой документ", d.id)
        raise HTTPException(403, detail="управлять документом может владелец или администратор")
    return d


@router.delete("/documents/{document_id}", summary="Мягкое удаление: мгновенно скрыт, физически — через 30 дней")
def delete_document(document_id: str, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    d = db.get(Document, document_id) or _404("документ")
    if "manage_sources" not in ctx.perms.admin_actions and d.owner_id != ctx.principal.id:
        alerts.on_deny(db, ctx, "удаление чужого документа", d.id)
        raise HTTPException(403, detail="удалить документ может владелец или администратор")
    if d.deleted_at is None:
        soft_delete(db, d, ctx.principal_name)
        db.commit()
    log_event(db, "admin", ctx, action="soft_delete", document_id=d.id, status="done",
              data={"purge_after": d.purge_after.isoformat() if d.purge_after else None})
    return {"ok": True, "deleted_at": d.deleted_at, "purge_after": d.purge_after}


@router.post("/documents/{document_id}/restore", summary="Восстановить из корзины (в течение 30 дней)")
def restore_document(document_id: str, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    d = db.get(Document, document_id) or _404("документ")
    if "manage_sources" not in ctx.perms.admin_actions and d.owner_id != ctx.principal.id:
        raise HTTPException(403, detail="восстановить документ может владелец или администратор")
    d.deleted_at = d.purge_after = d.deleted_by = None
    db.commit()
    log_event(db, "admin", ctx, action="restore", document_id=d.id, status="done")
    return {"ok": True}


@router.post("/maintenance/purge", summary="Запустить очистку корзины сейчас (обычно — ночной планировщик)")
def run_purge(force: bool = Query(False, description="считать истёкшими все документы в корзине (демо)"),
              ctx: RequestContext = Depends(require("manage_sources")), db: Session = Depends(get_db)):
    now = datetime.now(UTC) + (timedelta(days=3650) if force else timedelta())
    return purge_expired(db, now)


@router.patch("/documents/{document_id}/flags", summary="Флаги чувствительности документа (без переиндексации)")
def set_flags(document_id: str, body: FlagsPatch, ctx: RequestContext = Depends(get_context),
              db: Session = Depends(get_db)):
    d = _doc_for_change(db, ctx, document_id, "manage_flags")
    new = sorted({f.strip().upper() for f in body.flags if f.strip()})
    old = set(d.sensitivity_flags or [])
    removed, added = old - set(new), set(new) - old
    d.sensitivity_flags = new
    db.commit()
    if removed:
        alerts.flag_weakened(db, ctx, d.id, f"сняты флаги {', '.join(sorted(removed))}")
    if added:  # инциденты по этим флагам закрываются, заявки ИБ — исполнены
        for a in db.scalars(select(SecurityAlert).where(SecurityAlert.document_id == d.id,
                                                        SecurityAlert.status.in_(("open", "flag_requested")))):
            if (a.details or {}).get("flag_code") in added:
                a.status = "resolved"
        for r in db.scalars(select(FlagRequest).where(FlagRequest.document_id == d.id,
                                                      FlagRequest.status == "pending")):
            if r.requested_flag in added:
                r.status, r.resolved_at = "applied", datetime.now(UTC)
        db.commit()
    log_event(db, "admin", ctx, action="set_flags", document_id=d.id, status="done",
              data={"added": sorted(added), "removed": sorted(removed)})
    return {"flags": new}


@router.post("/documents/{document_id}/rules", status_code=201, summary="Локальное regex-правило владельца")
def add_doc_rule(document_id: str, body: DocRuleIn, ctx: RequestContext = Depends(get_context),
                 db: Session = Depends(get_db)):
    d = _doc_for_change(db, ctx, document_id, "manage_flags")
    spec = RuleSpec(name=body.name, pattern=body.pattern, action=body.action, action_param=body.action_param,
                    flags=body.flags)
    _validate_rule(spec)
    r = MaskingRule(name=body.name, flag_code="DOC_CUSTOM", entity_type="CUSTOM", pattern=body.pattern,
                    flags=body.flags, action=body.action, action_param=body.action_param, scope="output",
                    priority=70, is_global_safety_net=False, owner_doc_id=d.id, created_by=ctx.principal_name)
    db.add(r)
    db.commit()
    return {"id": r.id}


@router.delete("/documents/{document_id}/rules/{rule_id}")
def delete_doc_rule(document_id: str, rule_id: str, ctx: RequestContext = Depends(get_context),
                    db: Session = Depends(get_db)):
    d = _doc_for_change(db, ctx, document_id, "manage_flags")
    r = db.get(MaskingRule, rule_id)
    if r is None or r.owner_doc_id != d.id:
        _404("правило")
    db.delete(r)
    db.commit()
    alerts.flag_weakened(db, ctx, d.id, f"удалено правило владельца «{r.name}»")
    return {"ok": True}


# ---------------- Роли, пользователи, агенты ----------------

@router.get("/roles")
def roles(ctx: RequestContext = Depends(require("manage_users", "manage_acl", "view_security")),
          db: Session = Depends(get_db)):
    members: Counter = Counter()
    for p in db.scalars(select(Principal)):
        for r in p.roles:
            members[r.id] += 1
    return [{"id": r.id, "name": r.name, "description": r.description, "is_system": r.is_system,
             "admin_actions": r.admin_actions, "members": members[r.id],
             "content_isolated": r.name in CONTENT_ISOLATED_ROLES}
            for r in db.scalars(select(Role).order_by(Role.is_system.desc(), Role.name))]


@router.post("/roles", status_code=201, summary="Роль доступа к содержимому (права задаются в ACL)")
def create_role(body: RoleIn, ctx: RequestContext = Depends(require("manage_users", "manage_acl")),
                db: Session = Depends(get_db)):
    if db.scalar(select(Role).where(Role.name == body.name)):
        raise HTTPException(409, detail="роль уже существует")
    r = Role(name=body.name, description=body.description, admin_actions=[])
    db.add(r)
    db.commit()
    return {"id": r.id, "name": r.name}


@router.delete("/roles/{role_id}")
def delete_role(role_id: str, ctx: RequestContext = Depends(require("manage_users", "manage_acl")),
                db: Session = Depends(get_db)):
    r = db.get(Role, role_id) or _404("роль")
    if r.is_system:
        raise HTTPException(400, detail="системную роль удалить нельзя")
    db.execute(delete(principal_roles).where(principal_roles.c.role_id == r.id))
    db.execute(delete(AclRule).where(AclRule.subject_type == "role", AclRule.subject_id == r.id))
    for k in db.scalars(select(ApiKey)):
        if r.id in (k.role_ids or []):
            k.role_ids = [x for x in k.role_ids if x != r.id]
    db.delete(r)
    db.commit()
    return {"ok": True}


def _token_role_ids(db: Session, p: Principal, names: list[str]) -> list[str]:
    """Роли для токена: только агенту и только роли доступа (системные роли дают админ-права — нельзя)."""
    if not names:
        return []
    if p.kind != "agent":
        raise HTTPException(422, detail="роли на токене задаются только агентам; пользователю — роли в профиле")
    roles = _roles_by_name(db, names)
    bad = sorted(r.name for r in roles if r.is_system or r.name in CONTENT_ISOLATED_ROLES)
    if bad:
        raise HTTPException(422, detail=f"токену агента назначаются только роли доступа, не системные: {bad}")
    return [r.id for r in roles]


def _key_dict(k: ApiKey, role_names: dict[str, str]) -> dict:
    return {"id": k.id, "prefix": k.prefix, "label": k.label, "revoked": k.revoked, "last_used_at": k.last_used_at,
            "created_at": k.created_at, "roles": [role_names[r] for r in (k.role_ids or []) if r in role_names]}


def _principal_dict(db: Session, p: Principal) -> dict:
    keys = db.scalars(select(ApiKey).where(ApiKey.principal_id == p.id).order_by(ApiKey.created_at)).all()
    role_names = dict(db.execute(select(Role.id, Role.name)).all())
    persona, label = persona_of([r.name for r in p.roles])
    return {"id": p.id, "name": p.name, "kind": p.kind, "display_name": p.display_name, "active": p.active,
            "roles": [r.name for r in p.roles],
            "persona": persona if p.kind == "user" else "agent",
            "persona_label": label if p.kind == "user" else "Агент",
            "access_roles": [r.name for r in p.roles if not r.is_system],
            "has_password": bool(p.password_hash),
            "keys": [_key_dict(k, role_names) for k in keys]}


def _roles_by_name(db: Session, names: list[str]) -> list[Role]:
    found = db.scalars(select(Role).where(Role.name.in_(names))).all() if names else []
    missing = set(names) - {r.name for r in found}
    if missing:
        raise HTTPException(422, detail=f"неизвестные роли: {sorted(missing)}")
    return list(found)


def _guard_last_admin(db: Session, p: Principal, *, removing: bool) -> None:
    admins = [x for x in db.scalars(select(Principal).where(Principal.active.is_(True)))
              if any(r.name == "platform_admin" for r in x.roles)]
    if removing and p in admins and len(admins) == 1:
        raise HTTPException(400, detail="нельзя убрать последнего активного администратора платформы")


@router.get("/principals")
def principals(ctx: RequestContext = Depends(require("manage_users", "manage_acl", "view_security", "view_audit")),
               db: Session = Depends(get_db)):
    return [_principal_dict(db, p) for p in db.scalars(select(Principal).order_by(Principal.kind, Principal.name))]


@router.post("/principals", status_code=201)
def create_principal(body: PrincipalIn, ctx: RequestContext = Depends(require("manage_users")),
                     db: Session = Depends(get_db)):
    if db.scalar(select(Principal).where(Principal.name == body.name)):
        raise HTTPException(409, detail="пользователь или агент с таким именем уже существует")
    if body.kind == "agent" and body.roles:
        raise HTTPException(422, detail="роли агента задаются на его токене (key_roles), а не в профиле")
    p = Principal(name=body.name, kind=body.kind, display_name=body.display_name)
    p.roles = _roles_by_name(db, body.roles)
    key_role_ids = _token_role_ids(db, p, body.key_roles)
    if body.password and body.kind == "user":
        p.password_hash = hash_password(body.password)
    db.add(p)
    db.commit()
    if body.issue_key:
        raw = issue_api_key(db, p, label=body.key_label, role_ids=key_role_ids)  # показывается один раз
        log_event(db, "policy_change", ctx, action="key_issue", decision="allow",
                  reason=f"токен {raw[:8]}… агента {p.name}: роли {body.key_roles or '—'}")
        return {**_principal_dict(db, p), "api_key": raw}
    return _principal_dict(db, p)


@router.patch("/principals/{principal_id}")
def patch_principal(principal_id: str, body: PrincipalPatch, ctx: RequestContext = Depends(require("manage_users")),
                    db: Session = Depends(get_db)):
    p = db.get(Principal, principal_id) or _404("пользователь")
    if body.roles is not None:
        if p.kind == "agent" and body.roles:
            raise HTTPException(422, detail="роли агента задаются на его токене: PATCH /api/v1/admin/keys/{id}")
        _guard_last_admin(db, p, removing="platform_admin" not in body.roles)
        p.roles = _roles_by_name(db, body.roles)
    if body.display_name is not None:
        p.display_name = body.display_name
    if body.active is not None:
        if not body.active:
            if p.id == ctx.principal.id:
                raise HTTPException(400, detail="нельзя заблокировать самого себя")
            _guard_last_admin(db, p, removing=True)
        p.active = body.active
    if body.password is not None:
        if p.kind != "user":
            raise HTTPException(422, detail="пароль задаётся только пользователям")
        p.password_hash = hash_password(body.password)  # старые сессии пользователя становятся недействительны
    db.commit()
    return _principal_dict(db, p)


@router.delete("/principals/{principal_id}")
def delete_principal(principal_id: str, ctx: RequestContext = Depends(require("manage_users")),
                     db: Session = Depends(get_db)):
    p = db.get(Principal, principal_id) or _404("пользователь")
    if p.id == ctx.principal.id:
        raise HTTPException(400, detail="нельзя удалить самого себя")
    _guard_last_admin(db, p, removing=True)
    db.execute(delete(ApiKey).where(ApiKey.principal_id == p.id))
    db.execute(delete(AclRule).where(AclRule.subject_type == "user", AclRule.subject_id == p.id))
    db.delete(p)
    db.commit()
    return {"ok": True}


@router.post("/principals/{principal_id}/keys", status_code=201,
             summary="Выпустить API-ключ (токен); агенту можно сразу задать роли доступа токена")
def new_key(principal_id: str, body: KeyIn | None = None, ctx: RequestContext = Depends(require("manage_users")),
            db: Session = Depends(get_db)):
    p = db.get(Principal, principal_id) or _404("принципал")
    body = body or KeyIn()
    raw = issue_api_key(db, p, label=body.label, role_ids=_token_role_ids(db, p, body.roles))
    log_event(db, "policy_change", ctx, action="key_issue", decision="allow",
              reason=f"токен {raw[:8]}… для {p.name}: роли {body.roles or '—'}")
    return {"api_key": raw, "note": "ключ показывается один раз", "roles": body.roles, "label": body.label}


@router.patch("/keys/{key_id}", summary="Роли доступа и подпись токена агента (применяются к следующему запросу)")
def patch_key(key_id: str, body: KeyPatch, ctx: RequestContext = Depends(require("manage_users")),
              db: Session = Depends(get_db)):
    k = db.get(ApiKey, key_id) or _404("ключ")
    p = db.get(Principal, k.principal_id) or _404("принципал")
    if body.roles is not None:
        before = sorted(_key_dict(k, dict(db.execute(select(Role.id, Role.name)).all()))["roles"])
        k.role_ids = _token_role_ids(db, p, body.roles)
        log_event(db, "policy_change", ctx, action="key_roles", decision="allow",
                  reason=f"токен {k.prefix}… агента {p.name}: роли {before or '—'} → {sorted(body.roles) or '—'}")
    if body.label is not None:
        k.label = body.label or None
    db.commit()
    return _key_dict(k, dict(db.execute(select(Role.id, Role.name)).all()))


@router.delete("/keys/{key_id}")
def revoke_key(key_id: str, ctx: RequestContext = Depends(require("manage_users")), db: Session = Depends(get_db)):
    k = db.get(ApiKey, key_id) or _404("ключ")
    k.revoked = True
    db.commit()
    return {"ok": True}


# ---------------- ACL: правила, матрица, симулятор ----------------

def _subject_id(db: Session, subject_type: str, subject: str) -> str:
    if subject_type == "role":
        r = db.scalar(select(Role).where(Role.name == subject)) or _404("роль")
        if r.name in CONTENT_ISOLATED_ROLES:
            raise HTTPException(400, detail=f"роль {r.name} изолирована от содержимого — используйте отдельную роль")
        return r.id
    p = db.scalar(select(Principal).where(Principal.name == subject, Principal.kind == "user")) or _404("пользователь")
    return p.id


def _rule_dict(db: Session, r: AclRule) -> dict:
    subj = db.get(Role, r.subject_id) if r.subject_type == "role" else db.get(Principal, r.subject_id)
    res = db.get(Source, r.resource_id) if r.resource_type == "source" else db.get(Document, r.resource_id)
    return {"id": r.id, "subject_type": r.subject_type, "subject": subj.name if subj else r.subject_id,
            "resource_type": r.resource_type, "resource_id": r.resource_id,
            "resource": (res.name if r.resource_type == "source" else res.title) if res else None,
            "actions": r.actions, "effect": r.effect, "granted_by": r.granted_by, "created_at": r.created_at}


@router.get("/acl/rules")
def acl_rules(resource_type: str | None = None, resource_id: str | None = None,
              ctx: RequestContext = Depends(require("manage_acl", "view_security", "view_catalog")),
              db: Session = Depends(get_db)):
    stmt = select(AclRule)
    if resource_type:
        stmt = stmt.where(AclRule.resource_type == resource_type)
    if resource_id:
        stmt = stmt.where(AclRule.resource_id == resource_id)
    return [_rule_dict(db, r) for r in db.scalars(stmt.order_by(AclRule.created_at))]


@router.post("/acl/rules", status_code=201, summary="Правило allow/deny на источник или документ")
def add_acl_rule(body: AclRuleIn, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    bad = [a for a in body.actions if a not in RESOURCE_ACTIONS]
    if bad or not body.actions:
        raise HTTPException(422, detail=f"недопустимые действия: {bad or 'пусто'}")
    if body.resource_type == "source":
        if "manage_acl" not in ctx.perms.admin_actions:
            alerts.on_deny(db, ctx, "изменение ACL источника без права manage_acl")
            raise HTTPException(403, detail="права на источник меняет администратор платформы")
        db.get(Source, body.resource_id) or _404("источник")
    else:
        _doc_for_change(db, ctx, body.resource_id, "manage_acl")
    r = AclRule(subject_type=body.subject_type, subject_id=_subject_id(db, body.subject_type, body.subject),
                resource_type=body.resource_type, resource_id=body.resource_id, actions=body.actions,
                effect=body.effect, granted_by=ctx.principal_name)
    db.add(r)
    db.commit()
    log_event(db, "policy_change", ctx, action="acl_add", decision="allow", rule=f"acl:{r.id}",
              reason=f"{body.effect} {','.join(body.actions)} {body.subject_type}:{body.subject} → "
                     f"{body.resource_type}:{body.resource_id}")
    return _rule_dict(db, r)


@router.delete("/acl/rules/{rule_id}")
def delete_acl_rule(rule_id: str, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    r = db.get(AclRule, rule_id) or _404("правило")
    if r.resource_type == "source":
        if "manage_acl" not in ctx.perms.admin_actions:
            raise HTTPException(403, detail="права на источник меняет администратор платформы")
    else:
        _doc_for_change(db, ctx, r.resource_id, "manage_acl")
    db.delete(r)
    db.commit()
    log_event(db, "policy_change", ctx, action="acl_delete", decision="allow", rule=f"acl:{rule_id}")
    return {"ok": True}


@router.get("/acl/matrix", summary="Матрица «роль/пользователь × источник» (allow/deny на поиск и чтение)")
def acl_matrix(ctx: RequestContext = Depends(require("manage_acl", "view_security")), db: Session = Depends(get_db)):
    sources = db.scalars(select(Source).order_by(Source.name)).all()
    rules = db.scalars(select(AclRule)).all()
    doc_rules: Counter = Counter()
    cells: dict[tuple[str, str], dict] = {}
    for r in rules:
        if r.resource_type == "document":
            doc_rules[r.subject_id] += 1
        elif {"search", "read"} & set(r.actions or []):
            prev = cells.get((r.subject_id, r.resource_id))
            if prev is None or r.effect == "deny":  # explicit deny wins
                cells[(r.subject_id, r.resource_id)] = {"effect": r.effect, "rule_id": r.id, "actions": r.actions}
    members: dict[str, list[str]] = {}
    users = db.scalars(select(Principal).where(Principal.kind == "user").order_by(Principal.name)).all()
    for p in users:
        for role in p.roles:
            members.setdefault(role.id, []).append(p.name)
    agent_names = dict(db.execute(select(Principal.id, Principal.name).where(Principal.kind == "agent")).all())
    for k in db.scalars(select(ApiKey).where(ApiKey.revoked.is_(False))):
        for rid in k.role_ids or []:
            if k.principal_id in agent_names:
                members.setdefault(rid, []).append(f"🤖 {agent_names[k.principal_id]} ({k.prefix}…)")
    subjects = []
    for role in db.scalars(select(Role).order_by(Role.is_system, Role.name)):
        if role.name in CONTENT_ISOLATED_ROLES:
            continue
        subjects.append({"type": "role", "id": role.id, "name": role.name, "description": role.description,
                         "is_system": role.is_system, "members": sorted(members.get(role.id, []))})
    for p in users:
        if any(r.name in CONTENT_ISOLATED_ROLES for r in p.roles) and not any(
                (p.id, s.id) in cells for s in sources):
            continue
        subjects.append({"type": "user", "id": p.id, "name": p.name, "description": p.display_name,
                         "is_system": False, "members": []})
    return {
        "sources": [{"id": s.id, "name": s.name, "type": s.type} for s in sources],
        "subjects": [{**sub, "cells": {s.id: cells.get((sub["id"], s.id)) for s in sources},
                      "document_rules": doc_rules.get(sub["id"], 0)} for sub in subjects],
        "isolated_roles": list(CONTENT_ISOLATED_ROLES),
    }


@router.put("/acl/cell", summary="Задать allow/deny (поиск + чтение) субъекта на источник")
def set_acl_cell(body: AclCellIn, ctx: RequestContext = Depends(require("manage_acl")), db: Session = Depends(get_db)):
    sid = _subject_id(db, body.subject_type, body.subject)
    db.get(Source, body.source_id) or _404("источник")
    db.execute(delete(AclRule).where(AclRule.subject_type == body.subject_type, AclRule.subject_id == sid,
                                     AclRule.resource_type == "source", AclRule.resource_id == body.source_id))
    if body.effect:
        db.add(AclRule(subject_type=body.subject_type, subject_id=sid, resource_type="source",
                       resource_id=body.source_id, actions=["search", "read"], effect=body.effect,
                       granted_by=ctx.principal_name))
    db.commit()
    log_event(db, "policy_change", ctx, action="acl_cell", source_id=body.source_id, decision="allow",
              reason=f"{body.subject_type}:{body.subject} → {body.effect or 'снято'}")
    return {"ok": True, "effect": body.effect}


@router.post("/acl/check", summary="Симулятор: что увидит пользователь, токен агента или агент от имени пользователя")
def acl_check(body: AclCheckIn, ctx: RequestContext = Depends(require("manage_acl", "view_security")),
              db: Session = Depends(get_db)):
    if not body.user and not body.key_id:
        raise HTTPException(422, detail="укажите пользователя и/или токен агента")
    token_perms, key = None, None
    if body.key_id:
        key = db.get(ApiKey, body.key_id) or _404("ключ")
        agent_p = db.get(Principal, key.principal_id) or _404("агент")
        token_perms = load_token_permissions(db, agent_p, key)  # None — у токена нет ролей
    u = None
    if body.user:
        u = db.scalar(select(Principal).where(Principal.name == body.user, Principal.kind == "user")) \
            or _404("пользователь")
        perms = on_behalf("agent", load_permissions(db, u))
        perms.scope = token_perms
    else:  # токен без пользователя: только роли токена (без ролей — ничего, deny-by-default)
        perms = token_perms or Permissions(principal=agent_p.name, roles=[])
    names = dict(db.execute(select(Source.id, Source.name)).all())
    docs = db.scalars(select(Document).where(Document.deleted_at.is_(None))).all()
    if body.document_id:
        docs = [d for d in docs if d.id == body.document_id]
    elif body.source_id:
        docs = [d for d in docs if d.source_id == body.source_id]
    out = []
    for d in docs:
        dec = perms.check(body.action, d.source_id, d.id, d.owner_id)
        if dec.allowed and d.blocked:
            dec.allowed, dec.reason, dec.rule = False, "документ заблокирован ИБ", "blocked"
        out.append({"document_id": d.id, "title": d.title, "source": names.get(d.source_id),
                    "allowed": dec.allowed, "reason": dec.reason, "rule": dec.rule})
    out.sort(key=lambda x: (not x["allowed"], x["source"] or "", x["title"]))
    return {"user": u.name if u else None, "key_id": key.id if key else None,
            "roles": [r.name for r in u.roles] if u else perms.roles, "action": body.action,
            "admin_isolated": perms.admin_isolated, "allowed": sum(1 for x in out if x["allowed"]),
            "denied": sum(1 for x in out if not x["allowed"]), "documents": out}


# ---------------- Глобальные DLP-правила (ИБ) ----------------

def _mrule_dict(r: MaskingRule) -> dict:
    return {c: getattr(r, c) for c in (
        "id", "name", "description", "flag_code", "entity_type", "pattern", "flags", "action", "action_param",
        "scope", "priority", "exceptions", "validator", "is_global_safety_net", "severity_if_unflagged",
        "enabled", "is_preset", "updated_at")}


def _validate_rule(spec: RuleSpec):
    res = try_rule(spec, "")
    if not res["ok"] and res["error"]:
        raise HTTPException(422, detail={"error": res["error"], "error_pos": res["error_pos"]})


@router.get("/masking/flags")
def flag_catalog(ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    codes = sorted({c for c in db.scalars(select(MaskingRule.flag_code).where(MaskingRule.owner_doc_id.is_(None)))})
    return [{"code": c, "label": FLAG_LABELS.get(c, c)} for c in codes]


@router.get("/masking/rules")
def list_rules(ctx: RequestContext = Depends(require("manage_masking", "view_security")),
               db: Session = Depends(get_db)):
    return [_mrule_dict(r) for r in db.scalars(select(MaskingRule).where(MaskingRule.owner_doc_id.is_(None))
                                               .order_by(MaskingRule.priority.desc()))]


@router.post("/masking/rules", status_code=201)
def create_rule(body: RuleIn, ctx: RequestContext = Depends(require("manage_masking")), db: Session = Depends(get_db)):
    if db.scalar(select(MaskingRule).where(MaskingRule.name == body.name, MaskingRule.owner_doc_id.is_(None))):
        raise HTTPException(409, detail="правило с таким именем уже есть")
    _validate_rule(RuleSpec(**body.model_dump(exclude={"description"})))
    r = MaskingRule(**body.model_dump(), created_by=ctx.principal_name)
    db.add(r)
    db.commit()
    return _mrule_dict(r)


@router.patch("/masking/rules/{rule_id}")
def patch_rule(rule_id: str, body: RulePatch, ctx: RequestContext = Depends(require("manage_masking")),
               db: Session = Depends(get_db)):
    r = db.get(MaskingRule, rule_id) or _404("правило")
    for f, value in body.model_dump(exclude_unset=True).items():
        setattr(r, f, value)
    _validate_rule(rule_to_spec(r))
    db.commit()
    return _mrule_dict(r)


@router.delete("/masking/rules/{rule_id}")
def delete_rule(rule_id: str, ctx: RequestContext = Depends(require("manage_masking")), db: Session = Depends(get_db)):
    r = db.get(MaskingRule, rule_id) or _404("правило")
    db.delete(r)
    db.commit()
    return {"ok": True}


@router.post("/masking/test", summary="Stateless тестер правила + линтер (образец не сохраняется)")
def test_masking_rule(body: RuleTestIn, ctx: RequestContext = Depends(require("manage_masking", "upload_documents",
                                                                               "manage_flags"))):
    spec = RuleSpec(name="test", **body.model_dump(exclude={"sample"}))
    return try_rule(spec, body.sample)


@router.post("/masking/preview", summary="Применить все глобальные правила к образцу")
def preview_masking(body: PreviewIn, ctx: RequestContext = Depends(require("manage_masking")),
                    db: Session = Depends(get_db)):
    dlp = Dlp(db)
    engine = dlp.engine_global()
    res = engine.apply(body.sample, body.stage)
    return {"before": body.sample, "after": res.text, "hits": [h.as_dict() | {"flag_code": h.flag_code}
                                                               for h in res.hits],
            "errors": res.errors + engine.compile_errors}


@router.get("/masking/stats")
def masking_stats(days: int = 7, ctx: RequestContext = Depends(require("manage_masking", "view_security")),
                  db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(days=days)
    out: dict[str, dict] = {}
    for ev in db.scalars(select(DlpEvent).where(DlpEvent.created_at >= since)):
        e = out.setdefault(ev.rule_name, {"total": 0, "flagged": 0, "unflagged": 0, "ingestion_scan": 0,
                                          "retrieval_output": 0})
        e["total"] += ev.matches_count
        e["flagged" if ev.was_doc_flagged else "unflagged"] += ev.matches_count
        e[ev.stage] = e.get(ev.stage, 0) + ev.matches_count
    return out


@router.get("/documents/{document_id}/owner-check")
def owner_check(document_id: str, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    d = db.get(Document, document_id) or _404("документ")
    return {"can_manage_flags": _can_manage_doc(ctx, d, "manage_flags"),
            "can_manage_acl": _can_manage_doc(ctx, d, "manage_acl"),
            "is_owner": d.owner_id == ctx.principal.id,
            "pending": db.scalar(select(func.count()).select_from(FlagRequest).where(
                FlagRequest.document_id == d.id, FlagRequest.status == "pending",
                or_(FlagRequest.assigned_to == ctx.principal_name, FlagRequest.assigned_to.is_(None))))}
