"""Административный контур: источники, каталог, политика, маскирование, аудит, метрики."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..audit import log_event
from ..db import get_db
from ..ingestion.connectors import CONNECTOR_TYPES, RawDocument
from ..ingestion.pipeline import ingest_document, start_sync
from ..masking.engine import RuleSpec, try_rule
from ..masking.service import load_engine, rule_to_spec
from ..models import (
    ApiKey,
    AuditEvent,
    Chunk,
    Document,
    DocumentVersion,
    Entity,
    Grant,
    MaskingRule,
    Principal,
    Role,
    Source,
    SyncJob,
    principal_roles,
)
from ..policy import ADMIN_ACTIONS, CLASSIFICATIONS, CONTENT_ACTIONS, Permissions, on_behalf
from ..policy.service import load_permissions
from ..security import hash_password, issue_api_key
from .auth import persona_of
from .deps import RequestContext, require
from .schemas import (
    AccessCellIn,
    GrantIn,
    PolicyCheckIn,
    PreviewIn,
    PrincipalIn,
    PrincipalPatch,
    RoleIn,
    RolePatch,
    RuleIn,
    RulePatch,
    RuleTestIn,
    SourceCheck,
    SourceIn,
    SourcePatch,
)

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


# ---------------- Источники ----------------

def _source_dict(db: Session, s: Source) -> dict:
    docs = db.scalar(select(func.count()).select_from(Document).where(Document.source_id == s.id,
                                                                     Document.status == "indexed"))
    errors = db.scalar(select(func.count()).select_from(Document).where(Document.source_id == s.id,
                                                                       Document.status == "error"))
    chunks = db.scalar(select(func.count()).select_from(Chunk).where(Chunk.source_id == s.id))
    job = db.scalar(select(SyncJob).where(SyncJob.source_id == s.id).order_by(SyncJob.created_at.desc()))
    return {
        "id": s.id, "name": s.name, "type": s.type, "config": s.config, "has_secret": bool(s.secret),
        "default_classification": s.default_classification, "schedule": s.schedule, "status": s.status,
        "last_sync_at": s.last_sync_at, "last_error": s.last_error, "documents": docs, "errors": errors,
        "chunks": chunks,
        "last_job": None if job is None else {"id": job.id, "status": job.status, "stats": job.stats,
                                              "error": job.error, "started_at": job.started_at,
                                              "finished_at": job.finished_at},
    }


@router.get("/sources")
def admin_sources(ctx: RequestContext = Depends(require("manage_sources", "view_catalog", "manage_policies")),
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
        return CONNECTOR_TYPES[body.type](body.config, body.secret).check()
    except Exception as exc:  # мастер показывает ошибку пользователю
        return {"ok": False, "detail": str(exc)}


@router.post("/sources", status_code=201)
def create_source(body: SourceIn, ctx: RequestContext = Depends(require("manage_sources")),
                  db: Session = Depends(get_db)):
    if db.scalar(select(Source).where(Source.name == body.name)):
        raise HTTPException(409, detail="источник с таким именем уже есть")
    s = Source(name=body.name, type=body.type, config=body.config, secret=body.secret,
               default_classification=body.default_classification, schedule=body.schedule,
               owner_id=ctx.principal.id)
    db.add(s)
    db.commit()
    if body.sync_now and (body.type != "files" or body.config.get("path")):
        start_sync(db, s)
    return _source_dict(db, s)


@router.patch("/sources/{source_id}")
def patch_source(source_id: str, body: SourcePatch, ctx: RequestContext = Depends(require("manage_sources")),
                 db: Session = Depends(get_db)):
    s = db.get(Source, source_id) or _404("источник")
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(s, field, value)
    db.commit()
    return _source_dict(db, s)


@router.delete("/sources/{source_id}")
def delete_source(source_id: str, ctx: RequestContext = Depends(require("manage_sources")),
                  db: Session = Depends(get_db)):
    s = db.get(Source, source_id) or _404("источник")
    doc_ids = list(db.scalars(select(Document.id).where(Document.source_id == s.id)))
    db.execute(delete(Chunk).where(Chunk.source_id == s.id))
    if doc_ids:
        db.execute(delete(Entity).where(Entity.document_id.in_(doc_ids)))
        db.execute(delete(DocumentVersion).where(DocumentVersion.document_id.in_(doc_ids)))
    db.execute(delete(Document).where(Document.source_id == s.id))
    db.execute(delete(SyncJob).where(SyncJob.source_id == s.id))
    db.execute(delete(Grant).where(Grant.source_id == s.id))
    db.delete(s)
    db.commit()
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
    return [{"id": j.id, "status": j.status, "stats": j.stats, "error": j.error, "created_at": j.created_at,
             "started_at": j.started_at, "finished_at": j.finished_at} for j in jobs]


@router.post("/sources/{source_id}/upload")
async def upload_files(source_id: str, files: list[UploadFile] = File(...),
                       ctx: RequestContext = Depends(require("manage_sources")), db: Session = Depends(get_db)):
    s = db.get(Source, source_id) or _404("источник")
    if s.type != "files":
        raise HTTPException(400, detail="загрузка файлов доступна только для источника типа files")
    masker = load_engine(db)
    results = []
    for f in files:
        data = await f.read()
        if len(data) > 20 * 1024 * 1024:
            results.append({"file": f.filename, "status": "error", "error": "файл больше 20 МБ"})
            continue
        name = f.filename or "upload"
        raw = RawDocument(external_id=f"upload:{name}", title=name.rsplit(".", 1)[0], content=data, filename=name,
                          mime=f.content_type, url=f"upload://{s.name}/{name}",
                          updated_at=datetime.now(UTC), metadata={"origin": "upload", "uploaded_by": ctx.principal_name})
        results.append({"file": name, "status": ingest_document(db, s, raw, masker)})
    s.status, s.last_sync_at = "ready", datetime.now(UTC)
    db.commit()
    log_event(db, "sync", ctx, action="upload", source_id=s.id, status="done",
              data={"files": [r["file"] for r in results], "statuses": [r["status"] for r in results]})
    return results


# ---------------- Каталог знаний ----------------

@router.get("/documents")
def catalog(source_id: str | None = None, status: str | None = None, q: str | None = None,
            limit: int = Query(100, le=500), offset: int = 0,
            ctx: RequestContext = Depends(require("view_catalog", "manage_sources")), db: Session = Depends(get_db)):
    stmt = select(Document, Source.name).join(Source, Source.id == Document.source_id)
    if source_id:
        stmt = stmt.where(Document.source_id == source_id)
    if status:
        stmt = stmt.where(Document.status == status)
    if q:
        stmt = stmt.where(Document.title.ilike(f"%{q}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.execute(stmt.order_by(Document.title).limit(limit).offset(offset)).all()
    chunk_counts = dict(db.execute(select(Chunk.document_id, func.count()).group_by(Chunk.document_id)).all())
    return {"total": total, "items": [{
        "id": d.id, "title": d.title, "source_id": d.source_id, "source": sname, "url": d.url,
        "classification": d.classification, "status": d.status, "version": d.current_version,
        "chunks": chunk_counts.get(d.id, 0), "indexed_at": d.indexed_at, "error": d.error,
        "duplicate_of": d.duplicate_of, "labels": (d.meta or {}).get("labels", []),
    } for d, sname in rows]}


@router.get("/documents/{document_id}")
def document_card(document_id: str, ctx: RequestContext = Depends(require("view_catalog", "manage_sources")),
                  db: Session = Depends(get_db)):
    d = db.get(Document, document_id) or _404("документ")
    entities = db.scalars(select(Entity).where(Entity.document_id == d.id)).all()
    card = {
        "id": d.id, "title": d.title, "source_id": d.source_id, "url": d.url, "mime": d.mime,
        "classification": d.classification, "status": d.status, "error": d.error, "meta": d.meta,
        "content_hash": d.content_hash, "duplicate_of": d.duplicate_of, "indexed_at": d.indexed_at,
        "versions": [{"version": v.version, "content_hash": v.content_hash[:12], "chars": v.chars,
                      "masking_hits": v.masking_hits, "created_at": v.created_at} for v in d.versions],
        "entities": [{"type": e.type, "value": e.value, "count": e.count} for e in entities],
    }
    # администрирование ≠ чтение знаний: содержимое только при наличии права read
    decision = ctx.perms.check("read", d.source_id, d.classification)
    if decision.allowed:
        chunks = db.scalars(select(Chunk).where(Chunk.document_id == d.id).order_by(Chunk.position)).all()
        masker = load_engine(db)
        card["chunks"] = [{"position": c.position, "heading": c.heading, "text": masker.apply(c.text, "output").text,
                           "embedding_model": c.embedding_model} for c in chunks]
    else:
        card["chunks"] = None
        card["content_hidden_reason"] = decision.reason
    return card


# ---------------- Политика: роли, гранты, принципалы, ключи ----------------

def _role_dict(r: Role) -> dict:
    return {"id": r.id, "name": r.name, "description": r.description, "is_system": r.is_system,
            "admin_actions": r.admin_actions,
            "grants": [{"id": g.id, "source_id": g.source_id, "actions": g.actions,
                        "max_classification": g.max_classification} for g in r.grants]}


def _validate_grant(g: GrantIn, db: Session):
    bad = [a for a in g.actions if a not in CONTENT_ACTIONS]
    if bad:
        raise HTTPException(422, detail=f"неизвестные действия: {bad}")
    if g.source_id and not db.get(Source, g.source_id):
        raise HTTPException(422, detail="источник не найден")


@router.get("/roles")
def roles(ctx: RequestContext = Depends(require("manage_policies", "view_audit")), db: Session = Depends(get_db)):
    return [_role_dict(r) for r in db.scalars(select(Role).order_by(Role.name))]


@router.post("/roles", status_code=201)
def create_role(body: RoleIn, ctx: RequestContext = Depends(require("manage_policies")), db: Session = Depends(get_db)):
    if db.scalar(select(Role).where(Role.name == body.name)):
        raise HTTPException(409, detail="роль уже существует")
    bad = [a for a in body.admin_actions if a not in ADMIN_ACTIONS]
    if bad:
        raise HTTPException(422, detail=f"неизвестные админ-действия: {bad}")
    r = Role(name=body.name, description=body.description, admin_actions=body.admin_actions)
    for g in body.grants:
        _validate_grant(g, db)
        r.grants.append(Grant(**g.model_dump()))
    db.add(r)
    db.commit()
    return _role_dict(r)


@router.patch("/roles/{role_id}")
def patch_role(role_id: str, body: RolePatch, ctx: RequestContext = Depends(require("manage_policies")),
               db: Session = Depends(get_db)):
    r = db.get(Role, role_id) or _404("роль")
    if body.admin_actions is not None:
        bad = [a for a in body.admin_actions if a not in ADMIN_ACTIONS]
        if bad:
            raise HTTPException(422, detail=f"неизвестные админ-действия: {bad}")
        r.admin_actions = body.admin_actions
    if body.description is not None:
        r.description = body.description
    db.commit()
    return _role_dict(r)


@router.delete("/roles/{role_id}")
def delete_role(role_id: str, ctx: RequestContext = Depends(require("manage_policies")), db: Session = Depends(get_db)):
    r = db.get(Role, role_id) or _404("роль")
    if r.is_system:
        raise HTTPException(400, detail="системную роль удалить нельзя")
    db.execute(delete(principal_roles).where(principal_roles.c.role_id == r.id))
    db.delete(r)
    db.commit()
    return {"ok": True}


@router.post("/roles/{role_id}/grants", status_code=201)
def add_grant(role_id: str, body: GrantIn, ctx: RequestContext = Depends(require("manage_policies")),
              db: Session = Depends(get_db)):
    r = db.get(Role, role_id) or _404("роль")
    _validate_grant(body, db)
    r.grants.append(Grant(**body.model_dump()))
    db.commit()
    return _role_dict(r)


@router.delete("/grants/{grant_id}")
def delete_grant(grant_id: str, ctx: RequestContext = Depends(require("manage_policies")), db: Session = Depends(get_db)):
    g = db.get(Grant, grant_id) or _404("грант")
    db.delete(g)
    db.commit()
    return {"ok": True}


def _principal_dict(db: Session, p: Principal) -> dict:
    keys = db.scalars(select(ApiKey).where(ApiKey.principal_id == p.id)).all()
    persona, label = persona_of([r.name for r in p.roles])
    return {"id": p.id, "name": p.name, "kind": p.kind, "display_name": p.display_name, "active": p.active,
            "roles": [r.name for r in p.roles],
            "persona": persona if p.kind == "user" else "agent",
            "persona_label": label if p.kind == "user" else "Агент",
            "access_roles": [r.name for r in p.roles if not r.is_system],
            "has_password": bool(p.password_hash),
            "keys": [{"id": k.id, "prefix": k.prefix, "revoked": k.revoked, "last_used_at": k.last_used_at}
                     for k in keys]}


def _roles_by_name(db: Session, names: list[str]) -> list[Role]:
    found = db.scalars(select(Role).where(Role.name.in_(names))).all() if names else []
    missing = set(names) - {r.name for r in found}
    if missing:
        raise HTTPException(422, detail=f"неизвестные роли: {sorted(missing)}")
    return list(found)


def _active_admins(db: Session) -> list[Principal]:
    return [p for p in db.scalars(select(Principal).where(Principal.active.is_(True)))
            if any(r.name == "platform_admin" for r in p.roles)]


def _guard_last_admin(db: Session, p: Principal, *, removing: bool) -> None:
    admins = _active_admins(db)
    if removing and p in admins and len(admins) == 1:
        raise HTTPException(400, detail="нельзя убрать последнего активного администратора платформы")


@router.get("/principals")
def principals(ctx: RequestContext = Depends(require("manage_users", "manage_policies", "view_audit")),
               db: Session = Depends(get_db)):
    return [_principal_dict(db, p) for p in db.scalars(select(Principal).order_by(Principal.kind, Principal.name))]


@router.post("/principals", status_code=201)
def create_principal(body: PrincipalIn, ctx: RequestContext = Depends(require("manage_users")),
                     db: Session = Depends(get_db)):
    if db.scalar(select(Principal).where(Principal.name == body.name)):
        raise HTTPException(409, detail="пользователь или агент с таким именем уже существует")
    if body.kind == "agent" and body.roles:
        raise HTTPException(422, detail="агенту роли не назначаются: он получает права пользователя (X-On-Behalf-Of)")
    p = Principal(name=body.name, kind=body.kind, display_name=body.display_name)
    p.roles = _roles_by_name(db, body.roles)
    if body.password and body.kind == "user":
        p.password_hash = hash_password(body.password)
    db.add(p)
    db.commit()
    out = _principal_dict(db, p)
    if body.issue_key:
        out["api_key"] = issue_api_key(db, p)  # показывается один раз
    return out


@router.patch("/principals/{principal_id}")
def patch_principal(principal_id: str, body: PrincipalPatch, ctx: RequestContext = Depends(require("manage_users")),
                    db: Session = Depends(get_db)):
    p = db.get(Principal, principal_id) or _404("пользователь")
    if body.roles is not None:
        if p.kind == "agent" and body.roles:
            raise HTTPException(422, detail="агенту роли не назначаются: он получает права пользователя")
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
    db.delete(p)
    db.commit()
    return {"ok": True}


@router.post("/principals/{principal_id}/keys", status_code=201)
def new_key(principal_id: str, ctx: RequestContext = Depends(require("manage_users")), db: Session = Depends(get_db)):
    p = db.get(Principal, principal_id) or _404("принципал")
    return {"api_key": issue_api_key(db, p), "note": "ключ показывается один раз"}


@router.delete("/keys/{key_id}")
def revoke_key(key_id: str, ctx: RequestContext = Depends(require("manage_users")), db: Session = Depends(get_db)):
    k = db.get(ApiKey, key_id) or _404("ключ")
    k.revoked = True
    db.commit()
    return {"ok": True}


@router.get("/policy/matrix")
def policy_matrix(ctx: RequestContext = Depends(require("manage_policies", "manage_users", "view_audit")),
                  db: Session = Depends(get_db)):
    sources = db.scalars(select(Source).order_by(Source.name)).all()
    out = []
    for r in db.scalars(select(Role).order_by(Role.name)):
        cells = {}
        for s in sources:
            cell = {}
            for g in r.grants:
                if g.source_id in (None, s.id):
                    for a in g.actions:
                        prev = cell.get(a)
                        if prev is None or CLASSIFICATIONS.index(prev) < CLASSIFICATIONS.index(g.max_classification):
                            cell[a] = g.max_classification
            cells[s.id] = cell
        out.append({"role": r.name, "role_id": r.id, "admin_actions": r.admin_actions, "cells": cells})
    return {"sources": [{"id": s.id, "name": s.name, "type": s.type} for s in sources],
            "actions": list(CONTENT_ACTIONS), "classifications": list(CLASSIFICATIONS), "roles": out}


def _access_levels(r: Role, source_ids: list[str]) -> dict[str, str | None]:
    """Упрощённое представление: уровень на источник, если роль даёт поиск/чтение/ответ (полный доступ)."""
    out: dict[str, str | None] = {}
    for sid in source_ids:
        best = None
        for g in r.grants:
            if g.source_id in (None, sid) and set(CONTENT_ACTIONS) <= set(g.actions or []):
                if best is None or CLASSIFICATIONS.index(g.max_classification) > CLASSIFICATIONS.index(best):
                    best = g.max_classification
        out[sid] = best
    return out


@router.get("/policy/access", summary="Простая матрица: роль доступа × источник → потолок классификации")
def access_matrix(ctx: RequestContext = Depends(require("manage_policies", "manage_users", "view_audit")),
                  db: Session = Depends(get_db)):
    sources = db.scalars(select(Source).order_by(Source.name)).all()
    sids = [s.id for s in sources]
    members: dict[str, list[str]] = {}
    for p in db.scalars(select(Principal).where(Principal.kind == "user")):
        for r in p.roles:
            members.setdefault(r.id, []).append(p.name)
    roles = [{"id": r.id, "name": r.name, "description": r.description, "levels": _access_levels(r, sids),
              "members": sorted(members.get(r.id, []))}
             for r in db.scalars(select(Role).where(Role.is_system.is_(False)).order_by(Role.name))]
    system = [{"id": r.id, "name": r.name, "description": r.description, "admin_actions": r.admin_actions,
               "members": sorted(members.get(r.id, []))}
              for r in db.scalars(select(Role).where(Role.is_system.is_(True)).order_by(Role.name))]
    return {"sources": [{"id": s.id, "name": s.name, "type": s.type,
                         "default_classification": s.default_classification} for s in sources],
            "classifications": list(CLASSIFICATIONS), "roles": roles, "system_roles": system}


@router.put("/policy/access", summary="Задать доступ роли к источнику (поиск+чтение+ответ до уровня)")
def set_access(body: AccessCellIn, ctx: RequestContext = Depends(require("manage_policies")),
               db: Session = Depends(get_db)):
    r = db.get(Role, body.role_id) or _404("роль")
    if r.is_system:
        raise HTTPException(400, detail="системные роли не дают доступа к содержимому — используйте роль доступа")
    db.get(Source, body.source_id) or _404("источник")
    all_ids = list(db.scalars(select(Source.id)))
    # глобальный грант (на все источники) раскладываем по источникам, чтобы менять одну клетку
    for g in [g for g in r.grants if g.source_id is None]:
        for sid in all_ids:
            r.grants.append(Grant(source_id=sid, actions=list(g.actions), max_classification=g.max_classification))
        r.grants.remove(g)
    for g in [g for g in r.grants if g.source_id == body.source_id]:
        r.grants.remove(g)
    if body.level:
        r.grants.append(Grant(source_id=body.source_id, actions=list(CONTENT_ACTIONS),
                              max_classification=body.level))
    db.commit()
    log_event(db, "policy_change", ctx, action="set_access", source_id=body.source_id, decision="allow",
              reason=f"роль {r.name}: {body.level or 'нет доступа'}", rule=f"role:{r.name}")
    return {"role_id": r.id, "levels": _access_levels(r, all_ids)}


@router.post("/policy/check")
def policy_check(body: PolicyCheckIn, ctx: RequestContext = Depends(require("manage_policies", "manage_users",
                                                                              "view_audit")),
                 db: Session = Depends(get_db)):
    p = db.scalar(select(Principal).where(Principal.name == body.principal)) or _404("принципал")
    perms = load_permissions(db, p) if p.kind == "user" else Permissions(principal=p.name, roles=[])
    if body.on_behalf_of:
        u = db.scalar(select(Principal).where(Principal.name == body.on_behalf_of)) or _404("пользователь")
        perms = on_behalf(p.name, load_permissions(db, u))
    names = dict(db.execute(select(Source.id, Source.name)).all())
    effective = [{"source_id": sid, "source": names.get(sid), "action": a, "max_classification": CLASSIFICATIONS[lvl]}
                 for a in CONTENT_ACTIONS for sid, lvl in perms.sources_for(a).items()]
    result = {"principal": perms.principal, "roles": perms.roles, "admin_actions": sorted(perms.admin_actions),
              "effective": effective}
    if body.source_id or body.action in ADMIN_ACTIONS:
        d = perms.check(body.action, body.source_id, body.classification)
        result["decision"] = {"allowed": d.allowed, "reason": d.reason, "rule": d.rule}
    return result


# ---------------- Обфускация ----------------

def _rule_dict(r: MaskingRule) -> dict:
    return {c: getattr(r, c) for c in ("id", "name", "description", "entity_type", "pattern", "flags", "action",
                                       "action_param", "scope", "priority", "exceptions", "validator", "enabled",
                                       "is_preset", "updated_at")}


def _validate_rule(spec: RuleSpec):
    res = try_rule(spec, "")
    if not res["ok"] and res["error"]:
        raise HTTPException(422, detail={"error": res["error"], "error_pos": res["error_pos"]})


@router.get("/masking/rules")
def list_rules(ctx: RequestContext = Depends(require("manage_masking", "view_audit")), db: Session = Depends(get_db)):
    return [_rule_dict(r) for r in db.scalars(select(MaskingRule).order_by(MaskingRule.priority.desc()))]


@router.post("/masking/rules", status_code=201)
def create_rule(body: RuleIn, ctx: RequestContext = Depends(require("manage_masking")), db: Session = Depends(get_db)):
    if db.scalar(select(MaskingRule).where(MaskingRule.name == body.name)):
        raise HTTPException(409, detail="правило с таким именем уже есть")
    _validate_rule(RuleSpec(**body.model_dump(exclude={"description"})))
    r = MaskingRule(**body.model_dump())
    db.add(r)
    db.commit()
    return _rule_dict(r)


@router.patch("/masking/rules/{rule_id}")
def patch_rule(rule_id: str, body: RulePatch, ctx: RequestContext = Depends(require("manage_masking")),
               db: Session = Depends(get_db)):
    r = db.get(MaskingRule, rule_id) or _404("правило")
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(r, field, value)
    _validate_rule(rule_to_spec(r))
    db.commit()
    return _rule_dict(r)


@router.delete("/masking/rules/{rule_id}")
def delete_rule(rule_id: str, ctx: RequestContext = Depends(require("manage_masking")), db: Session = Depends(get_db)):
    r = db.get(MaskingRule, rule_id) or _404("правило")
    db.delete(r)
    db.commit()
    return {"ok": True}


@router.post("/masking/test", summary="Тестер правила: до → после (образец не сохраняется)")
def test_masking_rule(body: RuleTestIn, ctx: RequestContext = Depends(require("manage_masking"))):
    spec = RuleSpec(name="test", **body.model_dump(exclude={"sample"}))
    return try_rule(spec, body.sample)


@router.post("/masking/preview", summary="Применить все активные правила к образцу")
def preview_masking(body: PreviewIn, ctx: RequestContext = Depends(require("manage_masking")),
                    db: Session = Depends(get_db)):
    engine = load_engine(db)
    res = engine.apply(body.sample, body.stage)
    return {"before": body.sample, "after": res.text, "hits": [h.as_dict() for h in res.hits],
            "errors": res.errors + engine.compile_errors}


@router.get("/masking/stats")
def masking_stats(days: int = 7, ctx: RequestContext = Depends(require("manage_masking", "view_audit")),
                  db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(days=days)
    stats: dict[str, Counter] = defaultdict(Counter)
    for ev in db.scalars(select(AuditEvent).where(AuditEvent.event_type == "masking", AuditEvent.ts >= since)):
        stage = (ev.data or {}).get("stage", "?")
        for rule, cnt in (ev.data or {}).get("counts", {}).items():
            stats[rule][stage] += cnt
    return {rule: dict(c) for rule, c in stats.items()}


# ---------------- Аудит и метрики ----------------

@router.get("/audit")
def audit(event_type: str | None = None, agent: str | None = None, user: str | None = None,
          decision: str | None = None, request_id: str | None = None,
          limit: int = Query(100, le=1000), offset: int = 0,
          ctx: RequestContext = Depends(require("view_audit")), db: Session = Depends(get_db)):
    stmt = select(AuditEvent)
    for col, val in ((AuditEvent.event_type, event_type), (AuditEvent.agent, agent), (AuditEvent.user, user),
                     (AuditEvent.decision, decision), (AuditEvent.request_id, request_id)):
        if val:
            stmt = stmt.where(col == val)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(limit).offset(offset)).all()
    return {"total": total, "items": [{c: getattr(e, c) for c in (
        "id", "ts", "request_id", "event_type", "principal", "agent", "user", "roles", "client_id", "action",
        "source_id", "document_id", "decision", "reason", "rule", "status", "latency_ms", "tokens", "data")}
        for e in rows]}


@router.get("/metrics/summary")
def metrics_summary(days: int = Query(7, ge=1, le=90),
                    ctx: RequestContext = Depends(require("view_audit", "view_catalog")),
                    db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(days=days)
    events = db.scalars(select(AuditEvent).where(AuditEvent.ts >= since).order_by(AuditEvent.id)).all()
    names = dict(db.execute(select(Source.id, Source.name)).all())
    titles = dict(db.execute(select(Document.id, Document.title)).all())

    req = [e for e in events if e.event_type == "api_request" and e.action in ("search", "answer", "read")]
    by_agent = Counter(e.agent or "(прямой доступ)" for e in req)
    by_user = Counter(e.user or "(без пользователя)" for e in req)
    by_source: Counter = Counter()
    top_docs: Counter = Counter()
    hidden_total = 0
    for e in events:
        if e.event_type == "retrieval":
            hidden_total += (e.data or {}).get("hidden_by_policy", 0)
            for r in (e.data or {}).get("results", []):
                by_source[names.get(r.get("source_id"), r.get("source_id"))] += 1
                top_docs[r.get("document_id")] += 1
    decisions = [e for e in events if e.event_type == "policy_decision"]
    denies = [e for e in decisions if e.decision == "deny"]
    masking: Counter = Counter()
    masking_by_stage: Counter = Counter()
    for e in events:
        if e.event_type == "masking":
            for rule, cnt in (e.data or {}).get("counts", {}).items():
                masking[rule] += cnt
                masking_by_stage[(e.data or {}).get("stage", "?")] += cnt
    gens = [e for e in events if e.event_type == "generation"]
    answered = [e for e in gens if e.status in ("answered", "answered_without_citations")]
    with_cit = [e for e in gens if (e.data or {}).get("citations")]
    no_answer = [e for e in gens if e.status == "no_answer"]
    fb = [e for e in events if e.event_type == "feedback"]
    useful = sum(1 for e in fb if (e.data or {}).get("useful"))
    unanswered = Counter((e.data or {}).get("query") for e in req if e.status == "no_answer")
    lat = [e.latency_ms for e in req if e.latency_ms is not None]
    timeline: dict[str, Counter] = defaultdict(Counter)
    req_ids = {e.id for e in req}
    for e in events:
        day = e.ts.strftime("%Y-%m-%d") if e.ts else "?"
        if e.id in req_ids:
            timeline[day]["requests"] += 1
        if e.event_type == "policy_decision" and e.decision == "deny":
            timeline[day]["denies"] += 1
        if e.event_type == "masking":
            timeline[day]["masking"] += sum((e.data or {}).get("counts", {}).values())

    def pct(a, b):
        return round(100 * a / b, 1) if b else 0.0

    return {
        "period_days": days,
        "volume": {
            "requests": len(req),
            "unique_agents": len({e.agent for e in req if e.agent}),
            "unique_users": len({e.user for e in req if e.user}),
            "documents": db.scalar(select(func.count()).select_from(Document).where(Document.status == "indexed")),
            "chunks": db.scalar(select(func.count()).select_from(Chunk)),
            "sources": len(names),
        },
        "by_agent": by_agent.most_common(20),
        "by_user": by_user.most_common(20),
        "by_source": by_source.most_common(20),
        "popularity": {
            "top_documents": [(titles.get(d, d), n) for d, n in top_docs.most_common(10)],
            "unanswered_questions": [(q, n) for q, n in unanswered.most_common(10) if q],
        },
        "security": {
            "decisions": len(decisions),
            "denies": len(denies),
            "deny_rate_pct": pct(len(denies), len(decisions)),
            "deny_reasons": Counter(e.reason for e in denies).most_common(10),
            "masking_by_rule": masking.most_common(),
            "masking_by_stage": dict(masking_by_stage),
            "hidden_by_policy": hidden_total,
        },
        "quality": {
            "answers": len(gens),
            "with_citations_pct": pct(len(with_cit), len(gens)),
            "no_answer_pct": pct(len(no_answer), len(gens)),
            "answered_pct": pct(len(answered), len(gens)),
            "feedback": {"useful": useful, "not_useful": len(fb) - useful},
            "avg_latency_ms": round(sum(lat) / len(lat), 1) if lat else 0,
            "tokens": sum(e.tokens or 0 for e in gens),
        },
        "timeline": [{"day": d, **c} for d, c in sorted(timeline.items())],
    }


def _404(what: str):
    raise HTTPException(404, detail=f"{what} не найден(а)")
