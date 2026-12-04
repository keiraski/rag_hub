"""Контур для ИИ-агентов: retrieve (Tri-Hybrid подборка с цитатами), answer (ответ Claude с цитатами), документ,
граф сущностей, источники, обратная связь. Все права — пользователя (агент своих прав не имеет); всё, что
уходит наружу, проходит DLP на лету; каждый запрос пишет спаны этапов, usage и решения политики."""
from __future__ import annotations

import re
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import alerts
from ..audit import log_event
from ..db import get_db
from ..ingestion.normalize import PAGE_MARK, strip_page_marks
from ..masking.service import Dlp
from ..models import Document, DocumentUsageEvent, DocumentVersion, Entity, EntityMention, Source
from ..policy import CONTENT_ACTIONS
from ..policy.service import active_documents, allowed_document_ids
from ..rag.answer import generate
from ..retrieval import graph as graph_mod
from ..retrieval.hybrid import SearchOutcome, hit_to_dict, tri_hybrid_search
from .auth import persona_of
from .deps import RequestContext, get_context
from .schemas import (
    AnswerRequest,
    AnswerResponse,
    FeedbackRequest,
    GraphExploreRequest,
    RetrieveRequest,
    RetrieveResponse,
)

router = APIRouter(prefix="/api/v1", tags=["agents"])
ISOLATION = "admin_content_isolation"


# ---------------- общие шаги конвейера выдачи ----------------

def _isolation_guard(db: Session, ctx: RequestContext, action: str, document_id: str | None = None) -> None:
    """platform_admin без отдельной роли чтения: 403 + запись в аудит + 🟠 в «Светофоре»."""
    if not ctx.perms.admin_isolated:
        return
    log_event(db, "policy_decision", ctx, action=action, document_id=document_id, decision="deny", rule=ISOLATION,
              reason="администратор платформы не имеет доступа к содержимому без отдельной роли чтения")
    alerts.admin_probe(db, ctx, document_id)
    log_event(db, "api_request", ctx, action=action, status="denied", document_id=document_id,
              latency_ms=round((time.perf_counter() - ctx.started) * 1000, 1), data={"spans_ms": ctx.spans})
    raise HTTPException(403, detail=f"{ISOLATION}: администратор платформы получает содержимое только через "
                                    "отдельную роль чтения")


def _prepare_query(db: Session, ctx: RequestContext, dlp: Dlp, raw: str) -> str:
    marker = alerts.detect_injection(raw)
    if marker:
        alerts.injection_probe(db, ctx, marker)
    return dlp.mask(raw, None, "query_log")


def _resolve(db: Session, ctx: RequestContext, action: str, source_ids: list[str] | None) -> tuple[list[str], dict]:
    t = time.perf_counter()
    docs = allowed_document_ids(db, ctx.perms, action, source_ids)
    total = db.scalar(select(func.count()).select_from(Document).where(active_documents())) or 0
    ctx.span("rbac", t)
    if not docs:
        decision, rule = "deny", "default-deny"
        reason = "нет разрешённых документов (deny-by-default)"
    elif len(docs) < total:
        decision, rule = "partial_deny", "acl"
        reason = f"разрешено документов: {len(docs)} из {total}"
    else:
        decision, rule, reason = "allow", "acl", f"разрешены все {total} документов"
    log_event(db, "policy_decision", ctx, action=action, decision="deny" if decision == "deny" else "allow",
              reason=reason, rule=rule, data={"policy_decision": decision, "allowed_documents": len(docs),
                                              "active_documents": total})
    if decision == "deny":
        alerts.on_deny(db, ctx, reason)
    return docs, {"decision": decision, "allowed_documents": len(docs), "rule": rule, "reason": reason}


def _mask_hits(db: Session, dlp: Dlp, hits) -> None:
    docs = {d.id: d for d in db.scalars(select(Document).where(Document.id.in_({h.document_id for h in hits})))}
    for h in hits:
        d = docs[h.document_id]
        h.text = dlp.mask(h.text, d, "chunk_text")
        h.title = dlp.mask(h.title, d, "metadata")


def _entities_for(db: Session, dlp: Dlp, chunk_ids: list[str]) -> dict[str, list[dict]]:
    """Сущности графа во фрагментах; имена тоже проходят DLP (правила могли измениться после индексации)."""
    out: dict[str, list[dict]] = {}
    if not chunk_ids:
        return out
    for cid, name, etype in db.execute(select(EntityMention.chunk_id, Entity.display_name, Entity.entity_type)
                                       .join(Entity, Entity.id == EntityMention.entity_id)
                                       .where(EntityMention.chunk_id.in_(chunk_ids))).all():
        lst = out.setdefault(cid, [])
        if len(lst) < 6:
            lst.append({"entity": dlp.mask(name, None, "metadata"), "type": etype})
    return out


def _record_usage(db: Session, ctx: RequestContext, outcome: SearchOutcome) -> None:
    for pos, h in enumerate(outcome.hits, 1):
        best = min(h.ranks, key=h.ranks.get) if h.ranks else "bm25"
        db.add(DocumentUsageEvent(request_id=ctx.request_id, document_id=h.document_id, title_snapshot=h.title[:500],
                                  source_id=h.source_id, chunk_id=h.chunk_id, channel=best, rank_pos=pos,
                                  score=h.score, was_permitted=True, user=ctx.user, agent=ctx.agent))
    for pos, d in enumerate(outcome.denied_documents, 1):
        db.add(DocumentUsageEvent(request_id=ctx.request_id, document_id=d["document_id"],
                                  title_snapshot=d["title"][:500], source_id=d["source_id"], channel="bm25",
                                  rank_pos=pos, score=d["score"], was_permitted=False, user=ctx.user, agent=ctx.agent))
    db.commit()


def _finish(db: Session, ctx: RequestContext, action: str, status: str, **data) -> float:
    latency = round((time.perf_counter() - ctx.started) * 1000, 1)
    ctx.spans["total"] = latency
    log_event(db, "api_request", ctx, action=action, status=status, latency_ms=latency,
              tokens=data.pop("tokens", None), data={"spans_ms": dict(ctx.spans), **data})
    return latency


def _retrieve(db: Session, ctx: RequestContext, body: RetrieveRequest, action: str):
    dlp = Dlp(db)
    q = _prepare_query(db, ctx, dlp, body.query)
    _isolation_guard(db, ctx, action)
    docs, policy = _resolve(db, ctx, "search", body.source_ids)
    if not docs:
        return dlp, q, None, policy
    outcome = tri_hybrid_search(db, q, docs, body.top_k, body.strategy, body.use_graph)
    for k, v in outcome.spans_ms.items():
        if k != "search_total":
            ctx.spans[k] = v
    t = time.perf_counter()
    _mask_hits(db, dlp, outcome.hits)
    ctx.span("dlp", t)
    _record_usage(db, ctx, outcome)
    log_event(db, "retrieval", ctx, action=action, data={"query": q, **outcome.summary()})
    return dlp, q, outcome, policy


# ---------------- эндпоинты ----------------

@router.get("/me", summary="Кто я и какие у меня эффективные права")
def me(ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    persona, label = persona_of([r.name for r in ctx.principal.roles]) if ctx.principal.kind == "user" \
        else ("agent", "Агент")
    sources = _visible_sources(db, ctx)
    return {"principal": ctx.principal_name, "kind": ctx.principal.kind, "agent": ctx.agent, "user": ctx.user,
            "display_name": ctx.principal.display_name, "persona": persona, "persona_label": label,
            "roles": ctx.perms.roles, "admin_actions": sorted(ctx.perms.admin_actions),
            "token": ({"prefix": ctx.api_key.prefix, "label": ctx.api_key.label, "roles": ctx.token_roles}
                      if ctx.api_key is not None and ctx.principal.kind == "agent" else None),
            "access_mode": _access_mode(ctx),
            "content_isolated": ctx.perms.admin_isolated, "sources": sources}


def _access_mode(ctx: RequestContext) -> str:
    if ctx.principal.kind != "agent":
        return "user"
    if ctx.user:
        return "user∩token" if ctx.token_roles else "on_behalf_of_user"
    return "token_roles" if ctx.token_roles else "no_access"


def _visible_sources(db: Session, ctx: RequestContext) -> list[dict]:
    if ctx.perms.admin_isolated:
        return []
    names = dict(db.execute(select(Source.id, Source.name)).all())
    out = []
    for action in CONTENT_ACTIONS:
        docs = allowed_document_ids(db, ctx.perms, action)
        counts = dict(db.execute(select(Document.source_id, func.count()).where(Document.id.in_(docs))
                                 .group_by(Document.source_id)).all()) if docs else {}
        for sid, n in counts.items():
            entry = next((e for e in out if e["source_id"] == sid), None)
            if entry is None:
                entry = {"source_id": sid, "name": names.get(sid), "actions": [], "documents": n}
                out.append(entry)
            entry["actions"].append(action)
            entry["documents"] = max(entry["documents"], n)
    return sorted(out, key=lambda e: e["name"] or "")


@router.get("/sources", summary="Источники, доступные действующему пользователю")
def list_sources(ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    vis = {e["source_id"]: e for e in _visible_sources(db, ctx)}
    rows = db.scalars(select(Source).where(Source.id.in_(list(vis)))).all() if vis else []
    return [{"id": s.id, "name": s.name, "type": s.type, "status": s.status, "last_sync_at": s.last_sync_at,
             "documents": vis[s.id]["documents"], "actions": vis[s.id]["actions"]} for s in rows]


@router.post("/retrieve", response_model=RetrieveResponse,
             summary="Tri-Hybrid поиск: очищенная подборка фрагментов с цитатами, страницами и связями графа")
def retrieve(body: RetrieveRequest, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    dlp, q, outcome, policy = _retrieve(db, ctx, body, "retrieve")
    if outcome is None:
        dlp.flush(db, ctx)
        latency = _finish(db, ctx, "retrieve", "denied", query=q, policy_decision="deny", chunks_returned=0)
        return RetrieveResponse(request_id=ctx.request_id, query=q, strategy="none", policy=policy, results=[],
                                dlp=dict(dlp.counts), spans_ms=ctx.spans, latency_ms=latency)
    ents = _entities_for(db, dlp, [h.chunk_id for h in outcome.hits])
    results = [{**hit_to_dict(h), "entities": ents.get(h.chunk_id, [])} for h in outcome.hits]
    counts = dict(dlp.counts)
    dlp.flush(db, ctx)
    latency = _finish(db, ctx, "retrieve", "ok", query=q, strategy=outcome.strategy,
                      policy_decision=policy["decision"], chunks_returned=len(results),
                      top_score=outcome.hits[0].score if outcome.hits else None)
    return RetrieveResponse(request_id=ctx.request_id, query=q, strategy=outcome.strategy,
                            fallback_reason=outcome.fallback_reason, policy=policy, results=results, dlp=counts,
                            spans_ms=ctx.spans, latency_ms=latency)


@router.post("/search", response_model=RetrieveResponse, summary="Синоним /retrieve (совместимость)")
def search(body: RetrieveRequest, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    return retrieve(body, ctx, db)


@router.post("/answer", response_model=AnswerResponse,
             summary="Ответ Claude по подборке (опционально; основной контракт — /retrieve)")
def answer(body: AnswerRequest, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    req = RetrieveRequest(query=body.question, top_k=body.top_k, source_ids=body.source_ids, use_graph=body.use_graph)
    dlp, q, outcome, policy = _retrieve(db, ctx, req, "answer")
    if outcome is None:
        dlp.flush(db, ctx)
        latency = _finish(db, ctx, "answer", "denied", query=q, policy_decision="deny", chunks_returned=0)
        return AnswerResponse(request_id=ctx.request_id, question=q, status="denied", citations=[], model=None,
                              usage={}, strategy=None, policy=policy, spans_ms=ctx.spans, latency_ms=latency,
                              answer="Нет доступа: у вас нет прав ни на один документ базы знаний.")
    result = generate(db, ctx, q, outcome.hits, dlp)
    dlp.flush(db, ctx)
    latency = _finish(db, ctx, "answer", result["status"], query=q, strategy=outcome.strategy,
                      policy_decision=policy["decision"], chunks_returned=len(outcome.hits),
                      citations=len(result["citations"]), tokens=(result.get("usage") or {}).get("total_tokens"),
                      top_score=outcome.hits[0].score if outcome.hits else None)
    return AnswerResponse(request_id=ctx.request_id, question=q, strategy=outcome.strategy, policy=policy,
                          spans_ms=ctx.spans, latency_ms=latency, **result)


def _page_section(text: str, page: int) -> str:
    marks = list(PAGE_MARK.finditer(text))
    for i, m in enumerate(marks):
        if int(m.group(1)) == page:
            end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
            return text[m.end():end]
    raise HTTPException(404, detail=f"страница {page} не найдена")


@router.get("/documents/{document_id}", summary="Очищенный текст документа (версия/страница), с проверкой прав")
def get_document(document_id: str, version: int | None = Query(None, ge=1), page: int | None = Query(None, ge=1),
                 ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    doc = db.get(Document, document_id)
    if doc is None or doc.deleted_at is not None:
        raise HTTPException(404, detail="документ не найден")
    _isolation_guard(db, ctx, "read", doc.id)
    t = time.perf_counter()
    decision = ctx.perms.check("read", doc.source_id, doc.id, doc.owner_id)
    if decision.allowed and doc.blocked:
        decision.allowed, decision.reason, decision.rule = False, "документ заблокирован ИБ", "blocked"
    ctx.span("rbac", t)
    log_event(db, "policy_decision", ctx, action="read", source_id=doc.source_id, document_id=doc.id,
              decision="allow" if decision.allowed else "deny", reason=decision.reason, rule=decision.rule)
    if not decision.allowed:
        alerts.on_deny(db, ctx, decision.reason, doc.id)
        db.add(DocumentUsageEvent(request_id=ctx.request_id, document_id=doc.id, title_snapshot=doc.title[:500],
                                  source_id=doc.source_id, channel="read", rank_pos=0, score=0, was_permitted=False,
                                  user=ctx.user, agent=ctx.agent))
        db.commit()
        _finish(db, ctx, "read", "denied", document_id=doc.id)
        raise HTTPException(403, detail=f"доступ запрещён: {decision.reason}")
    v = doc.versions[-1] if not version else db.scalar(select(DocumentVersion).where(
        DocumentVersion.document_id == doc.id, DocumentVersion.version == version))
    if v is None:
        raise HTTPException(404, detail="версия не найдена")
    raw = _page_section(v.raw_content, page) if page else v.raw_content
    dlp = Dlp(db)
    t = time.perf_counter()
    text = dlp.mask(strip_page_marks(raw), doc, "document")
    title = dlp.mask(doc.title, doc, "metadata")
    ctx.span("dlp", t)
    dlp.flush(db, ctx)
    db.add(DocumentUsageEvent(request_id=ctx.request_id, document_id=doc.id, title_snapshot=doc.title[:500],
                              source_id=doc.source_id, channel="read", rank_pos=0, score=1.0, was_permitted=True,
                              user=ctx.user, agent=ctx.agent))
    db.commit()
    _finish(db, ctx, "read", "ok", document_id=doc.id)
    src = db.get(Source, doc.source_id)
    return {"id": doc.id, "title": title, "url": doc.url, "source": {"id": src.id, "name": src.name},
            "version": v.version, "current_version": doc.current_version, "pages": v.pages, "page": page,
            "flags": doc.sensitivity_flags, "tags": doc.tags, "indexed_at": doc.indexed_at,
            "versions": [x.version for x in doc.versions], "text": text}


@router.post("/graph/explore", summary="Граф сущностей (1–2 шага) строго в рамках прав пользователя")
def explore_graph(body: GraphExploreRequest, ctx: RequestContext = Depends(get_context),
                  db: Session = Depends(get_db)):
    _isolation_guard(db, ctx, "graph")
    docs, policy = _resolve(db, ctx, "search", None)
    t = time.perf_counter()
    sub = graph_mod.explore(db, body.entity, docs, body.hops)
    ctx.span("graph", t)
    dlp = Dlp(db)
    for d in sub["documents"]:
        d["title"] = dlp.mask(d["title"], None, "metadata")
    for n in sub["nodes"]:
        n["name"] = dlp.mask(n["name"], None, "metadata")
        n["description"] = dlp.mask(n["description"], None, "metadata")
    dlp.flush(db, ctx)
    _finish(db, ctx, "graph", "ok", entity=re.sub(r"\s+", " ", body.entity)[:100], nodes=len(sub["nodes"]))
    return {**sub, "policy": policy, "request_id": ctx.request_id}


@router.post("/feedback", summary="Обратная связь по ответу")
def feedback(body: FeedbackRequest, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    comment = Dlp(db).mask(body.comment, None, "query_log") if body.comment else None
    log_event(db, "feedback", ctx, action="feedback", status="useful" if body.useful else "not_useful",
              data={"for_request_id": body.request_id, "useful": body.useful, "comment": comment})
    return {"ok": True}
