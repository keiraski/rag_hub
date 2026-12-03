"""Стандартный контракт для ИИ-агентов: поиск, документ, RAG-ответ, источники, обратная связь."""
from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import log_event
from ..db import get_db
from ..masking.service import load_engine
from ..models import Document, Source
from ..policy import CLASSIFICATIONS, CONTENT_ACTIONS
from ..rag.answer import generate
from ..retrieval.hybrid import hit_to_dict, hybrid_search
from .auth import persona_of
from .deps import RequestContext, get_context
from .schemas import (
    AnswerRequest,
    AnswerResponse,
    FeedbackRequest,
    SearchRequest,
    SearchResponse,
)

router = APIRouter(prefix="/api/v1", tags=["agents"])


def _policy_gate(db: Session, ctx: RequestContext, action: str) -> dict[str, int]:
    allowed = ctx.perms.sources_for(action)
    all_ids = set(db.scalars(select(Source.id)))
    denied = sorted(all_ids - set(allowed))
    log_event(db, "policy_decision", ctx, action=action, decision="allow" if allowed else "deny",
              reason=(f"разрешено источников: {len(allowed)}, запрещено: {len(denied)}" if allowed
                      else f"нет грантов '{action}' ни на один источник"),
              rule="default-deny" if not allowed else "rbac",
              data={"allowed_sources": sorted(allowed), "denied_sources": denied})
    return allowed


@router.get("/me", summary="Кто я и какие у меня эффективные права")
def me(ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    names = dict(db.execute(select(Source.id, Source.name)).all())
    sources: dict[str, dict] = {}
    for action in CONTENT_ACTIONS:
        for sid, lvl in ctx.perms.sources_for(action).items():
            entry = sources.setdefault(sid, {"source_id": sid, "name": names.get(sid), "actions": [],
                                             "max_classification": CLASSIFICATIONS[lvl]})
            entry["actions"].append(action)
    persona, label = persona_of([r.name for r in ctx.principal.roles]) if ctx.principal.kind == "user"         else ("agent", "Агент")
    return {"principal": ctx.principal_name, "kind": ctx.principal.kind, "agent": ctx.agent, "user": ctx.user,
            "display_name": ctx.principal.display_name, "persona": persona, "persona_label": label,
            "roles": ctx.perms.roles, "admin_actions": sorted(ctx.perms.admin_actions),
            "sources": list(sources.values())}


@router.get("/sources", summary="Доступные источники знаний")
def list_sources(ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    visible = set()
    for action in CONTENT_ACTIONS:
        visible |= set(ctx.perms.sources_for(action))
    counts = dict(db.execute(select(Document.source_id, func.count()).where(Document.status == "indexed")
                             .group_by(Document.source_id)).all())
    rows = db.scalars(select(Source).where(Source.id.in_(visible))).all() if visible else []
    return [{"id": s.id, "name": s.name, "type": s.type, "status": s.status,
             "last_sync_at": s.last_sync_at, "documents": counts.get(s.id, 0),
             "actions": [a for a in CONTENT_ACTIONS if s.id in ctx.perms.sources_for(a)]} for s in rows]


@router.post("/search", response_model=SearchResponse, summary="Гибридный поиск (BM25 + вектор)")
def search(body: SearchRequest, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    t0 = time.perf_counter()
    masker = load_engine(db)
    q = masker.apply(body.query, "output")
    if q.hits:
        log_event(db, "masking", ctx, action="search", data={"stage": "output", "place": "query", "counts": q.counts()})
    allowed = _policy_gate(db, ctx, "search")
    if not allowed:
        log_event(db, "api_request", ctx, action="search", status="denied",
                  latency_ms=round((time.perf_counter() - t0) * 1000, 1), data={"query": q.text})
        raise HTTPException(403, detail="нет прав на поиск ни по одному источнику")
    outcome = hybrid_search(db, q.text, allowed, body.top_k, body.strategy, body.source_ids)
    out_counts: dict[str, int] = {}
    for h in outcome.hits:
        r = masker.apply(h.text, "output")
        h.text = r.text
        for k, v in r.counts().items():
            out_counts[k] = out_counts.get(k, 0) + v
    if out_counts:
        log_event(db, "masking", ctx, action="search", data={"stage": "output", "place": "results", "counts": out_counts})
    log_event(db, "retrieval", ctx, action="search", data={"query": q.text, **outcome.summary()})
    latency = round((time.perf_counter() - t0) * 1000, 1)
    log_event(db, "api_request", ctx, action="search", status="ok", latency_ms=latency,
              data={"query": q.text, "results": len(outcome.hits)})
    return SearchResponse(request_id=ctx.request_id, query=q.text, strategy=outcome.strategy,
                          results=[hit_to_dict(h) for h in outcome.hits],
                          hidden_by_policy=outcome.hidden_by_policy, latency_ms=latency)


@router.post("/answer", response_model=AnswerResponse, summary="RAG-ответ с цитатами (GigaChat)")
def answer(body: AnswerRequest, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    t0 = time.perf_counter()
    masker = load_engine(db)
    q = masker.apply(body.question, "output")
    if q.hits:
        log_event(db, "masking", ctx, action="answer", data={"stage": "output", "place": "query", "counts": q.counts()})
    allowed = _policy_gate(db, ctx, "answer")
    if not allowed:
        latency = round((time.perf_counter() - t0) * 1000, 1)
        log_event(db, "api_request", ctx, action="answer", status="denied", latency_ms=latency, data={"query": q.text})
        return AnswerResponse(request_id=ctx.request_id, question=q.text, status="denied", citations=[], model=None,
                              usage={}, hidden_by_policy=0, latency_ms=latency,
                              answer="Нет доступа: у вас нет прав ни на один источник знаний.")
    outcome = hybrid_search(db, q.text, allowed, body.top_k, "hybrid", body.source_ids)
    log_event(db, "retrieval", ctx, action="answer", data={"query": q.text, **outcome.summary()})
    result = generate(db, ctx, q.text, outcome, masker)
    latency = round((time.perf_counter() - t0) * 1000, 1)
    log_event(db, "api_request", ctx, action="answer", status=result["status"], latency_ms=latency,
              tokens=(result.get("usage") or {}).get("total_tokens"),
              data={"query": q.text, "citations": len(result["citations"]),
                    "hidden_by_policy": outcome.hidden_by_policy})
    return AnswerResponse(request_id=ctx.request_id, question=q.text, hidden_by_policy=outcome.hidden_by_policy,
                          latency_ms=latency, **result)


@router.get("/documents/{document_id}", summary="Документ (текущая версия, замаскированный)")
def get_document(document_id: str, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    doc = db.get(Document, document_id)
    if doc is None or doc.status == "deleted":
        raise HTTPException(404, detail="документ не найден")
    decision = ctx.perms.check("read", doc.source_id, doc.classification)
    log_event(db, "policy_decision", ctx, action="read", source_id=doc.source_id, document_id=doc.id,
              decision="allow" if decision.allowed else "deny", reason=decision.reason, rule=decision.rule)
    if not decision.allowed:
        log_event(db, "api_request", ctx, action="read", status="denied", document_id=doc.id)
        raise HTTPException(403, detail=f"доступ запрещён: {decision.reason}")
    version = doc.versions[-1] if doc.versions else None
    masker = load_engine(db)
    res = masker.apply(version.masked_text if version else "", "output")
    if res.hits:
        log_event(db, "masking", ctx, action="read", document_id=doc.id,
                  data={"stage": "output", "place": "document", "counts": res.counts()})
    log_event(db, "api_request", ctx, action="read", status="ok", document_id=doc.id, source_id=doc.source_id)
    src = db.get(Source, doc.source_id)
    return {"id": doc.id, "title": doc.title, "url": doc.url, "source": {"id": src.id, "name": src.name},
            "classification": doc.classification, "version": doc.current_version,
            "indexed_at": doc.indexed_at, "labels": (doc.meta or {}).get("labels", []), "text": res.text}


@router.post("/feedback", summary="Обратная связь по ответу")
def feedback(body: FeedbackRequest, ctx: RequestContext = Depends(get_context), db: Session = Depends(get_db)):
    comment = load_engine(db).apply(body.comment or "", "output").text if body.comment else None
    log_event(db, "feedback", ctx, action="feedback", status="useful" if body.useful else "not_useful",
              data={"for_request_id": body.request_id, "useful": body.useful, "comment": comment})
    return {"ok": True}
