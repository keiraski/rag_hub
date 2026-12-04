"""Центр ИБ и мониторинга: «Светофор угроз» 🟢🟠🔴, инциденты, заявки владельцам на флаги, блокировка
документа, дашборд (p50/p95 по этапам, мёртвые знания, пробелы), Denied Demand (только ИБ), журнал аудита
и живая лента событий (SSE)."""
from __future__ import annotations

import asyncio
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from ..audit import log_event
from ..db import SessionLocal, get_db
from ..models import (
    AuditEvent,
    Chunk,
    DlpEvent,
    Document,
    DocumentUsageEvent,
    FlagRequest,
    Principal,
    SecurityAlert,
    Source,
)
from .deps import RequestContext, get_context, require
from .schemas import AlertPatch, FlagRequestIn, FlagRequestPatch

router = APIRouter(prefix="/api/v1/admin", tags=["security & monitoring"])

STAGES = ("auth", "rbac", "embed", "bm25", "vector", "graph", "rerank", "cross_encoder", "dlp", "llm", "total")


def _404(what: str):
    raise HTTPException(404, detail=f"{what} не найден(а)")


def _since(days: float) -> datetime:
    return datetime.now(UTC) - timedelta(days=days)


def _alert_dict(a: SecurityAlert, titles: dict[str, str]) -> dict:
    return {"id": a.id, "severity": a.severity, "category": a.category, "summary": a.summary,
            "document_id": a.document_id, "document": titles.get(a.document_id or ""), "user": a.user,
            "agent": a.agent, "request_id": a.request_id, "details": a.details, "status": a.status,
            "created_at": a.created_at}


# ---------------- Светофор угроз ----------------

@router.get("/security/report", summary="Светофор угроз 🟢/🟠/🔴 за период")
def security_report(days: float = Query(1, gt=0, le=90), ctx: RequestContext = Depends(require("view_security")),
                    db: Session = Depends(get_db)):
    since = _since(days)
    al = db.scalars(select(SecurityAlert).where(SecurityAlert.created_at >= since)
                    .order_by(SecurityAlert.created_at.desc())).all()
    allowed_requests = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.event_type == "api_request", AuditEvent.ts >= since,
        AuditEvent.status.notin_(("denied",)))) or 0
    flagged_dlp = db.scalar(select(func.coalesce(func.sum(DlpEvent.matches_count), 0)).where(
        DlpEvent.created_at >= since, DlpEvent.was_doc_flagged.is_(True), DlpEvent.document_id.is_not(None))) or 0
    syncs = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.event_type == "sync", AuditEvent.status == "done", AuditEvent.ts >= since)) or 0
    counts = Counter(a.severity for a in al)
    titles = dict(db.execute(select(Document.id, Document.title).where(
        Document.id.in_({a.document_id for a in al if a.document_id}))).all())
    pending = db.scalar(select(func.count()).select_from(FlagRequest).where(FlagRequest.status == "pending"))
    return {
        "period_days": days,
        "counts": {"green": allowed_requests + int(flagged_dlp) + syncs + counts.get("green", 0),
                   "orange": counts.get("orange", 0), "red": counts.get("red", 0)},
        "green": {"allowed_requests": allowed_requests, "flagged_masking": int(flagged_dlp), "syncs": syncs},
        "by_category": Counter(f"{a.severity}:{a.category}" for a in al).most_common(),
        "open": sum(1 for a in al if a.status in ("open", "flag_requested")),
        "flag_requests_pending": pending,
        "alerts": [_alert_dict(a, titles) for a in al[:200]],
    }


@router.get("/security/alerts")
def list_alerts(severity: str | None = None, status: str | None = None, category: str | None = None,
                days: float = Query(30, gt=0, le=365), limit: int = Query(200, le=1000),
                ctx: RequestContext = Depends(require("view_security")), db: Session = Depends(get_db)):
    stmt = select(SecurityAlert).where(SecurityAlert.created_at >= _since(days))
    for col, val in ((SecurityAlert.severity, severity), (SecurityAlert.status, status),
                     (SecurityAlert.category, category)):
        if val:
            stmt = stmt.where(col == val)
    al = db.scalars(stmt.order_by(SecurityAlert.created_at.desc()).limit(limit)).all()
    titles = dict(db.execute(select(Document.id, Document.title).where(
        Document.id.in_({a.document_id for a in al if a.document_id}))).all())
    return [_alert_dict(a, titles) for a in al]


@router.patch("/security/alerts/{alert_id}")
def patch_alert(alert_id: str, body: AlertPatch, ctx: RequestContext = Depends(require("view_security")),
                db: Session = Depends(get_db)):
    a = db.get(SecurityAlert, alert_id) or _404("инцидент")
    a.status = body.status
    db.commit()
    log_event(db, "security", ctx, action="alert_status", status=body.status, document_id=a.document_id,
              data={"alert_id": a.id})
    return {"ok": True}


@router.post("/security/flag-requests", status_code=201, summary="Запросить у владельца добавление флага")
def create_flag_request(body: FlagRequestIn, ctx: RequestContext = Depends(require("view_security")),
                        db: Session = Depends(get_db)):
    alert = db.get(SecurityAlert, body.alert_id) if body.alert_id else None
    doc_id = body.document_id or (alert.document_id if alert else None)
    doc = db.get(Document, doc_id) if doc_id else None
    if doc is None:
        raise HTTPException(422, detail="укажите документ или инцидент с документом")
    owner = db.get(Principal, doc.owner_id) if doc.owner_id else None
    r = FlagRequest(document_id=doc.id, requested_flag=body.flag, reason=body.reason,
                    alert_id=alert.id if alert else None, requested_by=ctx.principal_name,
                    assigned_to=owner.name if owner else None)
    db.add(r)
    if alert is not None:
        alert.status = "flag_requested"
    db.commit()
    log_event(db, "security", ctx, action="flag_request", document_id=doc.id, status="pending",
              data={"flag": body.flag, "assigned_to": r.assigned_to})
    return {"id": r.id, "assigned_to": r.assigned_to}


@router.get("/security/flag-requests", summary="Заявки на флаги: ИБ видит все, владелец — адресованные ему")
def list_flag_requests(status: str | None = None, ctx: RequestContext = Depends(get_context),
                       db: Session = Depends(get_db)):
    stmt = select(FlagRequest)
    if "view_security" not in ctx.perms.admin_actions and "manage_flags" not in ctx.perms.admin_actions:
        stmt = stmt.where(FlagRequest.assigned_to == ctx.principal_name)
    if status:
        stmt = stmt.where(FlagRequest.status == status)
    reqs = db.scalars(stmt.order_by(FlagRequest.created_at.desc()).limit(200)).all()
    docs = {d.id: d for d in db.scalars(select(Document).where(Document.id.in_({r.document_id for r in reqs})))}
    return [{"id": r.id, "document_id": r.document_id,
             "document": docs[r.document_id].title if r.document_id in docs else None,
             "current_flags": docs[r.document_id].sensitivity_flags if r.document_id in docs else [],
             "flag": r.requested_flag, "reason": r.reason, "status": r.status, "requested_by": r.requested_by,
             "assigned_to": r.assigned_to, "created_at": r.created_at, "resolved_at": r.resolved_at} for r in reqs]


@router.patch("/security/flag-requests/{request_id}", summary="Владелец применяет (1 клик) или отклоняет заявку")
def resolve_flag_request(request_id: str, body: FlagRequestPatch, ctx: RequestContext = Depends(get_context),
                         db: Session = Depends(get_db)):
    r = db.get(FlagRequest, request_id) or _404("заявка")
    if r.assigned_to != ctx.principal_name and "manage_flags" not in ctx.perms.admin_actions:
        raise HTTPException(403, detail="заявку обрабатывает владелец документа")
    doc = db.get(Document, r.document_id) or _404("документ")
    r.status, r.resolved_at = body.status, datetime.now(UTC)
    if body.status == "applied":
        doc.sensitivity_flags = sorted(set(doc.sensitivity_flags or []) | {r.requested_flag})
        for a in db.scalars(select(SecurityAlert).where(SecurityAlert.document_id == doc.id,
                                                        SecurityAlert.status.in_(("open", "flag_requested")))):
            if (a.details or {}).get("flag_code") == r.requested_flag or a.id == r.alert_id:
                a.status = "resolved"
    elif r.alert_id:
        a = db.get(SecurityAlert, r.alert_id)
        if a is not None:
            a.status = "open"
    db.commit()
    log_event(db, "security", ctx, action="flag_request_" + body.status, document_id=doc.id, status=body.status,
              data={"flag": r.requested_flag})
    return {"ok": True, "flags": doc.sensitivity_flags}


@router.post("/security/documents/{document_id}/block", summary="Заблокировать документ при критичной утечке")
def block_document(document_id: str, blocked: bool = True, ctx: RequestContext = Depends(require("view_security")),
                   db: Session = Depends(get_db)):
    d = db.get(Document, document_id) or _404("документ")
    d.blocked = blocked
    db.commit()
    log_event(db, "security", ctx, action="block" if blocked else "unblock", document_id=d.id, status="done")
    return {"ok": True, "blocked": d.blocked}


# ---------------- Мониторинг ----------------

def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    v = sorted(values)
    idx = min(len(v) - 1, max(0, round(q * (len(v) - 1))))
    return round(v[idx], 1)


@router.get("/monitoring/dashboard", summary="KPI: объём, задержки p50/p95 по этапам, востребованность, качество")
def dashboard(days: int = Query(7, ge=1, le=90), ctx: RequestContext = Depends(require("view_metrics", "view_audit")),
              db: Session = Depends(get_db)):
    since = _since(days)
    events = db.scalars(select(AuditEvent).where(AuditEvent.ts >= since).order_by(AuditEvent.id)).all()
    names = dict(db.execute(select(Source.id, Source.name)).all())
    req = [e for e in events if e.event_type == "api_request" and e.action in ("retrieve", "answer", "read", "graph")]
    spans: dict[str, list[float]] = defaultdict(list)
    for e in req:
        for k, v in ((e.data or {}).get("spans_ms") or {}).items():
            if isinstance(v, (int, float)):
                spans[k].append(float(v))
    latency = [{"stage": s, "p50": _pct(spans[s], 0.5), "p95": _pct(spans[s], 0.95), "n": len(spans[s])}
               for s in STAGES if spans.get(s)]
    usage = db.execute(select(DocumentUsageEvent.document_id, DocumentUsageEvent.title_snapshot,
                              DocumentUsageEvent.source_id, func.count())
                       .where(DocumentUsageEvent.created_at >= since, DocumentUsageEvent.was_permitted.is_(True))
                       .group_by(DocumentUsageEvent.document_id, DocumentUsageEvent.title_snapshot,
                                 DocumentUsageEvent.source_id)).all()
    used = {d for d, _, _, _ in usage}
    by_source: Counter = Counter()
    top: Counter = Counter()
    for _, title, sid, n in usage:
        by_source[names.get(sid, sid)] += n
        top[title] += n
    active = db.execute(select(Document.id, Document.title, Source.name).join(Source, Source.id == Document.source_id)
                        .where(Document.deleted_at.is_(None), Document.status == "indexed")).all()
    dead = [{"document_id": d, "title": t, "source": s} for d, t, s in active if d not in used]
    gaps: Counter = Counter()
    for e in req:
        data = e.data or {}
        if e.action in ("retrieve", "answer") and e.status != "denied" and (
                data.get("chunks_returned", 1) == 0 or (data.get("top_score") or 1) < 0.35 or e.status == "no_answer"):
            gaps[data.get("query")] += 1
    strategies = Counter((e.data or {}).get("strategy") for e in req if (e.data or {}).get("strategy"))
    gens = [e for e in events if e.event_type == "generation"]
    fb = [e for e in events if e.event_type == "feedback"]
    useful = sum(1 for e in fb if (e.data or {}).get("useful"))
    decisions = [e for e in events if e.event_type == "policy_decision"]
    denies = [e for e in decisions if e.decision == "deny"]
    dlp_rows = db.execute(select(DlpEvent.rule_name, func.sum(DlpEvent.matches_count))
                          .where(DlpEvent.created_at >= since).group_by(DlpEvent.rule_name)).all()
    timeline: dict[str, Counter] = defaultdict(Counter)
    req_ids = {e.id for e in req}
    for e in events:
        day = e.ts.strftime("%Y-%m-%d") if e.ts else "?"
        if e.id in req_ids:
            timeline[day]["requests"] += 1
        if e.event_type == "policy_decision" and e.decision == "deny":
            timeline[day]["denies"] += 1
    for created, n in db.execute(select(DlpEvent.created_at, DlpEvent.matches_count).where(DlpEvent.created_at >= since)):
        timeline[created.strftime("%Y-%m-%d")]["masking"] += n
    alerts_n = Counter(db.scalars(select(SecurityAlert.severity).where(SecurityAlert.created_at >= since)))
    total_lat = [e.latency_ms for e in req if e.latency_ms is not None]

    def pct(a, b):
        return round(100 * a / b, 1) if b else 0.0

    return {
        "period_days": days,
        "volume": {
            "requests": len(req), "unique_agents": len({e.agent for e in req if e.agent}),
            "unique_users": len({e.user for e in req if e.user}),
            "documents": len(active),
            "deleted_documents": db.scalar(select(func.count()).select_from(Document)
                                           .where(Document.deleted_at.is_not(None))),
            "chunks": db.scalar(select(func.count()).select_from(Chunk)), "sources": len(names),
        },
        "latency": {"p50_ms": _pct(total_lat, 0.5), "p95_ms": _pct(total_lat, 0.95), "stages": latency},
        "strategies": strategies.most_common(),
        "by_agent": Counter(e.agent or "(прямой доступ)" for e in req).most_common(20),
        "by_user": Counter(e.user or "(без пользователя)" for e in req).most_common(20),
        "by_source": by_source.most_common(20),
        "popularity": {
            "top_documents": top.most_common(10),
            "dead_knowledge": dead[:50], "dead_knowledge_total": len(dead),
            "knowledge_gaps": [(q, n) for q, n in gaps.most_common(10) if q],
        },
        "security": {
            "decisions": len(decisions), "denies": len(denies), "deny_rate_pct": pct(len(denies), len(decisions)),
            "deny_reasons": Counter(e.reason for e in denies).most_common(10),
            "masking_by_rule": sorted(((r, int(n or 0)) for r, n in dlp_rows), key=lambda x: -x[1]),
            "alerts": {"green": alerts_n.get("green", 0), "orange": alerts_n.get("orange", 0),
                       "red": alerts_n.get("red", 0)},
        },
        "quality": {
            "answers": len(gens),
            "with_citations_pct": pct(sum(1 for e in gens if (e.data or {}).get("citations")), len(gens)),
            "no_answer_pct": pct(sum(1 for e in gens if e.status == "no_answer"), len(gens)),
            "feedback": {"useful": useful, "not_useful": len(fb) - useful},
            "tokens": sum(e.tokens or 0 for e in gens),
        },
        "timeline": [{"day": d, **c} for d, c in sorted(timeline.items())],
    }


@router.get("/monitoring/denied-demand", summary="Denied Demand: закрытые документы с наибольшим спросом (только ИБ)")
def denied_demand(days: int = Query(30, ge=1, le=365),
                  ctx: RequestContext = Depends(require("view_denied_demand")), db: Session = Depends(get_db)):
    since = _since(days)
    rows = db.execute(select(DocumentUsageEvent.document_id, DocumentUsageEvent.title_snapshot,
                             DocumentUsageEvent.source_id, func.count(),
                             func.count(func.distinct(DocumentUsageEvent.user)))
                      .where(DocumentUsageEvent.was_permitted.is_(False), DocumentUsageEvent.created_at >= since)
                      .group_by(DocumentUsageEvent.document_id, DocumentUsageEvent.title_snapshot,
                                DocumentUsageEvent.source_id)
                      .order_by(func.count().desc()).limit(50)).all()
    names = dict(db.execute(select(Source.id, Source.name)).all())
    users = Counter(u or "?" for u in db.scalars(select(DocumentUsageEvent.user).where(
        DocumentUsageEvent.was_permitted.is_(False), DocumentUsageEvent.created_at >= since)))
    return {"period_days": days,
            "documents": [{"document_id": d, "title": t, "source": names.get(s, s), "attempts": n, "users": u}
                          for d, t, s, n, u in rows],
            "by_user": users.most_common(20)}


def _event_dict(e: AuditEvent) -> dict:
    return {c: getattr(e, c) for c in (
        "id", "ts", "request_id", "event_type", "principal", "agent", "user", "roles", "client_id", "action",
        "source_id", "document_id", "decision", "reason", "rule", "status", "latency_ms", "tokens", "data")}


# главное событие группы: итог запроса важнее промежуточных шагов
_MAIN_ORDER = ("api_request", "generation", "retrieval", "policy_decision")


def _group_dict(key: str, events: list[AuditEvent]) -> dict:
    events = sorted(events, key=lambda e: e.id)
    main = next((e for t in _MAIN_ORDER for e in events if e.event_type == t), events[-1])
    denies = [e for e in events if e.event_type == "policy_decision" and e.decision == "deny"]
    return {"key": key, "request_id": main.request_id, "ts": events[0].ts, "main": _event_dict(main),
            "decision": "deny" if denies else next((e.decision for e in events if e.decision), None),
            "deny_reason": denies[0].reason if denies else None,
            "agent": next((e.agent for e in events if e.agent), None),
            "user": next((e.user for e in events if e.user), None),
            "events": [_event_dict(e) for e in events]}


@router.get("/audit", summary="Журнал аудита; grouped=true — по запросам (все события запроса в одной записи)")
def audit(event_type: str | None = None, agent: str | None = None, user: str | None = None,
          decision: str | None = None, request_id: str | None = None, grouped: bool = False,
          limit: int = Query(100, le=1000), offset: int = 0,
          ctx: RequestContext = Depends(require("view_audit")), db: Session = Depends(get_db)):
    conds = [col == val for col, val in ((AuditEvent.event_type, event_type), (AuditEvent.agent, agent),
                                         (AuditEvent.user, user), (AuditEvent.decision, decision),
                                         (AuditEvent.request_id, request_id)) if val]
    if not grouped:
        stmt = select(AuditEvent).where(*conds)
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        rows = db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(limit).offset(offset)).all()
        return {"total": total, "items": [_event_dict(e) for e in rows]}

    # группа = request_id; событие без запроса (вход в консоль, синк) — группа из одного события.
    # Фильтры отбирают группы, в которых есть подходящее событие; в группе показываются все её события.
    key = func.coalesce(AuditEvent.request_id, "#" + cast(AuditEvent.id, String))
    groups = select(key.label("k"), func.max(AuditEvent.id).label("last")).where(*conds).group_by(key)
    total = db.scalar(select(func.count()).select_from(groups.subquery()))
    page = db.execute(groups.order_by(func.max(AuditEvent.id).desc()).limit(limit).offset(offset)).all()
    keys = [k for k, _ in page]
    rids = [k for k in keys if not k.startswith("#")]
    ids = [int(k[1:]) for k in keys if k.startswith("#")]
    found: dict[str, list[AuditEvent]] = defaultdict(list)
    if keys:
        for e in db.scalars(select(AuditEvent).where(or_(AuditEvent.request_id.in_(rids or ["-"]),
                                                         AuditEvent.id.in_(ids or [-1])))):
            found[e.request_id or f"#{e.id}"].append(e)
    return {"total": total, "items": [_group_dict(k, found[k]) for k in keys if found.get(k)]}


@router.get("/monitoring/stream", summary="Live Audit Feed (Server-Sent Events): запросы, решения и инциденты")
async def stream(request: Request, ctx: RequestContext = Depends(require("view_audit", "view_security")),
                 once: bool = Query(False, description="отдать текущий хвост и закрыть поток (для тестов)")):
    def snapshot(last_ev: int, last_alert: datetime) -> tuple[list[str], int, datetime]:
        out: list[str] = []
        with SessionLocal() as db:
            for e in db.scalars(select(AuditEvent).where(AuditEvent.id > last_ev).order_by(AuditEvent.id).limit(200)):
                out.append(f"event: audit\ndata: {json.dumps(_event_dict(e), ensure_ascii=False, default=str)}\n\n")
                last_ev = e.id
            for a in db.scalars(select(SecurityAlert).where(SecurityAlert.created_at > last_alert)
                                .order_by(SecurityAlert.created_at).limit(100)):
                payload = json.dumps(_alert_dict(a, {}), ensure_ascii=False, default=str)
                out.append(f"event: alert\ndata: {payload}\n\n")
                last_alert = a.created_at
        return out, last_ev, last_alert

    with SessionLocal() as db:
        start_id = max(0, (db.scalar(select(func.max(AuditEvent.id))) or 0) - 20)
    start_alert = _since(1 / 24)

    async def gen():
        last_ev, last_alert = start_id, start_alert
        yield "retry: 3000\n\n"
        while True:
            chunk, last_ev, last_alert = await asyncio.to_thread(snapshot, last_ev, last_alert)
            for c in chunk:
                yield c
            if once or await request.is_disconnected():
                break
            yield ": ping\n\n"
            await asyncio.sleep(1.5)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
