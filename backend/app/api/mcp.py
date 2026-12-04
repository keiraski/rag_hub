"""MCP-сервер RAG Hub (Model Context Protocol, транспорт Streamable HTTP, ответы JSON).

Подключение: POST /mcp, токен агента в X-API-Key (или Authorization: Bearer <токен>). Права агента задаёт
администратор ролями на токене; опционально X-User-ID / X-On-Behalf-Of — пользователь, тогда доступ равен
пересечению прав пользователя и ролей токена.

Инструменты вызывают те же функции, что и REST-контракт, поэтому ролевая политика,
маскирование и аудит работают одинаково для обоих каналов: MCP не обходит платформу.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from sqlalchemy.orm import Session

from ..db import get_db
from . import agent
from .deps import RequestContext, get_context
from .schemas import AnswerRequest, FeedbackRequest, GraphExploreRequest, SearchRequest

router = APIRouter(tags=["mcp"])

PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"]
SERVER_INFO = {"name": "rag-hub", "title": "RAG Hub — корпоративная база знаний", "version": "0.3.0"}
INSTRUCTIONS = (
    "RAG Hub — единый слой корпоративных знаний (Wiki/Notion, GitHub, файлы). "
    "Для ответа на вопрос используйте ask_knowledge (ответ с цитатами [n]); для сырых фрагментов — "
    "search_knowledge (Tri-Hybrid, цитаты со страницами); связи — explore_entity_graph; текст — get_document_section. Доступ ограничен ролями токена агента "
    "(и правами пользователя, если передан X-User-ID) — проверить можно через whoami; чувствительные данные замаскированы ([EMAIL], ***, [TOKEN]) — не пытайтесь их восстановить."
)

_RO = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
TOOLS: list[dict] = [
    {
        "name": "ask_knowledge",
        "title": "Ответ по базе знаний",
        "description": "Ответ на вопрос по корпоративной базе знаний с цитатами на источники. "
                       "Учитывает права доступа; если ответа нет — честно сообщает об этом.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "question": {"type": "string", "description": "Вопрос на естественном языке"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 12, "default": 5},
                "source_ids": {"type": "array", "items": {"type": "string"},
                               "description": "Ограничить поиск источниками (см. list_sources)"},
            },
            "required": ["question"],
        },
        "annotations": _RO,
    },
    {
        "name": "search_knowledge",
        "title": "Поиск по базе знаний",
        "description": "Tri-Hybrid поиск (BM25 + векторный + граф сущностей, RRF, rerank): очищенная подборка "
                       "фрагментов с цитатами, разделом, номером страницы, версией и оценкой релевантности.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 30, "default": 6},
                "source_ids": {"type": "array", "items": {"type": "string"}},
                "use_graph": {"type": "boolean", "default": True},
                "strategy": {"type": "string", "enum": ["hybrid", "bm25", "vector"], "default": "hybrid"},
            },
            "required": ["query"],
        },
        "annotations": _RO,
    },
    {
        "name": "explore_entity_graph",
        "title": "Граф сущностей",
        "description": "Связанные сущности (сервисы, аббревиатуры, задачи, репозитории) и документы на 1–2 шага "
                       "от заданной сущности — строго в пределах прав пользователя.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_name": {"type": "string"},
                "hops": {"type": "integer", "minimum": 1, "maximum": 2, "default": 2},
            },
            "required": ["entity_name"],
        },
        "annotations": _RO,
    },
    {
        "name": "get_document_section",
        "title": "Раздел документа",
        "description": "Очищенный текст документа по document_id; можно указать версию и страницу PDF.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string"},
                "version": {"type": "integer", "minimum": 1},
                "page": {"type": "integer", "minimum": 1},
            },
            "required": ["document_id"],
        },
        "annotations": _RO,
    },
    {
        "name": "list_sources",
        "title": "Доступные источники",
        "description": "Источники знаний, доступные текущему агенту/пользователю, и разрешённые действия.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": _RO,
    },
    {
        "name": "whoami",
        "title": "Мои права",
        "description": "Агент, роли токена, пользователь (если передан) и доступные источники.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": _RO,
    },
    {
        "name": "submit_feedback",
        "title": "Оценить ответ",
        "description": "Отметить ответ полезным или нет (по request_id из ask_knowledge) — попадает в мониторинг качества.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "request_id": {"type": "string"},
                "useful": {"type": "boolean"},
                "comment": {"type": "string"},
            },
            "required": ["request_id", "useful"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
    },
]


# ---------- форматирование результатов для LLM ----------

def _where(h: dict) -> str:
    parts = [h.get("section_path") or h.get("heading") or ""]
    if h.get("page_number"):
        parts.append(f"стр. {h['page_number']}")
    return ", ".join(p for p in parts if p)


def _fmt_search(r: dict) -> str:
    if not r["results"]:
        return "Ничего не найдено в доступных источниках."
    lines = [f"Найдено фрагментов: {len(r['results'])}; стратегия {r['strategy']} (request_id {r['request_id']})."]
    for i, h in enumerate(r["results"], 1):
        where = _where(h)
        links = ", ".join(e["entity"] for e in h.get("entities", [])[:5])
        lines.append(f"\n[{i}] {h['title']}" + (f" › {where}" if where else "")
                     + f"\nисточник: {h['source_name']}; версия {h['version']}; релевантность {h['score']:.2f}; "
                     f"каналы: {', '.join(h['channels'])}; document_id={h['document_id']}"
                     + (f"; url={h['url']}" if h.get("url") else "") + (f"\nсвязи графа: {links}" if links else "")
                     + f"\n{h['text']}")
    return "\n".join(lines)


def _fmt_answer(r: dict) -> str:
    out = [r["answer"]]
    if r["citations"]:
        out.append("\nИсточники:")
        for c in r["citations"]:
            where = _where(c)
            out.append(f"[{c['n']}] {c['title']}" + (f" › {where}" if where else "")
                       + f" — {c['source']}" + (f", {c['url']}" if c.get("url") else "")
                       + f" (document_id={c['document_id']}, релевантность {c['score']:.2f})")
    out.append(f"\nстатус: {r['status']}; request_id: {r['request_id']}")
    return "\n".join(out)


def _fmt_graph(r: dict) -> str:
    if not r["nodes"]:
        return f"Сущность «{r['entity']}» не найдена в доступных документах."
    names = {n["id"]: n["name"] for n in r["nodes"]}
    lines = [f"Граф вокруг «{r['entity']}»: узлов {len(r['nodes'])}, связей {len(r['edges'])}."]
    for n in r["nodes"][:25]:
        lines.append(f"- {n['name']} ({n['type']}, шаг {n['depth']})" + (f": {n['description']}" if n["description"] else ""))
    for e in r["edges"][:25]:
        lines.append(f"  {names.get(e['from'], '?')} — {names.get(e['to'], '?')} [{e['relation']}]")
    lines.append("Документы: " + "; ".join(f"{d['title']} (document_id={d['id']})" for d in r["documents"][:15]))
    return "\n".join(lines)


def _call_tool(name: str, args: dict, ctx: RequestContext, db: Session) -> tuple[str, Any]:
    if name == "ask_knowledge":
        r = jsonable_encoder(agent.answer(AnswerRequest(**args), ctx, db))
        return _fmt_answer(r), r
    if name == "search_knowledge":
        r = jsonable_encoder(agent.search(SearchRequest(**args), ctx, db))
        return _fmt_search(r), r
    if name in ("get_document_section", "get_document"):
        if not isinstance(args.get("document_id"), str):
            raise ValueError("document_id обязателен")
        r = jsonable_encoder(agent.get_document(args["document_id"], args.get("version"), args.get("page"), ctx, db))
        where = f"; страница {r['page']}" if r.get("page") else ""
        return f"# {r['title']}\nисточник: {r['source']['name']}; версия {r['version']}{where}\n\n{r['text']}", r
    if name == "explore_entity_graph":
        if not isinstance(args.get("entity_name"), str):
            raise ValueError("entity_name обязателен")
        r = jsonable_encoder(agent.explore_graph(
            GraphExploreRequest(entity=args["entity_name"], hops=args.get("hops", 2)), ctx, db))
        return _fmt_graph(r), r
    if name == "list_sources":
        r = jsonable_encoder(agent.list_sources(ctx, db))
        text = "\n".join(f"- {s['name']} (id={s['id']}, {s['type']}, документов {s['documents']}, "
                         f"действия: {', '.join(s['actions'])})" for s in r) or "Нет доступных источников."
        return text, {"sources": r}
    if name == "whoami":
        r = jsonable_encoder(agent.me(ctx, db))
        return json.dumps(r, ensure_ascii=False, indent=2), r
    if name == "submit_feedback":
        r = agent.feedback(FeedbackRequest(**args), ctx, db)
        return "Отзыв записан.", r
    raise KeyError(name)


# ---------- JSON-RPC ----------

def _ok(mid: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _handle(msg: Any, ctx: RequestContext, db: Session) -> dict | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
        return _err(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")
    mid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
    is_notification = "id" not in msg

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return _ok(mid, {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                         "serverInfo": SERVER_INFO, "instructions": INSTRUCTIONS})
    if is_notification:
        return None  # notifications/initialized, notifications/cancelled и т.п.
    if method == "ping":
        return _ok(mid, {})
    if method == "tools/list":
        return _ok(mid, {"tools": TOOLS})
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in {t["name"] for t in TOOLS}:
            return _err(mid, -32602, f"Неизвестный инструмент: {name}")
        try:
            text, structured = _call_tool(name, args, ctx, db)
            result = {"content": [{"type": "text", "text": text}], "isError": False}
            if isinstance(structured, dict):
                result["structuredContent"] = structured
            return _ok(mid, result)
        except HTTPException as exc:  # отказ политики / не найдено — ошибка инструмента, видимая модели
            return _ok(mid, {"content": [{"type": "text", "text": f"Ошибка {exc.status_code}: {exc.detail}"}],
                             "isError": True})
        except (ValidationError, ValueError, TypeError) as exc:
            return _ok(mid, {"content": [{"type": "text", "text": f"Неверные аргументы: {exc}"}], "isError": True})
    return _err(mid, -32601, f"Метод не поддерживается: {method}")


@router.post("/mcp", summary="MCP endpoint (Streamable HTTP, JSON-RPC 2.0)",
             openapi_extra={"requestBody": {"required": True, "content": {"application/json": {"schema": {
                 "type": "object", "description": "JSON-RPC 2.0 сообщение или batch"}}}}})
async def mcp_endpoint(request: Request, db: Session = Depends(get_db)):
    # тело читаем сами: битый JSON — это JSON-RPC «Parse error» (-32700), а не 422 от FastAPI
    raw = await request.body()
    return await run_in_threadpool(_serve, request, raw, db)


def _serve(request: Request, raw: bytes, db: Session):
    auth = request.headers.get("authorization", "")
    api_key = request.headers.get("x-api-key") or (auth[7:].strip() if auth.lower().startswith("bearer ") else None)
    try:
        ctx = get_context(request, db, x_api_key=api_key,
                          x_on_behalf_of=request.headers.get("x-on-behalf-of"),
                          x_client_id=request.headers.get("x-client-id") or "mcp", authorization=None,
                          x_user_id=request.headers.get("x-user-id"))
    except HTTPException as exc:
        return JSONResponse(_err(None, -32001, str(exc.detail)), status_code=exc.status_code,
                            headers={"WWW-Authenticate": 'Bearer realm="rag-hub"'} if exc.status_code == 401 else None)
    try:
        payload = json.loads(raw)
    except ValueError:  # включая UnicodeDecodeError
        return JSONResponse(_err(None, -32700, "Parse error"), status_code=400)
    if payload is None:
        return JSONResponse(_err(None, -32600, "Invalid Request"), status_code=400)
    if isinstance(payload, list):
        responses = [r for r in (_handle(m, ctx, db) for m in payload) if r is not None]
        return JSONResponse(responses) if responses else Response(status_code=202)
    resp = _handle(payload, ctx, db)
    return JSONResponse(resp) if resp is not None else Response(status_code=202)


@router.get("/mcp", include_in_schema=False)
@router.delete("/mcp", include_in_schema=False)
def mcp_no_stream():
    # сервер без состояния и без SSE-потока: по спецификации допустимо ответить 405
    return Response(status_code=405, headers={"Allow": "POST"})
