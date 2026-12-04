import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .api import admin, agent, auth, llm_settings, mcp, secops
from .config import get_settings
from .db import SessionLocal, init_db
from .lifecycle import Scheduler
from .seed import bootstrap, seed_demo

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    init_db()
    if s.embeddings_provider == "local":
        from .llm.embeddings import local_embedder

        # локальная модель грузится в фоне: до готовности поиск работает в bm25_graph_fallback
        threading.Thread(target=local_embedder, name="e5-preload", daemon=True).start()
    if s.reranker_provider == "local":
        from .retrieval.rerank import get_reranker

        threading.Thread(target=get_reranker, name="reranker-preload", daemon=True).start()
    with SessionLocal() as db:
        bootstrap(db)
        if s.seed_demo:
            seed_demo(db, background=True)
    scheduler = Scheduler()
    if s.scheduler_enabled:
        scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(
    title="RAG Hub API",
    version="0.2.0",
    description=(
        "Защищённый слой знаний для ИИ-агентов (Knowledge & Security Middleware). Контур агентов: "
        "`POST /api/v1/retrieve` — Tri-Hybrid подборка (BM25 + вектор + граф сущностей) с цитатами, страницами и "
        "оценками; `POST /mcp` — то же через MCP. Аутентификация — `X-API-Key` (ключ агента) + `X-User-ID` / "
        "`X-On-Behalf-Of` (пользователь): у агента нет собственных прав, проверки выполняются от имени "
        "пользователя (deny-by-default, explicit deny wins, изоляция администратора). Всё, что уходит наружу, "
        "проходит DLP-маскирование на лету; исходные значения не попадают в журналы."
    ),
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in get_settings().cors_origins.split(",")],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(agent.router)
app.include_router(admin.router)
app.include_router(llm_settings.router)
app.include_router(secops.router)
app.include_router(auth.router)
app.include_router(mcp.router)


@app.get("/health", tags=["system"])
def health():
    s = get_settings()
    from .llm.embeddings import status
    from .llm.provider import llm_status
    from .retrieval.rerank import status as rerank_status

    emb = status()
    return {"status": "ok", "db": "postgresql" if s.is_postgres else "sqlite",
            "llm": llm_status(),  # из настроек консоли (БД), иначе из .env
            "embeddings": emb["active"] or f"{emb['provider']} (недоступно — bm25_graph_fallback)",
            "embeddings_status": emb, "reranker": rerank_status()}


@app.get("/metrics", tags=["system"], include_in_schema=False)
def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
