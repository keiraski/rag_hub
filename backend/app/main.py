import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .api import admin, agent, auth, mcp
from .config import get_settings
from .db import SessionLocal, init_db
from .seed import bootstrap, seed_demo

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with SessionLocal() as db:
        bootstrap(db)
        if get_settings().seed_demo:
            seed_demo(db, background=True)
    yield


app = FastAPI(
    title="RAG Hub API",
    version="0.1.0",
    description=(
        "Единый слой знаний для ИИ-агентов. Аутентификация — заголовок `X-API-Key` (ключ агента) или токен сессии "
        "консоли (`POST /api/v1/auth/login`). Агент не имеет собственных прав: он действует от имени пользователя "
        "через `X-On-Behalf-Of` и получает ровно его права к содержимому. "
        "Все ответы проходят ролевую политику (deny-by-default) и маскирование чувствительных данных."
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
app.include_router(auth.router)
app.include_router(mcp.router)


@app.get("/health", tags=["system"])
def health():
    s = get_settings()
    from .llm.embeddings import get_embedder

    return {"status": "ok", "db": "postgresql" if s.is_postgres else "sqlite",
            "llm": s.llm_provider if s.gigachat_auth_key else "none", "embeddings": get_embedder().model_name}


@app.get("/metrics", tags=["system"], include_in_schema=False)
def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
