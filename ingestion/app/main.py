"""FastAPI entrypoint for the isolated ingestion-worker service."""

import logging
import os

from fastapi import FastAPI

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format='{"time":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
)
logger = logging.getLogger("ingestion-worker")

app = FastAPI(title="RAG Hub Ingestion Worker", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    """Return liveness metadata for container orchestration."""
    return {
        "status": "ok",
        "service": "ingestion-worker",
        "embedding_provider": os.getenv("EMBEDDING_PROVIDER", "local"),
    }
