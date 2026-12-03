"""FastAPI entrypoint for the isolated ingestion-worker service."""

import json
import logging
import os

import anyio
from fastapi import FastAPI, File, Form, HTTPException, UploadFile

from app.chunker import chunk_pages
from app.embeddings import current_provider_info, embed_texts
from app.entities import analyze_query, extract_entities_and_edges
from app.parsers import parse_document
from app.schemas import (
    EmbedRequest,
    EmbedResponse,
    ParseResponse,
    QueryAnalyzeRequest,
    QueryAnalyzeResponse,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format='{"time":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
)
logger = logging.getLogger("ingestion-worker")

app = FastAPI(title="RAG Hub Ingestion Worker", version="0.2.0")


@app.get("/health")
def health() -> dict[str, object]:
    """Return readiness metadata and active embedding profile."""
    provider, model, dim = current_provider_info()
    return {
        "status": "ok",
        "service": "ingestion-worker",
        "embedding_provider": provider,
        "embedding_model": model,
        "embedding_dim": dim,
    }


@app.post("/parse", response_model=ParseResponse)
async def parse_endpoint(
    file: UploadFile = File(...),
    mime_type: str = Form(""),
    chunk_size: int = Form(1000),
    chunk_overlap: int = Form(180),
    max_tokens: int = Form(420),
    secret_patterns: str = Form("[]"),
) -> ParseResponse:
    """Parse an uploaded file, chunk it with structure awareness, and extract entities."""
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    try:
        patterns = json.loads(secret_patterns) if secret_patterns else []
        if not isinstance(patterns, list):
            patterns = []
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"invalid secret_patterns JSON: {exc}") from exc

    def _run() -> ParseResponse:
        pages = parse_document(file.filename or "doc.txt", mime_type or file.content_type or "", data)
        raw_content, page_spans, chunks = chunk_pages(
            pages,
            chunk_size=max(200, chunk_size),
            chunk_overlap=max(0, min(chunk_overlap, chunk_size // 2)),
            max_tokens=max(128, max_tokens),
            secret_patterns=[str(p) for p in patterns],
        )
        entities, edges, tags = extract_entities_and_edges(raw_content, chunks, [str(p) for p in patterns])
        return ParseResponse(
            raw_content=raw_content,
            pages=page_spans,
            chunks=chunks,
            entities=entities,
            edges=edges,
            tags=tags,
        )

    return await anyio.to_thread.run_sync(_run)


@app.post("/embed", response_model=EmbedResponse)
async def embed_endpoint(req: EmbedRequest) -> EmbedResponse:
    """Compute embeddings for chunks or search queries."""
    try:
        vectors, provider, model, dim = await anyio.to_thread.run_sync(embed_texts, req.texts, req.purpose)
    except Exception as exc:
        logger.warning("embedding failed: %s", exc)
        raise HTTPException(status_code=503, detail=f"embedding provider unavailable: {exc}") from exc
    return EmbedResponse(vectors=vectors, provider=provider, model=model, dimensions=dim)


@app.post("/analyze-query", response_model=QueryAnalyzeResponse)
async def analyze_query_endpoint(req: QueryAnalyzeRequest) -> QueryAnalyzeResponse:
    """Extract normalized lemmas and structural terms for graph seeding."""
    lemmas, terms = await anyio.to_thread.run_sync(analyze_query, req.query)
    return QueryAnalyzeResponse(lemmas=lemmas, terms=terms)
