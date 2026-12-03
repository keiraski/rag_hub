"""Гибридный поиск: ACL-фильтр → BM25 + вектор → RRF → rerank (покрытие терминов) → дедуп.

Права проверяются ДО ранжирования: закрытые фрагменты не участвуют в поиске и не попадают в LLM.
"""
from __future__ import annotations

import math
import time
from dataclasses import asdict, dataclass, field

from sqlalchemy import and_, false, not_, or_, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..llm.embeddings import get_embedder
from ..models import Chunk, Document, Source
from .bm25 import BM25
from .text import tokenize


@dataclass
class SearchHit:
    chunk_id: str
    document_id: str
    source_id: str
    source_name: str
    title: str
    url: str | None
    heading: str | None
    text: str
    score: float
    bm25_score: float
    vector_similarity: float | None
    bm25_rank: int | None
    vector_rank: int | None
    classification: str


@dataclass
class SearchOutcome:
    hits: list[SearchHit]
    strategy: str
    candidates: int
    hidden_by_policy: int  # фрагменты, релевантные запросу, но скрытые политикой (без содержимого)
    timings_ms: dict = field(default_factory=dict)

    def summary(self) -> dict:
        return {
            "strategy": self.strategy,
            "candidates": self.candidates,
            "hidden_by_policy": self.hidden_by_policy,
            "timings_ms": self.timings_ms,
            "results": [{"chunk_id": h.chunk_id, "document_id": h.document_id, "source_id": h.source_id,
                         "score": round(h.score, 4), "bm25": round(h.bm25_score, 3),
                         "vector": None if h.vector_similarity is None else round(h.vector_similarity, 3),
                         "bm25_rank": h.bm25_rank, "vector_rank": h.vector_rank} for h in self.hits],
        }


def acl_condition(allowed: dict[str, int]):
    if not allowed:
        return false()
    return or_(*[and_(Chunk.source_id == sid, Chunk.class_level <= lvl) for sid, lvl in allowed.items()])


def _cosine(a: list[float], b: list[float]) -> float:
    if len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def _vector_ranking(db: Session, cond, qvec: list[float], model: str, limit: int) -> list[tuple[str, float]]:
    settings = get_settings()
    if settings.is_postgres:
        dist = Chunk.embedding.cosine_distance(qvec)
        rows = db.execute(
            select(Chunk.id, dist.label("d")).where(cond, Chunk.embedding_model == model).order_by(dist).limit(limit)
        ).all()
        return [(cid, 1 - float(d)) for cid, d in rows]
    rows = db.execute(select(Chunk.id, Chunk.embedding).where(cond, Chunk.embedding_model == model)).all()
    scored = [(cid, _cosine(qvec, emb)) for cid, emb in rows if emb]
    scored.sort(key=lambda x: -x[1])
    return scored[:limit]


def hybrid_search(db: Session, query: str, allowed: dict[str, int], top_k: int = 6,
                  strategy: str = "hybrid", source_ids: list[str] | None = None) -> SearchOutcome:
    s = get_settings()
    t0 = time.perf_counter()
    if source_ids:
        allowed = {k: v for k, v in allowed.items() if k in set(source_ids)}
    cond = acl_condition(allowed)
    rows = db.execute(select(Chunk.id, Chunk.heading, Chunk.text, Chunk.content_hash).where(cond)).all()
    timings = {"load": round((time.perf_counter() - t0) * 1000, 1)}

    bm25_scores: dict[str, float] = {}
    bm25_rank: dict[str, int] = {}
    if strategy in ("hybrid", "bm25") and rows:
        t = time.perf_counter()
        scores = BM25([f"{h or ''}\n{txt}" for _, h, txt, _ in rows]).scores(query)
        ranked = sorted(((r[0], sc) for r, sc in zip(rows, scores, strict=True) if sc > 0), key=lambda x: -x[1])
        ranked = ranked[: s.retrieval_candidates]
        bm25_scores = dict(ranked)
        bm25_rank = {cid: i + 1 for i, (cid, _) in enumerate(ranked)}
        timings["bm25"] = round((time.perf_counter() - t) * 1000, 1)

    vec_sim: dict[str, float] = {}
    vec_rank: dict[str, int] = {}
    if strategy in ("hybrid", "vector") and rows:
        t = time.perf_counter()
        embedder = get_embedder()
        qvec = embedder.embed([query])[0]
        ranked_v = _vector_ranking(db, cond, qvec, embedder.model_name, s.retrieval_candidates)
        vec_sim = dict(ranked_v)
        vec_rank = {cid: i + 1 for i, (cid, _) in enumerate(ranked_v)}
        timings["vector"] = round((time.perf_counter() - t) * 1000, 1)

    # RRF-слияние + фильтр релевантности
    k = s.rrf_k
    fused: dict[str, float] = {}
    for cid in set(bm25_rank) | set(vec_rank):
        relevant = bm25_scores.get(cid, 0) > 0 or vec_sim.get(cid, 0) >= s.min_vector_similarity
        if not relevant:
            continue
        fused[cid] = sum(1 / (k + r[cid]) for r in (bm25_rank, vec_rank) if cid in r)
    max_rrf = (2 if strategy == "hybrid" else 1) / (k + 1)

    # rerank: доля терминов запроса, встречающихся во фрагменте
    by_id = {r[0]: r for r in rows}
    q_terms = set(tokenize(query))
    final: list[tuple[str, float]] = []
    for cid, rrf in fused.items():
        _, heading, text, _ = by_id[cid]
        coverage = len(q_terms & set(tokenize(f"{heading or ''} {text}"))) / len(q_terms) if q_terms else 0
        final.append((cid, 0.7 * (rrf / max_rrf) + 0.3 * coverage))
    final.sort(key=lambda x: -x[1])

    # дедупликация одинаковых фрагментов (одинаковый content_hash в разных документах)
    seen_hash: set[str] = set()
    picked: list[tuple[str, float]] = []
    for cid, score in final:
        h = by_id[cid][3]
        if h in seen_hash:
            continue
        seen_hash.add(h)
        picked.append((cid, score))
        if len(picked) >= top_k:
            break

    hits: list[SearchHit] = []
    if picked:
        ids = [cid for cid, _ in picked]
        meta = {
            c.id: (c, d, src)
            for c, d, src in db.execute(
                select(Chunk, Document, Source)
                .join(Document, Document.id == Chunk.document_id)
                .join(Source, Source.id == Chunk.source_id)
                .where(Chunk.id.in_(ids))
            ).all()
        }
        for cid, score in picked:
            c, d, src = meta[cid]
            hits.append(SearchHit(
                chunk_id=cid, document_id=d.id, source_id=src.id, source_name=src.name, title=d.title,
                url=d.url, heading=c.heading, text=c.text, score=round(score, 4),
                bm25_score=round(bm25_scores.get(cid, 0.0), 4),
                vector_similarity=None if cid not in vec_sim else round(vec_sim[cid], 4),
                bm25_rank=bm25_rank.get(cid), vector_rank=vec_rank.get(cid), classification=d.classification,
            ))

    # сколько релевантных фрагментов скрыто политикой — только счётчик, без содержимого
    t = time.perf_counter()
    hidden_rows = db.execute(select(Chunk.heading, Chunk.text).where(not_(cond))).all() if allowed else \
        db.execute(select(Chunk.heading, Chunk.text)).all()
    hidden = 0
    if hidden_rows:
        hidden = sum(1 for sc in BM25([f"{h or ''}\n{txt}" for h, txt in hidden_rows]).scores(query) if sc > 1.0)
    timings["policy_shadow"] = round((time.perf_counter() - t) * 1000, 1)
    timings["total"] = round((time.perf_counter() - t0) * 1000, 1)
    return SearchOutcome(hits=hits, strategy=strategy, candidates=len(rows), hidden_by_policy=hidden,
                         timings_ms=timings)


def hit_to_dict(h: SearchHit) -> dict:
    return asdict(h)
