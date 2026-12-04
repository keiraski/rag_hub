"""Tri-Hybrid поиск: RBAC pre-filtering (список разрешённых документов) → BM25 + вектор + граф сущностей →
взвешенный RRF → лёгкий rerank (покрытие терминов, совпадение заголовка, свежесть) → дедуп.

PostgreSQL: полнотекстовый индекс (tsvector, словарь russian, GIN) и pgvector HNSW (cosine).
SQLite (разработка/тесты): Okapi BM25 и косинус в Python. Права проверяются ДО ранжирования во всех каналах.
Векторный канал недоступен (нет сети/ключа/модели) → режим bm25_graph_fallback без ошибки.
"""
from __future__ import annotations

import logging
import math
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import bindparam, select, text
from sqlalchemy.orm import Session

from ..config import get_settings
from ..llm.embeddings import EmbeddingUnavailable, embedder_for_model
from ..models import Chunk, Document, Source
from . import graph
from .bm25 import BM25
from .rerank import get_reranker
from .text import STOP, tokenize, words

CHANNELS = ("bm25", "vector", "graph")
log = logging.getLogger("raghub.retrieval")


@dataclass
class SearchHit:
    chunk_id: str
    document_id: str
    source_id: str
    source_name: str
    title: str
    url: str | None
    section_path: str
    page_number: int | None
    version: int
    text: str  # исходный текст — маскируется вызывающим кодом (DLP на лету) перед выдачей
    score: float
    bm25_score: float
    vector_similarity: float | None
    graph_depth: int | None
    ranks: dict = field(default_factory=dict)
    channels: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    content_hash: str = ""
    rerank_score: float | None = None  # логит кросс-энкодера (None — реранкер не применялся)

    @property
    def heading(self) -> str:
        return self.section_path


@dataclass
class SearchOutcome:
    hits: list[SearchHit]
    strategy: str
    candidates: int
    spans_ms: dict = field(default_factory=dict)
    fallback_reason: str | None = None
    denied_documents: list[dict] = field(default_factory=list)  # Denied Demand — только в журнал, не наружу
    seeds: int = 0
    reranked: bool = False
    below_threshold: int = 0  # кандидатов отсеяно порогом релевантности кросс-энкодера

    def summary(self) -> dict:
        return {
            "strategy": self.strategy, "candidates": self.candidates, "spans_ms": self.spans_ms,
            "fallback_reason": self.fallback_reason, "graph_seeds": self.seeds,
            "denied_documents": len(self.denied_documents),
            "reranked": self.reranked, "below_threshold": self.below_threshold,
            "results": [{"chunk_id": h.chunk_id, "document_id": h.document_id, "source_id": h.source_id,
                         "score": round(h.score, 4), "ranks": h.ranks, "channels": h.channels} for h in self.hits],
        }


def _weights() -> dict[str, float]:
    out = {"bm25": 1.0, "vector": 1.0, "graph": 0.6}
    for part in get_settings().rrf_weights.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            try:
                out[k.strip()] = float(v)
            except ValueError:
                pass
    return out


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def _ts_query(query: str) -> str | None:
    terms = []
    for w in words(query):
        lw = w.lower()
        if lw in STOP or len(lw) < 2:
            continue
        clean = re.sub(r"[^\w]", "", lw)
        if clean and clean not in terms:
            terms.append(clean)
    return " | ".join(terms[:24]) or None


# ---------------- каналы ----------------

def _bm25_pg(db: Session, query: str, docs: list[str], limit: int, negate: bool = False) -> list[tuple[str, float]]:
    tsq = _ts_query(query)
    if not tsq:
        return []
    op = "NOT IN" if negate else "IN"
    stmt = text(f"""
        SELECT c.id, ts_rank_cd(c.search_tsv, q, 32) AS r
        FROM chunks c, to_tsquery('russian', :tsq) q
        WHERE c.document_id {op} :docs AND c.search_tsv @@ q
        ORDER BY r DESC LIMIT :lim
    """).bindparams(bindparam("docs", expanding=True))
    return [(cid, float(r)) for cid, r in db.execute(stmt, {"tsq": tsq, "docs": docs or ["-"], "lim": limit}).all()]


def _bm25_py(rows: list[tuple[str, str, str]], query: str, limit: int) -> list[tuple[str, float]]:
    if not rows:
        return []
    scores = BM25([f"{sp} {st}" for _, sp, st in rows]).scores(query)
    ranked = sorted(((r[0], sc) for r, sc in zip(rows, scores, strict=True) if sc > 0), key=lambda x: -x[1])
    return ranked[:limit]


def _vector(db: Session, query: str, docs: list[str], limit: int) -> tuple[list[tuple[str, float]], str | None, float]:
    """Возвращает (ранжирование, причина недоступности, время эмбеддинга запроса)."""
    s = get_settings()
    models = [m for m in db.scalars(select(Chunk.embedding_model).where(
        Chunk.document_id.in_(docs), Chunk.embedding_model.is_not(None)).distinct())]
    if not models:
        return [], "в индексе нет векторов (эмбеддинги были недоступны при индексации)", 0.0
    ranked: list[tuple[str, float]] = []
    errors: list[str] = []
    embed_ms = 0.0
    for model in models:
        emb = embedder_for_model(model)
        if emb is None:
            errors.append(f"модель {model} недоступна")
            continue
        t = time.perf_counter()
        try:
            qvec = emb.embed([query], "query")[0]
        except EmbeddingUnavailable as exc:
            errors.append(str(exc))
            continue
        embed_ms += (time.perf_counter() - t) * 1000
        if s.is_postgres:
            dim = len(qvec)
            safe_model = model.replace("'", "")
            try:
                db.execute(text("SET LOCAL hnsw.ef_search = 100"))
                db.execute(text("SET LOCAL hnsw.iterative_scan = relaxed_order"))
            except Exception:  # старый pgvector — без итеративного скана
                db.rollback()
            stmt = text(f"""
                SELECT id, 1 - ((embedding::vector({dim})) <=> CAST(:q AS vector({dim}))) AS sim
                FROM chunks
                WHERE embedding_model = '{safe_model}' AND document_id IN :docs
                ORDER BY (embedding::vector({dim})) <=> CAST(:q AS vector({dim}))
                LIMIT :lim
            """).bindparams(bindparam("docs", expanding=True))
            ranked += [(cid, float(sim)) for cid, sim in db.execute(
                stmt, {"q": "[" + ",".join(f"{x:.7f}" for x in qvec) + "]", "docs": docs, "lim": limit}).all()]
        else:
            rows = db.execute(select(Chunk.id, Chunk.embedding).where(
                Chunk.document_id.in_(docs), Chunk.embedding_model == model)).all()
            ranked += [(cid, _cosine(qvec, e)) for cid, e in rows if e]
    ranked.sort(key=lambda x: -x[1])
    return ranked[:limit], ("; ".join(errors) if errors and not ranked else None), embed_ms


# ---------------- поиск ----------------

def tri_hybrid_search(db: Session, query: str, allowed_docs: list[str], top_k: int = 6, mode: str = "hybrid",
                      use_graph: bool = True, collect_denied: bool = True) -> SearchOutcome:
    s = get_settings()
    t0 = time.perf_counter()
    spans: dict[str, float] = {}
    lim = s.retrieval_candidates
    candidates = db.scalar(select(Chunk.id).where(Chunk.document_id.in_(allowed_docs)).limit(1)) if allowed_docs else None
    py_rows: list[tuple[str, str, str]] = []
    if not s.is_postgres and allowed_docs:
        py_rows = [tuple(r) for r in db.execute(select(Chunk.id, Chunk.section_path, Chunk.search_text)
                                                .where(Chunk.document_id.in_(allowed_docs))).all()]

    ranks: dict[str, dict[str, int]] = {c: {} for c in CHANNELS}
    bm25: dict[str, float] = {}
    if mode in ("hybrid", "bm25") and candidates:
        t = time.perf_counter()
        ranked = _bm25_pg(db, query, allowed_docs, lim) if s.is_postgres else _bm25_py(py_rows, query, lim)
        bm25 = dict(ranked)
        ranks["bm25"] = {cid: i + 1 for i, (cid, _) in enumerate(ranked)}
        spans["bm25"] = round((time.perf_counter() - t) * 1000, 1)

    vec: dict[str, float] = {}
    fallback_reason = None
    if mode in ("hybrid", "vector") and candidates:
        t = time.perf_counter()
        ranked_v, fallback_reason, embed_ms = _vector(db, query, allowed_docs, lim)
        ranked_v = [(c, sc) for c, sc in ranked_v if sc >= s.min_vector_similarity * 0.5]
        vec = dict(ranked_v)
        ranks["vector"] = {cid: i + 1 for i, (cid, _) in enumerate(ranked_v)}
        spans["embed"] = round(embed_ms, 1)
        spans["vector"] = round((time.perf_counter() - t) * 1000 - embed_ms, 1)

    depth: dict[str, int] = {}
    seeds_n = 0
    if use_graph and mode == "hybrid" and candidates:
        t = time.perf_counter()
        primary = sorted(set(list(ranks["bm25"])[:3]) | set(list(ranks["vector"])[:3]))
        seeds = graph.seed_entities(db, query, primary)
        seeds_n = len(seeds)
        reached = graph.walk(db, seeds, allowed_docs, s.graph_max_hops)
        g = graph.graph_chunks(db, reached, allowed_docs, lim)
        ranks["graph"] = {cid: i + 1 for i, (cid, _, _) in enumerate(g)}
        depth = {cid: d for cid, _, d in g}
        spans["graph"] = round((time.perf_counter() - t) * 1000, 1)

    # ---- взвешенный RRF + rerank ----
    t = time.perf_counter()
    w, k = _weights(), s.rrf_k
    pool = set(ranks["bm25"]) | set(ranks["vector"]) | set(ranks["graph"])
    meta = {}
    if pool:
        meta = {c.id: (c, d, src) for c, d, src in db.execute(
            select(Chunk, Document, Source).join(Document, Document.id == Chunk.document_id)
            .join(Source, Source.id == Chunk.source_id).where(Chunk.id.in_(list(pool)))).all()}
    q_terms = set(tokenize(query))
    # нормировка на все запрошенные каналы: если канал ничего не нашёл, итоговая оценка честно ниже
    attempted = [c for c, on in (("bm25", mode in ("hybrid", "bm25")),
                                 ("vector", mode in ("hybrid", "vector") and fallback_reason is None),
                                 ("graph", use_graph and mode == "hybrid")) if on] or ["bm25"]
    max_rrf = sum(w[c] for c in attempted) / (k + 1)
    fresh_since = datetime.now(UTC) - timedelta(days=30)
    scored: list[tuple[str, float, float]] = []
    for cid in pool:
        if cid not in meta:
            continue
        c, d, _ = meta[cid]
        chunk_terms = set(tokenize(f"{c.section_path} {c.search_text}"))
        coverage = len(q_terms & chunk_terms) / len(q_terms) if q_terms else 0.0
        relevant = bm25.get(cid, 0) > 0 or vec.get(cid, 0) >= s.min_vector_similarity or \
            (cid in depth and coverage > 0)
        if not relevant:
            continue
        rrf = sum(w[ch] / (k + ranks[ch][cid]) for ch in CHANNELS if cid in ranks[ch])
        head_terms = set(tokenize(f"{d.title} {c.section_path}"))
        title_boost = 0.05 if q_terms & head_terms else 0.0
        indexed = d.indexed_at.replace(tzinfo=UTC) if d.indexed_at and d.indexed_at.tzinfo is None else d.indexed_at
        fresh_boost = 0.02 if indexed and indexed >= fresh_since else 0.0
        scored.append((cid, 0.7 * rrf / max_rrf + 0.3 * coverage + title_boost + fresh_boost, coverage))
    scored.sort(key=lambda x: -x[1])

    # кандидаты без дублей по содержимому
    candidates: list[tuple[str, float]] = []
    seen_hash: set[str] = set()
    for cid, score, _ in scored:
        h = meta[cid][0].content_hash
        if h not in seen_hash:
            seen_hash.add(h)
            candidates.append((cid, score))
    spans["rerank"] = round((time.perf_counter() - t) * 1000, 1)

    # кросс-энкодер: порог «по теме / мимо» и итоговый порядок (только основной режим hybrid)
    rerank_scores: dict[str, float] = {}
    reranked, below = False, 0
    reranker = get_reranker() if mode == "hybrid" and candidates else None
    if reranker is not None:
        t = time.perf_counter()
        pool_c = candidates[: s.rerank_candidates]
        try:
            # кросс-энкодер видит только очищенный текст (search_text): исходные значения ПДн в модель не идут
            logits = reranker.score(query, [f"{meta[cid][1].title}. {meta[cid][0].section_path}\n"
                                            f"{meta[cid][0].search_text}" for cid, _ in pool_c])
        except Exception as exc:  # сбой модели не должен ронять поиск
            log.warning("кросс-энкодер недоступен: %s", exc)
            logits = None
        if logits is not None:
            reranked = True
            rerank_scores = {cid: lg for (cid, _), lg in zip(pool_c, logits, strict=True)}
            # порядок решает кросс-энкодер (логит), гибрид — небольшая добавка (до rerank_hybrid_bonus единиц
            # логита), чтобы различать почти равные. Релевантность 0..1: 0.5 — на пороге, ~1 — уверенно по теме
            bonus = s.rerank_hybrid_bonus
            kept = []
            for cid, score in pool_c:
                if rerank_scores[cid] < s.rerank_min_score:
                    continue
                key = rerank_scores[cid] + bonus * min(1.0, score)
                kept.append((cid, 1 / (1 + math.exp(-(key - s.rerank_min_score) / 2)), key))
            below = len(pool_c) - len(kept)
            candidates = [(cid, rel) for cid, rel, _ in sorted(kept, key=lambda x: -x[2])]
        spans["cross_encoder"] = round((time.perf_counter() - t) * 1000, 1)

    hits: list[SearchHit] = []
    for cid, score in candidates:
        c, d, src = meta[cid]
        hits.append(SearchHit(
            chunk_id=cid, document_id=d.id, source_id=src.id, source_name=src.name, title=d.title, url=d.url,
            section_path=c.section_path or "", page_number=c.page_number, version=d.current_version, text=c.text,
            score=round(score, 4), bm25_score=round(bm25.get(cid, 0.0), 4),
            vector_similarity=None if cid not in vec else round(vec[cid], 4), graph_depth=depth.get(cid),
            ranks={ch: ranks[ch][cid] for ch in CHANNELS if cid in ranks[ch]},
            channels=[ch for ch in CHANNELS if cid in ranks[ch]], flags=list(d.sensitivity_flags or []),
            content_hash=c.content_hash,
            rerank_score=round(rerank_scores[cid], 3) if cid in rerank_scores else None))
        if len(hits) >= top_k:
            break

    if mode == "hybrid":
        strategy = ("tri_hybrid" if use_graph else "hybrid") if fallback_reason is None else "bm25_graph_fallback"
        if reranked:
            strategy += "+rerank"
    else:
        strategy = mode

    denied: list[dict] = []
    if collect_denied:
        t = time.perf_counter()
        denied = denied_demand(db, query, allowed_docs)
        spans["shadow"] = round((time.perf_counter() - t) * 1000, 1)
    spans["search_total"] = round((time.perf_counter() - t0) * 1000, 1)
    return SearchOutcome(hits=hits, strategy=strategy, candidates=len(py_rows) if py_rows else len(pool),
                         spans_ms=spans, fallback_reason=fallback_reason, denied_documents=denied, seeds=seeds_n,
                         reranked=reranked, below_threshold=below)


def denied_demand(db: Session, query: str, allowed_docs: list[str], limit: int = 5) -> list[dict]:
    """Какие закрытые для пользователя документы релевантны запросу (без содержимого) — метрика только для ИБ."""
    s = get_settings()
    active = select(Document.id).where(Document.deleted_at.is_(None), Document.status == "indexed")
    if s.is_postgres:
        ranked = _bm25_pg(db, query, allowed_docs, 30, negate=True)
        chunk_doc = dict(db.execute(select(Chunk.id, Chunk.document_id).where(
            Chunk.id.in_([c for c, _ in ranked]))).all()) if ranked else {}
        pairs = [(chunk_doc.get(c), sc) for c, sc in ranked]
        pairs = [(d, sc * 10) for d, sc in pairs if d]
    else:
        stmt = select(Chunk.id, Chunk.document_id, Chunk.section_path, Chunk.search_text).where(
            Chunk.document_id.in_(active))
        if allowed_docs:
            stmt = stmt.where(Chunk.document_id.not_in(allowed_docs))
        rows = db.execute(stmt).all()
        if not rows:
            return []
        scores = BM25([f"{sp} {st}" for _, _, sp, st in rows]).scores(query)
        pairs = [(r[1], sc) for r, sc in zip(rows, scores, strict=True) if sc > 1.0]
    best: dict[str, float] = {}
    for d, sc in pairs:
        best[d] = max(best.get(d, 0.0), sc)
    top = sorted(best.items(), key=lambda x: -x[1])[:limit]
    if not top:
        return []
    docs = {d.id: d for d in db.scalars(select(Document).where(Document.id.in_([d for d, _ in top]),
                                                               Document.deleted_at.is_(None)))}
    return [{"document_id": d, "title": docs[d].title, "source_id": docs[d].source_id, "score": round(sc, 3)}
            for d, sc in top if d in docs]


def hit_to_dict(h: SearchHit) -> dict:
    out = asdict(h)
    out.pop("content_hash", None)
    out["heading"] = h.section_path
    return out
