"""Граф сущностей с provenance-level ACL (защита от Graph Inference Leakage).

Узел виден, только если он упомянут хотя бы в одном разрешённом документе; переход по ребру возможен,
только если документ-доказательство ребра разрешён. Если два открытых документа связаны лишь через
закрытый, переход физически невозможен. Обход — один рекурсивный SQL-запрос (PostgreSQL и SQLite).
"""
from __future__ import annotations

from collections import defaultdict

from sqlalchemy import bindparam, select, text
from sqlalchemy.orm import Session

from ..ingestion.entities import query_candidates
from ..models import Document, Entity, EntityEdge, EntityMention

_WALK = text("""
WITH RECURSIVE walk(entity_id, depth) AS (
    SELECT e.id, 0 FROM entities e
    WHERE e.id IN :seeds
      AND EXISTS (SELECT 1 FROM entity_mentions em WHERE em.entity_id = e.id AND em.document_id IN :docs)
    UNION
    SELECT CASE WHEN ed.from_entity_id = w.entity_id THEN ed.to_entity_id ELSE ed.from_entity_id END,
           w.depth + 1
    FROM walk w
    JOIN entity_edges ed ON (ed.from_entity_id = w.entity_id OR ed.to_entity_id = w.entity_id)
    WHERE w.depth < :hops AND ed.document_id IN :docs
)
SELECT entity_id, MIN(depth) AS depth FROM walk GROUP BY entity_id
""").bindparams(bindparam("seeds", expanding=True), bindparam("docs", expanding=True))


def seed_entities(db: Session, query: str, chunk_ids: list[str] | None = None, limit: int = 12) -> list[str]:
    cands = query_candidates(query)
    seeds: list[str] = []
    if cands:
        for eid, alias in db.execute(select(Entity.id, Entity.alias_of)
                                     .where(Entity.canonical_name.in_(list(cands)))).all():
            seeds += [eid] + ([alias] if alias else [])
    if chunk_ids:  # сущности из лучших первичных хитов (BM25/вектор)
        seeds += list(db.scalars(select(EntityMention.entity_id).where(EntityMention.chunk_id.in_(chunk_ids))))
    out: list[str] = []
    for s in seeds:
        if s not in out:
            out.append(s)
    return out[:limit]


def walk(db: Session, seeds: list[str], docs: list[str], hops: int) -> dict[str, int]:
    if not seeds or not docs:
        return {}
    return {eid: int(d) for eid, d in db.execute(_WALK, {"seeds": seeds, "docs": docs, "hops": hops}).all()}


def graph_chunks(db: Session, reached: dict[str, int], docs: list[str], limit: int) -> list[tuple[str, float, int]]:
    """Фрагменты разрешённых документов, упоминающие достигнутые сущности: (chunk_id, score, min_depth)."""
    if not reached or not docs:
        return []
    score: dict[str, float] = defaultdict(float)
    depth: dict[str, int] = {}
    for cid, eid in db.execute(select(EntityMention.chunk_id, EntityMention.entity_id).where(
            EntityMention.entity_id.in_(list(reached)), EntityMention.document_id.in_(docs))).all():
        d = reached[eid]
        score[cid] += 1.0 / (1 + d)
        depth[cid] = min(depth.get(cid, 99), d)
    ranked = sorted(score.items(), key=lambda x: (-x[1], depth[x[0]]))[:limit]
    return [(cid, sc, depth[cid]) for cid, sc in ranked]


def explore(db: Session, entity: str, docs: list[str], hops: int = 2, max_nodes: int = 60) -> dict:
    """Подграф вокруг сущности строго в пределах прав пользователя (для API, MCP и UI)."""
    seeds = seed_entities(db, entity)
    reached = walk(db, seeds, docs, hops)
    if not reached:
        return {"entity": entity, "nodes": [], "edges": [], "documents": []}
    ids = sorted(reached, key=lambda e: reached[e])[:max_nodes]
    ents = {e.id: e for e in db.scalars(select(Entity).where(Entity.id.in_(ids)))}
    edges = db.scalars(select(EntityEdge).where(EntityEdge.from_entity_id.in_(ids), EntityEdge.to_entity_id.in_(ids),
                                                EntityEdge.document_id.in_(docs))).all()
    agg: dict[tuple[str, str, str], dict] = {}
    for ed in edges:
        k = (ed.from_entity_id, ed.to_entity_id, ed.relation_type)
        a = agg.setdefault(k, {"from": ed.from_entity_id, "to": ed.to_entity_id, "relation": ed.relation_type,
                               "weight": 0.0, "documents": []})
        a["weight"] += ed.weight
        if ed.document_id not in a["documents"]:
            a["documents"].append(ed.document_id)
    doc_rows = db.execute(select(EntityMention.entity_id, Document.id, Document.title)
                          .join(Document, Document.id == EntityMention.document_id)
                          .where(EntityMention.entity_id.in_(ids), EntityMention.document_id.in_(docs))).all()
    by_entity: dict[str, set[str]] = defaultdict(set)
    titles: dict[str, str] = {}
    for eid, did, title in doc_rows:
        by_entity[eid].add(did)
        titles[did] = title
    nodes = [{"id": eid, "name": ents[eid].display_name, "type": ents[eid].entity_type, "depth": reached[eid],
              "description": ents[eid].description, "documents": sorted(by_entity.get(eid, []))}
             for eid in ids if eid in ents]
    return {"entity": entity, "nodes": nodes, "edges": list(agg.values()),
            "documents": [{"id": d, "title": t} for d, t in sorted(titles.items(), key=lambda x: x[1])]}
