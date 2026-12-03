"""RAG-ответ с цитатами. Всё, что уходит в LLM и возвращается клиенту, проходит рубеж
маскирования «выдача»."""
from __future__ import annotations

import logging
import re
import time

from sqlalchemy.orm import Session

from ..audit import log_event
from ..llm.gigachat import GigaChatError
from ..llm.provider import get_llm
from ..masking.engine import MaskingEngine
from ..retrieval.hybrid import SearchHit, SearchOutcome

log = logging.getLogger("raghub.rag")

NO_ANSWER = "Не знаю: в доступных вам источниках нет ответа на этот вопрос."
SYSTEM_PROMPT = (
    "Ты — корпоративный ассистент RAG Hub. Отвечай по-русски, кратко и по делу, ТОЛЬКО на основе "
    "пронумерованных фрагментов из базы знаний. После каждого утверждения ставь ссылку на фрагмент "
    "в формате [n]. Если во фрагментах нет ответа, ответь ровно: «" + NO_ANSWER + "» "
    "Не выдумывай факты. Значения, скрытые маской ([EMAIL], ***, [TOKEN] и т.п.), не пытайся восстановить."
)
_CITE = re.compile(r"\[(\d{1,2})\]")


def build_prompt(question: str, hits: list[SearchHit]) -> list[dict]:
    parts = []
    for i, h in enumerate(hits, 1):
        head = f"{h.title}" + (f" — {h.heading}" if h.heading else "")
        parts.append(f"[{i}] {head}\n{h.text}")
    user = "Фрагменты базы знаний:\n\n" + "\n\n---\n\n".join(parts) + f"\n\nВопрос: {question}"
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}]


def extractive_answer(hits: list[SearchHit]) -> str:
    lines = ["LLM не подключена — наиболее релевантные фрагменты:"]
    for i, h in enumerate(hits[:3], 1):
        snippet = h.text.strip().replace("\n", " ")
        lines.append(f"[{i}] {snippet[:350]}{'…' if len(snippet) > 350 else ''}")
    return "\n\n".join(lines)


def generate(db: Session, ctx, question_masked: str, outcome: SearchOutcome, masker: MaskingEngine) -> dict:
    hits = outcome.hits
    if not hits:
        return {"answer": NO_ANSWER, "status": "no_answer", "citations": [], "model": None, "usage": {}}

    # рубеж 2: фрагменты маскируются перед отправкой в LLM и клиенту
    out_counts: dict[str, int] = {}
    for h in hits:
        res = masker.apply(h.text, "output")
        h.text = res.text
        for k, v in res.counts().items():
            out_counts[k] = out_counts.get(k, 0) + v

    llm = get_llm()
    t0 = time.perf_counter()
    model, usage, status = None, {}, "answered"
    if llm is None:
        answer, model = extractive_answer(hits), "extractive"
    else:
        try:
            r = llm.chat(build_prompt(question_masked, hits))
            answer, model, usage = r["content"], r["model"], r.get("usage", {})
        except GigaChatError as exc:
            log.warning("LLM error: %s", exc)
            answer, model, status = extractive_answer(hits), "extractive-fallback", "llm_error"
    latency = round((time.perf_counter() - t0) * 1000, 1)

    res = masker.apply(answer, "output")
    answer = res.text
    for k, v in res.counts().items():
        out_counts[k] = out_counts.get(k, 0) + v

    used = sorted({int(n) for n in _CITE.findall(answer) if 1 <= int(n) <= len(hits)})
    if answer.strip().startswith("Не знаю"):
        status = "no_answer"
    elif not used and status == "answered":
        status = "answered_without_citations"
    if model == "extractive":
        used = list(range(1, min(3, len(hits)) + 1))

    citations = [
        {"n": i, "document_id": hits[i - 1].document_id, "chunk_id": hits[i - 1].chunk_id,
         "title": hits[i - 1].title, "heading": hits[i - 1].heading, "url": hits[i - 1].url,
         "source": hits[i - 1].source_name, "score": hits[i - 1].score,
         "quote": hits[i - 1].text[:400]}
        for i in used
    ]
    if out_counts:
        log_event(db, "masking", ctx, action="answer", data={"stage": "output", "counts": out_counts})
    log_event(db, "generation", ctx, action="answer", status=status, latency_ms=latency,
              tokens=usage.get("total_tokens"),
              data={"model": model, "usage": usage, "citations": [c["document_id"] for c in citations],
                    "context_chunks": [h.chunk_id for h in hits]})
    return {"answer": answer, "status": status, "citations": citations, "model": model, "usage": usage}
