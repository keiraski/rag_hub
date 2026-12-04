"""RAG-ответ с цитатами. Всё, что уходит в LLM и возвращается клиенту, проходит рубеж
маскирования «выдача»."""
from __future__ import annotations

import logging
import re
import time

from sqlalchemy.orm import Session

from ..audit import log_event
from ..llm.base import LLMError
from ..llm.provider import get_llm
from ..masking.service import Dlp
from ..retrieval.hybrid import SearchHit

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
        head = f"{h.title}" + (f" — {h.section_path}" if h.section_path else "") +             (f" (стр. {h.page_number})" if h.page_number else "")
        parts.append(f"[{i}] {head}\n{h.text}")
    user = "Фрагменты базы знаний:\n\n" + "\n\n---\n\n".join(parts) + f"\n\nВопрос: {question}"
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}]


def extractive_answer(hits: list[SearchHit], error: str | None = None) -> str:
    head = (f"LLM недоступна ({error}) — наиболее релевантные фрагменты:" if error
            else "LLM не подключена (настройте модель в консоли: «Модель (LLM)») — наиболее релевантные фрагменты:")
    lines = [head]
    for i, h in enumerate(hits[:3], 1):
        snippet = h.text.strip().replace("\n", " ")
        lines.append(f"[{i}] {snippet[:350]}{'…' if len(snippet) > 350 else ''}")
    return "\n\n".join(lines)


def generate(db: Session, ctx, question_masked: str, hits: list[SearchHit], dlp: Dlp) -> dict:
    """hits уже прошли DLP на лету (маскирование по эффективным правилам каждого документа)."""
    if not hits:
        return {"answer": NO_ANSWER, "status": "no_answer", "citations": [], "model": None, "usage": {}}
    t0 = time.perf_counter()
    try:
        llm = get_llm(db)
    except Exception as exc:  # ошибка конфигурации клиента — не роняем запрос
        log.exception("LLM client init failed")
        llm, init_error = None, str(exc)[:300]
    else:
        init_error = None
    model, usage, status, llm_error = None, {}, "answered", None
    if llm is None:
        answer, model = extractive_answer(hits, init_error), "extractive"
        if init_error:
            model, status, llm_error = "extractive-fallback", "llm_error", init_error
    else:
        try:
            r = llm.chat(build_prompt(question_masked, hits))
            answer, model, usage = r["content"], r["model"], r.get("usage", {})
        except Exception as exc:  # любой сбой LLM (ключ, сеть, лимит, формат) → ответ из фрагментов, не 500
            llm_error = str(exc)[:300]
            if isinstance(exc, LLMError):
                log.warning("LLM error: %s", llm_error)
            else:
                log.exception("LLM error (unexpected): %s", llm_error)
            answer, model, status = extractive_answer(hits, llm_error), "extractive-fallback", "llm_error"
    latency = round((time.perf_counter() - t0) * 1000, 1)
    ctx.spans["llm"] = latency
    t = time.perf_counter()
    answer = dlp.mask(answer, None, "answer")  # страховка: ответ LLM тоже проходит DLP
    ctx.span("dlp", t)

    used = sorted({int(n) for n in _CITE.findall(answer) if 1 <= int(n) <= len(hits)})
    if answer.strip().startswith("Не знаю"):
        status = "no_answer"
    elif not used and status == "answered":
        status = "answered_without_citations"
    if model == "extractive":
        used = list(range(1, min(3, len(hits)) + 1))

    citations = [
        {"n": i, "document_id": h.document_id, "chunk_id": h.chunk_id, "title": h.title,
         "heading": h.section_path or None, "section_path": h.section_path or None, "page_number": h.page_number,
         "version": h.version, "url": h.url, "source": h.source_name, "score": h.score, "quote": h.text[:400]}
        for i in used for h in [hits[i - 1]]
    ]
    log_event(db, "generation", ctx, action="answer", status=status, latency_ms=latency,
              tokens=usage.get("total_tokens"),
              data={"model": model, "usage": usage, "llm_error": llm_error,
                    "citations": [c["document_id"] for c in citations],
                    "context_chunks": [h.chunk_id for h in hits]})
    return {"answer": answer, "status": status, "citations": citations, "model": model, "usage": usage}
