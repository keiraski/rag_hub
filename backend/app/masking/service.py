"""DLP на лету: эффективный набор правил документа = правила его флагов ∪ правила владельца ∪ глобальная
страховка. Срабатывание по флагу → 🟢 dlp_event; срабатывание страховки без флага → маскирование до выдачи
и инцидент 🟠/🔴."""
from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import alerts
from ..audit import metrics
from ..config import get_settings
from ..models import DlpEvent, MaskingRule
from .engine import MaskingEngine, MaskResult, RuleSpec

if TYPE_CHECKING:
    from ..api.deps import RequestContext
    from ..models import Document


def rule_to_spec(r: MaskingRule) -> RuleSpec:
    return RuleSpec(
        id=r.id, name=r.name, pattern=r.pattern, action=r.action, entity_type=r.entity_type,
        action_param=r.action_param, scope=r.scope, priority=r.priority, flags=r.flags or "",
        exceptions=list(r.exceptions or []), validator=r.validator, enabled=r.enabled,
        flag_code=r.flag_code, is_global_safety_net=r.is_global_safety_net,
        severity_if_unflagged=r.severity_if_unflagged, owner_doc_id=r.owner_doc_id,
    )


class Dlp:
    """Правила читаются на каждый запрос/синк: изменения применяются сразу, без переиндексации."""

    def __init__(self, db: Session):
        s = get_settings()
        self.secret, self.timeout = s.hub_secret, s.regex_timeout_sec
        specs = [rule_to_spec(r) for r in db.scalars(select(MaskingRule).where(MaskingRule.enabled.is_(True)))]
        self.global_rules = [r for r in specs if r.owner_doc_id is None]
        self.doc_rules: dict[str, list[RuleSpec]] = {}
        for r in specs:
            if r.owner_doc_id:
                self.doc_rules.setdefault(r.owner_doc_id, []).append(r)
        self._engines: dict[tuple, MaskingEngine] = {}
        # (document_id, rule_id, rule_name, flag, location, action, flagged) -> matches
        self.events: Counter = Counter()
        self.unflagged: dict[tuple[str, str], dict] = {}
        self.compile_errors: list[str] = []
        self.counts: Counter = Counter()  # rule -> matches (для журнала и метрик)

    def _engine(self, key: tuple, rules: list[RuleSpec]) -> MaskingEngine:
        eng = self._engines.get(key)
        if eng is None:
            eng = MaskingEngine(rules, secret=self.secret, timeout=self.timeout)
            self.compile_errors += [e for e in eng.compile_errors if e not in self.compile_errors]
            self._engines[key] = eng
        return eng

    def engine_global(self) -> MaskingEngine:
        """Для текста без документа (вопрос, ответ LLM, тестер): все глобальные правила."""
        return self._engine(("global",), self.global_rules)

    def engine_for(self, doc: Document) -> MaskingEngine:
        flags = frozenset(doc.sensitivity_flags or [])
        rules = [r for r in self.global_rules if r.is_global_safety_net or r.flag_code in flags]
        rules += self.doc_rules.get(doc.id, [])
        return self._engine(("doc", doc.id, flags), rules)

    # ---- применение ----
    def mask_index(self, text: str) -> MaskResult:
        """Гигиена индекса: очищенная копия для BM25, эмбеддингов и извлечения сущностей."""
        return self.engine_global().apply(text, "index")

    def mask(self, text: str, doc: Document | None = None, location: str = "chunk_text",
             stage: str = "retrieval_output") -> str:
        if not text:
            return text or ""
        engine = self.engine_for(doc) if doc is not None else self.engine_global()
        res = engine.apply(text, "output")
        self._record(res, doc, location, stage)
        return res.text

    def scan(self, text: str, doc: Document) -> MaskResult:
        """Первичный DLP-скан сырого текста при индексации (страховочные правила + флаги + правила владельца)."""
        res = self.engine_for(doc).apply(text, "output")
        self._record(res, doc, "document", "ingestion_scan")
        return res

    def _record(self, res: MaskResult, doc: Document | None, location: str, stage: str) -> None:
        if not res.hits:
            return
        flags = set(doc.sensitivity_flags or []) if doc is not None else set()
        own = {r.id for r in self.doc_rules.get(doc.id, [])} if doc is not None else set()
        by_rule = {r.id: r for r in self.global_rules}
        for h in res.hits:
            self.counts[h.rule] += 1
            flagged = doc is None or h.flag_code in flags or h.rule_id in own
            self.events[(doc.id if doc is not None else None, h.rule_id, h.rule, h.flag_code, location, h.action,
                         flagged, stage)] += 1
            spec = by_rule.get(h.rule_id)
            if doc is not None and not flagged and spec is not None:
                key = (doc.id, h.flag_code)
                entry = self.unflagged.setdefault(key, {"severity": spec.severity_if_unflagged, "rule": h.rule,
                                                        "count": 0, "stage": stage, "title": doc.title})
                entry["count"] += 1

    def flush(self, db: Session, ctx: RequestContext | None = None) -> None:
        """Пишет dlp_events (без значений) и инциденты для срабатываний страховки без флага."""
        if not self.events:
            return
        rid = ctx.request_id if ctx else None
        for (doc_id, rule_id, rule, flag, location, action, flagged, stage), n in self.events.items():
            db.add(DlpEvent(request_id=rid, document_id=doc_id, rule_id=rule_id, rule_name=rule, flag_code=flag,
                            stage=stage, action_applied=action, location=location, matches_count=n,
                            was_doc_flagged=flagged))
            metrics.MASKING.labels(rule, stage).inc(n)
        db.commit()
        for (doc_id, flag), e in self.unflagged.items():
            alerts.unflagged(db, document_id=doc_id, flag_code=flag, severity=e["severity"], rule=e["rule"],
                             count=e["count"], stage=e["stage"], title=e["title"], ctx=ctx)
        self.events.clear()
        self.unflagged.clear()


def load_engine(db: Session) -> MaskingEngine:
    """Совместимость: глобальный движок (тестер правил, превью)."""
    return Dlp(db).engine_global()
