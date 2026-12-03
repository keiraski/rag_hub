"""Обфускация чувствительных данных по regex-правилам.

Исходный текст хранится полностью; маскирование применяется на лету: stage="output" (вопрос,
фрагменты, документ, ответ LLM) и stage="index" (очищенная копия search_text для BM25/эмбеддингов/графа).
Исходные значения никогда не попадают в результат: хиты содержат только правило, позицию и действие.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

import regex

ACTIONS = ("mask_tail", "remove", "label", "hash", "template")  # remove = redact в терминах спецификации
SCOPES = ("index", "output", "both")
_FLAG_MAP = {"i": regex.IGNORECASE, "m": regex.MULTILINE, "s": regex.DOTALL, "x": regex.VERBOSE}


@dataclass
class RuleSpec:
    name: str
    pattern: str
    action: str
    entity_type: str = "SENSITIVE"
    action_param: str | None = None
    scope: str = "both"
    priority: int = 50
    flags: str = ""
    exceptions: list[str] = field(default_factory=list)
    validator: str | None = None
    enabled: bool = True
    id: str | None = None
    description: str | None = None
    flag_code: str = "CUSTOM"
    is_global_safety_net: bool = True
    severity_if_unflagged: str = "orange"
    owner_doc_id: str | None = None


@dataclass
class Hit:
    rule: str
    entity_type: str
    action: str
    start: int
    end: int
    flag_code: str = "CUSTOM"
    rule_id: str | None = None

    def as_dict(self) -> dict:
        # значение совпадения намеренно не включаем
        return {"rule": self.rule, "entity_type": self.entity_type, "action": self.action,
                "start": self.start, "end": self.end}


@dataclass
class MaskResult:
    text: str
    hits: list[Hit]
    errors: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for h in self.hits:
            out[h.rule] = out.get(h.rule, 0) + 1
        return out


def compile_flags(flags: str) -> int:
    value = 0
    for ch in flags or "":
        if ch not in _FLAG_MAP:
            raise ValueError(f"неизвестный флаг '{ch}' (допустимо: i, m, s, x)")
        value |= _FLAG_MAP[ch]
    return value


def luhn_ok(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if len(digits) < 12:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


VALIDATORS = {"luhn": luhn_ok}


class _Compiled:
    def __init__(self, spec: RuleSpec):
        self.spec = spec
        self.rx = regex.compile(spec.pattern, compile_flags(spec.flags))
        self.exceptions = [regex.compile(e) for e in (spec.exceptions or []) if e]
        if spec.action not in ACTIONS:
            raise ValueError(f"неизвестное действие {spec.action}")
        if spec.scope not in SCOPES:
            raise ValueError(f"неизвестная область {spec.scope}")
        self.validator = VALIDATORS.get(spec.validator or "")


class MaskingEngine:
    def __init__(self, rules: list[RuleSpec], secret: str = "", timeout: float = 0.5):
        self.secret = secret.encode()
        self.timeout = timeout
        self.rules: list[_Compiled] = []
        self.compile_errors: list[str] = []
        for spec in sorted(rules, key=lambda r: -r.priority):
            if not spec.enabled:
                continue
            try:
                self.rules.append(_Compiled(spec))
            except (regex.error, ValueError) as exc:
                self.compile_errors.append(f"{spec.name}: {exc}")

    # ---- replacement ----
    def _replacement(self, spec: RuleSpec, value: str) -> str:
        if spec.action == "remove":
            return ""
        if spec.action == "label":
            return spec.action_param or f"[{spec.entity_type}]"
        if spec.action == "template":
            return spec.action_param or "***"
        if spec.action == "hash":
            digest = hmac.new(self.secret, value.encode(), hashlib.sha256).hexdigest()[:10]
            return f"[{spec.entity_type}#{digest}]"
        # mask_tail: заменить все буквы/цифры, кроме последних N, сохранив разделители
        keep = int(spec.action_param or 4)
        total = sum(ch.isalnum() for ch in value)
        out, seen = [], 0
        for ch in value:
            if ch.isalnum():
                seen += 1
                out.append(ch if seen > total - keep else "*")
            else:
                out.append(ch)
        return "".join(out)

    def apply(self, text: str, stage: str) -> MaskResult:
        if not text:
            return MaskResult(text or "", [])
        spans: list[tuple[int, int, _Compiled]] = []
        errors: list[str] = []
        for rule in self.rules:
            if rule.spec.scope not in (stage, "both"):
                continue
            try:
                for m in rule.rx.finditer(text, timeout=self.timeout):
                    # если в паттерне есть группа value — маскируем только её
                    if "value" in rule.rx.groupindex and m.group("value") is not None:
                        start, end = m.span("value")
                    else:
                        start, end = m.span()
                    if start == end:
                        continue
                    value = text[start:end]
                    if any(e.search(value) for e in rule.exceptions):
                        continue
                    if rule.validator and not rule.validator(value):
                        continue
                    if any(start < e and s < end for s, e, _ in spans):
                        continue  # пересечение с правилом более высокого приоритета
                    spans.append((start, end, rule))
            except TimeoutError:
                errors.append(f"{rule.spec.name}: превышен таймаут regex")
        spans.sort(key=lambda s: s[0])
        out, hits, pos = [], [], 0
        for start, end, rule in spans:
            out.append(text[pos:start])
            out.append(self._replacement(rule.spec, text[start:end]))
            hits.append(Hit(rule.spec.name, rule.spec.entity_type, rule.spec.action, start, end,
                            rule.spec.flag_code, rule.spec.id))
            pos = end
        out.append(text[pos:])
        return MaskResult("".join(out), hits, errors)


# ---------- Тестер правила ----------

_NESTED_QUANT = regex.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


def lint_pattern(pattern: str) -> list[str]:
    warnings = []
    if regex.search(r"(?<!\\)\.[*+](?!\?)", pattern):
        warnings.append("Жадное выражение '.*' / '.+': может захватить лишний текст — используйте '.*?' или ограничьте класс символов.")
    if _NESTED_QUANT.search(pattern):
        warnings.append("Вложенные квантификаторы вида (a+)+: риск катастрофического возврата (ReDoS).")
    if "\\b" not in pattern and "(?<" not in pattern and "^" not in pattern:
        warnings.append("Нет границ слова (\\b) или lookaround: возможны срабатывания внутри длинных чисел/слов.")
    if regex.fullmatch(r"\\d\{\d+(,\d*)?\}", pattern.replace("\\b", "")):
        warnings.append("Голая последовательность цифр: высокий риск ложных срабатываний (телефоны, номера заказов).")
    return warnings


def try_rule(spec: RuleSpec, sample: str, secret: str = "", timeout: float = 0.5) -> dict:
    """Проверка правила на образце. Образец нигде не сохраняется и не логируется."""
    try:
        rx = regex.compile(spec.pattern, compile_flags(spec.flags))
    except regex.error as exc:
        return {"ok": False, "error": str(exc), "error_pos": getattr(exc, "pos", None),
                "matches": [], "before": sample, "after": sample, "warnings": []}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "error_pos": None,
                "matches": [], "before": sample, "after": sample, "warnings": []}
    warnings = lint_pattern(spec.pattern)
    try:
        if rx.fullmatch("", timeout=timeout) is not None:
            warnings.append("Выражение совпадает с пустой строкой.")
    except TimeoutError:
        pass
    test_spec = RuleSpec(**{**spec.__dict__, "scope": "both", "enabled": True})
    engine = MaskingEngine([test_spec], secret=secret, timeout=timeout)
    if engine.compile_errors:
        return {"ok": False, "error": "; ".join(engine.compile_errors), "error_pos": None,
                "matches": [], "before": sample, "after": sample, "warnings": warnings}
    res = engine.apply(sample, "output")
    covered = sum(h.end - h.start for h in res.hits)
    if sample and covered / len(sample) > 0.5:
        warnings.append(f"Правило закрывает {covered * 100 // len(sample)}% образца — похоже на слишком широкое выражение.")
    return {
        "ok": not res.errors,
        "error": "; ".join(res.errors) or None,
        "error_pos": None,
        "matches": [{"start": h.start, "end": h.end} for h in res.hits],
        "before": sample,
        "after": res.text,
        "warnings": warnings,
    }
