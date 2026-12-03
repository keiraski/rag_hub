"""Детерминированное извлечение сущностей для графа (на ОЧИЩЕННОМ тексте — секреты не становятся узлами).

Типы: issue (SUP-1423), document_ref (ADR-001, RFC-7), abbreviation (БД, CRM) с расшифровкой
«Полное название (АББР)» (abbr_align), term (лемматизированная расшифровка, alias_of → аббревиатура),
component (Kafka, PostgreSQL в русском тексте), repo (owner/name из ссылок GitHub), tag (метки документа).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..retrieval.text import lemma, words

_ISSUE = re.compile(r"\b([A-Z][A-Z0-9]{1,9})-(\d{1,6})\b")
_DOC_PREFIXES = {"ADR", "RFC", "KB", "DOC", "SPEC", "ТЗ"}
_ABBR_DEF = re.compile(r"((?:[А-ЯЁA-Z]?[а-яёa-z]+[\s-]+){1,6}[а-яёa-z]+)\s*\(([А-ЯЁA-Z]{2,8})\)")
_ABBR = re.compile(r"(?<![\w-])([А-ЯЁ]{2,6}|[A-Z]{2,6})(?![\w-])")
_COMPONENT = re.compile(r"(?<![\w.-])([A-Z][a-z]+(?:[A-Z][A-Za-z0-9]*)*|[A-Z][a-z]*[A-Z][A-Za-z]+)(?![\w-])")
_REPO = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
_ABBR_STOP = {"ID", "OK", "URL", "HTTP", "HTTPS", "TODO", "PDF", "DOCX", "MD", "TXT", "HTML", "JSON",
              "YAML", "IP", "PII", "ДА", "НЕТ", "РФ", "ООО", "АО", "ПАО", "ИП", "ФИО", "EMAIL", "PASSPORT",
              "TOKEN", "PASSWORD", "JWT", "INN", "API", "KEY"}
_COMPONENT_STOP = {"The", "This", "That", "For", "And", "With", "From", "When", "Use", "See", "Note",
                   "Readme", "Issue", "Issues", "Pull", "Request", "Description", "Status", "True", "False",
                   "None", "Api", "Key", "Token", "Email"}
MAX_PER_CHUNK = 15


@dataclass
class Found:
    entity_type: str
    canonical: str
    display: str
    description: str = ""
    alias_of: tuple[str, str] | None = None  # (type, canonical) основной сущности


@dataclass
class ChunkEntities:
    items: list[Found] = field(default_factory=list)

    def add(self, f: Found) -> None:
        if all((x.entity_type, x.canonical) != (f.entity_type, f.canonical) for x in self.items):
            self.items.append(f)


def lemma_phrase(text: str) -> str:
    return " ".join(lemma(w) for w in words(text))


def _cyrillic_ratio(text: str) -> float:
    letters = [c for c in text if c.isalpha()]
    return sum("а" <= c.lower() <= "я" or c in "ёЁ" for c in letters) / len(letters) if letters else 0.0


def _abbr_matches(full: str, abbr: str) -> bool:
    initials = "".join(w[0] for w in re.split(r"[\s-]+", full) if w).upper()
    return initials.endswith(abbr.upper()) or abbr.upper() in initials


def extract(text: str, tags: list[str] | None = None) -> ChunkEntities:
    out = ChunkEntities()
    for prefix, num in _ISSUE.findall(text):
        key = f"{prefix}-{num}"
        etype = "document_ref" if prefix in _DOC_PREFIXES else "issue"
        out.add(Found(etype, key.lower(), key))
    for full, abbr in _ABBR_DEF.findall(text):
        full = full.strip()
        # берём хвост фразы длиной в число букв аббревиатуры (abbr_align)
        tail = " ".join(re.split(r"\s+", full)[-len(abbr):])
        if not _abbr_matches(tail, abbr):
            continue
        out.add(Found("abbreviation", abbr.lower(), abbr, description=tail))
        out.add(Found("term", lemma_phrase(tail), tail, alias_of=("abbreviation", abbr.lower())))
    for abbr in _ABBR.findall(text):
        if abbr not in _ABBR_STOP:
            out.add(Found("abbreviation", abbr.lower(), abbr))
    if _cyrillic_ratio(text) > 0.5:  # латинские имена в русском тексте — почти всегда компоненты/сервисы
        for comp in _COMPONENT.findall(text):
            if comp not in _COMPONENT_STOP and len(comp) >= 3 and not comp.isupper():
                out.add(Found("component", comp.lower(), comp))
    for repo in _REPO.findall(text):
        repo = repo.rstrip(".").removesuffix(".git")
        out.add(Found("repo", repo.lower(), repo))
    for t in tags or []:
        out.add(Found("tag", t.lower(), t))
    out.items = out.items[:MAX_PER_CHUNK]
    return out


def query_candidates(query: str) -> set[str]:
    """Канонические имена, которые могут встретиться в запросе: слова, леммы, n-граммы лемм, ключи задач."""
    ws = words(query)
    lemmas = [lemma(w) for w in ws]
    cands = {w.lower() for w in ws} | set(lemmas)
    for n in (2, 3, 4):
        cands |= {" ".join(lemmas[i:i + n]) for i in range(len(lemmas) - n + 1)}
    cands |= {f"{p}-{n}".lower() for p, n in _ISSUE.findall(query)}
    return {c for c in cands if len(c) >= 2}
