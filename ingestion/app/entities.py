"""Deterministic entity & abbreviation extraction (abbr_align + pymorphy3) on secret-scrubbed text."""

from functools import lru_cache
import re

import pymorphy3

from app.schemas import ExtractedEdge, ExtractedEntity, ParsedChunk

DEFAULT_SECRET_PATTERNS = [
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]+PRIVATE KEY-----|$)",
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b",
    r"\b(?:sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{16,}|gh[pou]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16})\b",
    r"(?i)\b(?:token|api_key|secret|password|access_token)=[^&\s)\"'<>]+",
    r"\b\d{3}[- ]\d{3}[- ]\d{3}[ -]?\d{2}\b",
    r"(?:^|[^\w+])(\+?[78][ -]?(?:\([0-9]{3}\)|[0-9]{3})[ -]?[0-9]{3}[ -]?[0-9]{2}[ -]?[0-9]{2})\b",
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:[A-Za-z]{2,}|xn--[A-Za-z0-9-]{2,})\b",
    r"\b(?:\d[ -]?){12,18}\d\b",
    r"\b(?:\d{10}|\d{12})\b",
]

ABBR_PAREN_RE = re.compile(r"([A-Za-zА-Яа-яЁё0-9][A-Za-zА-Яа-яЁё0-9\s\-]{3,90}?)\s*\(([A-ZА-ЯЁ][A-ZА-ЯЁ0-9\-]{1,12})\)")
REPO_RE = re.compile(r"\b([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\b")
SERVICE_KEBAB_RE = re.compile(r"\b([a-z][a-z0-9]+(?:-[a-z0-9]+){1,4})\b")
DOC_REF_RE = re.compile(r"\b(ADR-\d{1,5}|JIRA-\d{1,6}|INC-\d{1,6}|RFC-\d{1,5})\b", re.IGNORECASE)
TAG_RE = re.compile(r"(?<!\S)#([A-Za-zА-Яа-яЁё0-9_\-]{2,32})\b")
WORD_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9\-]{3,}")

STOP_WORDS = {
    "для", "или", "при", "без", "под", "над", "через", "после", "перед", "между",
    "это", "как", "что", "если", "того", "быть", "все", "всех", "его", "она", "они",
    "the", "and", "for", "with", "from", "that", "this", "into", "http", "https",
}


@lru_cache(maxsize=1)
def _morph() -> pymorphy3.MorphAnalyzer:
    return pymorphy3.MorphAnalyzer()


def scrub_secrets(text: str, extra_patterns: list[str] | None = None) -> str:
    """Redact sensitive tokens from a temporary copy before any entity extraction."""
    cleaned = text
    for pat in [*DEFAULT_SECRET_PATTERNS, *(extra_patterns or [])]:
        try:
            cleaned = re.sub(pat, " [SCRUBBED] ", cleaned)
        except re.error:
            continue
    return cleaned


def abbr_align(long_form: str, short_form: str) -> str | None:
    """Align abbreviation letters backward against candidate words (Schwartz-Hearst style)."""
    short_clean = re.sub(r"[^A-Za-zА-Яа-яЁё0-9]", "", short_form).upper()
    if len(short_clean) < 2:
        return None
    spans = list(re.finditer(r"[^\s\-]+", long_form))
    if len(spans) < len(short_clean):
        return None

    candidate = spans[-len(short_clean) :]
    initials = "".join(m.group(0)[0].upper() for m in candidate)
    if initials == short_clean:
        return long_form[candidate[0].start() : candidate[-1].end()].strip()

    # Fallback: allow a wider window of up to 2x words (e.g. skipped prepositions)
    window = spans[-(min(len(spans), len(short_clean) * 2)) :]
    if _subsequence_initials_match([m.group(0) for m in window], short_clean):
        return long_form[window[0].start() : window[-1].end()].strip()
    return None


def _subsequence_initials_match(words: list[str], abbr: str) -> bool:
    idx = 0
    for w in words:
        if idx < len(abbr) and w and w[0].upper() == abbr[idx]:
            idx += 1
    return idx == len(abbr)


def lemmatize_term(token: str) -> str:
    """Normalize Russian/Latin word to lowercase canonical lemma."""
    low = token.strip().lower()
    if not low or low in STOP_WORDS:
        return ""
    if any("а" <= ch <= "я" or ch == "ё" for ch in low):
        parsed = _morph().parse(low)
        if parsed:
            return parsed[0].normal_form
    return low


def analyze_query(query: str) -> tuple[list[str], list[str]]:
    """Extract normalized lemmas and structural terms from a search query."""
    cleaned = scrub_secrets(query)
    terms: list[str] = []
    lemmas: list[str] = []
    seen_l: set[str] = set()
    seen_t: set[str] = set()

    for m in [*DOC_REF_RE.findall(cleaned), *SERVICE_KEBAB_RE.findall(cleaned), *REPO_RE.findall(cleaned)]:
        val = m.lower()
        if val not in seen_t:
            seen_t.add(val)
            terms.append(val)

    for tok in WORD_RE.findall(cleaned):
        if len(tok) >= 2 and tok.isupper() and tok not in seen_t:
            seen_t.add(tok.lower())
            terms.append(tok.lower())
        lemma = lemmatize_term(tok)
        if lemma and len(lemma) >= 3 and lemma not in seen_l:
            seen_l.add(lemma)
            lemmas.append(lemma)
    return lemmas, terms


def extract_entities_and_edges(
    full_raw_text: str,
    chunks: list[ParsedChunk],
    extra_secret_patterns: list[str] | None = None,
) -> tuple[list[ExtractedEntity], list[ExtractedEdge], list[str]]:
    """Extract entities, abbreviation aliases, tags, and co-occurrence edges safely."""
    scrub_secrets(full_raw_text, extra_secret_patterns)
    entities: list[ExtractedEntity] = []
    edges: list[ExtractedEdge] = []
    tags_set: set[str] = set()
    seen_ent_chunk: set[tuple[str, str, int]] = set()
    edge_seen: set[tuple[str, str, str, str, str]] = set()

    for chunk in chunks:
        safe_text = scrub_secrets(chunk.content_text, extra_secret_patterns)
        chunk_ents: list[tuple[str, str]] = []

        def add_entity(etype: str, name: str, alias_of: str = "") -> None:
            norm = name.strip()
            if not norm or norm == "[SCRUBBED]":
                return
            key = (etype, norm, chunk.chunk_index)
            if key not in seen_ent_chunk:
                seen_ent_chunk.add(key)
                entities.append(
                    ExtractedEntity(
                        entity_type=etype,
                        canonical_name=norm,
                        alias_of_name=alias_of,
                        chunk_index=chunk.chunk_index,
                    )
                )
            chunk_ents.append((etype, norm))

        for long_cand, short in ABBR_PAREN_RE.findall(safe_text):
            aligned = abbr_align(long_cand, short)
            if aligned:
                canon = lemmatize_term(aligned) if " " not in aligned else aligned.lower()
                add_entity("component", canon)
                add_entity("abbreviation", short.upper(), alias_of=canon)

        for ref in DOC_REF_RE.findall(safe_text):
            add_entity("document_ref", ref.upper())
        for svc in SERVICE_KEBAB_RE.findall(safe_text):
            add_entity("service", svc.lower())
        for repo in REPO_RE.findall(safe_text):
            if not repo.startswith("http") and "SCRUBBED" not in repo:
                add_entity("repo", repo.lower())
        for tag in TAG_RE.findall(safe_text):
            t_low = tag.lower()
            tags_set.add(t_low)
            add_entity("tag", t_low)

        _add_cooccurrence_edges(chunk_ents, edges, edge_seen)

    return entities, edges, sorted(tags_set)


def _add_cooccurrence_edges(
    chunk_ents: list[tuple[str, str]],
    edges: list[ExtractedEdge],
    edge_seen: set[tuple[str, str, str, str, str]],
) -> None:
    unique_ents = list(dict.fromkeys(chunk_ents))[:12]
    for i in range(len(unique_ents)):
        for j in range(i + 1, len(unique_ents)):
            ft, fn = unique_ents[i]
            tt, tn = unique_ents[j]
            for a_t, a_n, b_t, b_n in ((ft, fn, tt, tn), (tt, tn, ft, fn)):
                k = (a_t, a_n, b_t, b_n, "CO_OCCURS")
                if k not in edge_seen:
                    edge_seen.add(k)
                    edges.append(
                        ExtractedEdge(
                            from_type=a_t,
                            from_name=a_n,
                            to_type=b_t,
                            to_name=b_n,
                            relation_type="CO_OCCURS",
                            weight=1.0,
                        )
                    )
