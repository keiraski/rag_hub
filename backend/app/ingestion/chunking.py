"""Чанкинг по структуре документа: разделы по заголовкам → абзацы → упаковка до size символов
с перекрытием overlap внутри раздела. Таблицы (строки '|') не разрываются, пока влезают."""
from __future__ import annotations

import re
from dataclasses import dataclass

_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_SENTENCE = re.compile(r"(?<=[.!?…])\s+")


@dataclass
class ChunkDraft:
    position: int
    heading: str | None
    text: str


def split_sections(text: str) -> list[tuple[str | None, str]]:
    sections: list[tuple[str | None, str]] = []
    stack: list[tuple[int, str]] = []
    buf: list[str] = []

    def flush():
        body = "\n".join(buf).strip()
        if body:
            sections.append((" › ".join(t for _, t in stack) or None, body))
        buf.clear()

    for line in text.splitlines():
        m = _HEADING.match(line)
        if m:
            flush()
            level = len(m.group(1))
            stack = [(lvl, t) for lvl, t in stack if lvl < level]
            stack.append((level, m.group(2).strip()))
        else:
            buf.append(line)
    flush()
    return sections


def _pieces(paragraph: str, size: int) -> list[str]:
    if len(paragraph) <= size:
        return [paragraph]
    units = paragraph.splitlines() if paragraph.lstrip().startswith("|") else _SENTENCE.split(paragraph)
    out, cur = [], ""
    for u in units:
        while len(u) > size:  # жёсткий разрез очень длинной строки
            if cur:
                out.append(cur)
                cur = ""
            out.append(u[:size])
            u = u[size:]
        sep = "\n" if paragraph.lstrip().startswith("|") else " "
        if cur and len(cur) + len(u) + 1 > size:
            out.append(cur)
            cur = u
        else:
            cur = f"{cur}{sep}{u}" if cur else u
    if cur:
        out.append(cur)
    return out


def _tail(text: str, overlap: int) -> str:
    if overlap <= 0 or len(text) <= overlap:
        return text if overlap > 0 else ""
    tail = text[-overlap:]
    space = tail.find(" ")
    return tail[space + 1:] if 0 <= space < len(tail) // 2 else tail


def chunk_text(text: str, size: int = 900, overlap: int = 150) -> list[ChunkDraft]:
    chunks: list[ChunkDraft] = []
    for heading, body in split_sections(text):
        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()]
        pieces = [piece for p in paragraphs for piece in _pieces(p, size)]
        cur = ""
        for piece in pieces:
            if cur and len(cur) + len(piece) + 2 > size:
                chunks.append(ChunkDraft(len(chunks), heading, cur))
                prefix = _tail(cur, overlap)
                cur = f"{prefix}\n\n{piece}" if prefix else piece
            else:
                cur = f"{cur}\n\n{piece}" if cur else piece
        if cur:
            chunks.append(ChunkDraft(len(chunks), heading, cur))
    return chunks
