"""Structure-aware чанкинг: иерархия заголовков → section_path, маркеры страниц PDF → page_number,
абзацы упаковываются до size символов с перекрытием overlap внутри раздела. Крупные Markdown-таблицы
режутся строго по строкам, шапка таблицы дублируется в начало каждого дочернего фрагмента."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import PAGE_MARK

_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_SENTENCE = re.compile(r"(?<=[.!?…])\s+")
_TABLE_SEP = re.compile(r"^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")
SECTION_SEP = " > "


@dataclass
class ChunkDraft:
    position: int
    section_path: str
    text: str
    page_number: int | None = None
    char_start: int = 0
    char_end: int = 0


@dataclass
class _Block:
    text: str
    start: int
    end: int
    page: int | None
    table: bool = False


@dataclass
class _Piece:
    text: str
    start: int
    end: int
    page: int | None
    table: bool = False


def _blocks(text: str) -> list[tuple[str, list[_Block]]]:
    """Разделы (section_path, блоки). Блок — абзац или таблица с абсолютными смещениями в тексте."""
    sections: list[tuple[str, list[_Block]]] = []
    stack: list[tuple[int, str]] = []
    cur: list[_Block] = []
    page: int | None = None
    buf: list[tuple[str, int]] = []  # строки текущего блока со смещениями
    buf_table = False

    def flush_block():
        nonlocal buf, buf_table
        if buf:
            body = "\n".join(line for line, _ in buf).strip()
            if body:
                start = buf[0][1]
                end = buf[-1][1] + len(buf[-1][0])
                cur.append(_Block(body, start, end, page, buf_table))
        buf, buf_table = [], False

    def flush_section():
        flush_block()
        if cur:
            sections.append((SECTION_SEP.join(t for _, t in stack), list(cur)))
        cur.clear()

    offset = 0
    for line in text.split("\n"):
        line_start = offset
        offset += len(line) + 1
        stripped = line.strip()
        pm = PAGE_MARK.match(stripped)
        if pm:
            flush_block()
            page = int(pm.group(1))
            continue
        m = _HEADING.match(stripped)
        if m:
            flush_section()
            level = len(m.group(1))
            stack = [(lvl, t) for lvl, t in stack if lvl < level]
            stack.append((level, m.group(2).strip()))
            continue
        if not stripped:
            flush_block()
            continue
        is_table = stripped.startswith("|")
        if buf and is_table != buf_table:
            flush_block()
        buf_table = is_table
        buf.append((line, line_start))
    flush_section()
    return sections


def _split_table(b: _Block, size: int) -> list[_Piece]:
    lines = b.text.split("\n")
    if len(b.text) <= size or len(lines) < 3:
        return [_Piece(b.text, b.start, b.end, b.page, True)]
    header = lines[:2] if _TABLE_SEP.match(lines[1]) else lines[:1]
    rows = lines[len(header):]
    head = "\n".join(header)
    pieces, cur = [], []
    for row in rows:
        if cur and len(head) + sum(len(r) + 1 for r in cur) + len(row) + 1 > size:
            pieces.append(cur)
            cur = []
        cur.append(row)
    if cur:
        pieces.append(cur)
    # шапка таблицы повторяется в каждом дочернем фрагменте
    return [_Piece(head + "\n" + "\n".join(p), b.start, b.end, b.page, True) for p in pieces]


def _split_text(b: _Block, size: int) -> list[_Piece]:
    if len(b.text) <= size:
        return [_Piece(b.text, b.start, b.end, b.page)]
    out, cur, cur_start, pos = [], "", b.start, b.start
    for unit in _SENTENCE.split(b.text):
        while len(unit) > size:  # жёсткий разрез очень длинной фразы
            if cur:
                out.append(_Piece(cur, cur_start, pos, b.page))
                cur = ""
            out.append(_Piece(unit[:size], pos, pos + size, b.page))
            pos += size
            unit = unit[size:]
        if cur and len(cur) + len(unit) + 1 > size:
            out.append(_Piece(cur, cur_start, pos, b.page))
            cur, cur_start = unit, pos
        else:
            if not cur:
                cur_start = pos
            cur = f"{cur} {unit}" if cur else unit
        pos += len(unit) + 1
    if cur:
        out.append(_Piece(cur, cur_start, b.end, b.page))
    return out


def _tail(text: str, overlap: int) -> str:
    if overlap <= 0 or len(text) <= overlap:
        return text if overlap > 0 else ""
    tail = text[-overlap:]
    space = tail.find(" ")
    return tail[space + 1:] if 0 <= space < len(tail) // 2 else tail


def chunk_text(text: str, size: int = 900, overlap: int = 150) -> list[ChunkDraft]:
    chunks: list[ChunkDraft] = []
    for section, blocks in _blocks(text):
        pieces = [p for b in blocks for p in (_split_table(b, size) if b.table else _split_text(b, size))]
        cur: list[_Piece] = []
        cur_text = ""

        def emit():
            if cur:
                chunks.append(ChunkDraft(len(chunks), section, cur_text, cur[0].page,
                                         cur[0].start, max(p.end for p in cur)))

        for piece in pieces:
            if cur and (len(cur_text) + len(piece.text) + 2 > size or piece.table or cur[-1].table):
                emit()
                # перекрытие только между текстовыми фрагментами: таблицы режутся строго по строкам
                prefix = "" if (piece.table or cur[-1].table) else _tail(cur_text, overlap)
                cur, cur_text = [piece], (f"{prefix}\n\n{piece.text}" if prefix else piece.text)
            else:
                cur.append(piece)
                cur_text = f"{cur_text}\n\n{piece.text}" if cur_text else piece.text
        emit()
    return chunks
