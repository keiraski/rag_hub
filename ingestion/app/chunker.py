"""Structure-aware chunker with overlap, table header injection, token budget, and protected spans."""

import re

from app.parsers import ParsedPage
from app.schemas import PageSpan, ParsedChunk

HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
TABLE_ROW_RE = re.compile(r"^\|.*\|\s*$")
TABLE_SEP_RE = re.compile(r"^\|\s*:?-{3,}:?(?:\s*\|\s*:?-{3,}:?)*\s*\|\s*$")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\([^)]+\)")
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]+PRIVATE KEY-----|$)"
)


def estimate_tokens(text: str) -> int:
    """Conservatively estimate token count for Cyrillic/Latin/code under 512-token limits."""
    words = len(text.split())
    by_chars = max(1, (len(text) + 2) // 3)
    return max(words, by_chars)


def chunk_pages(
    pages: list[ParsedPage],
    chunk_size: int = 1000,
    chunk_overlap: int = 180,
    max_tokens: int = 420,
    secret_patterns: list[str] | None = None,
) -> tuple[str, list[PageSpan], list[ParsedChunk]]:
    """Build raw_content, page span map, and structure-aware chunks."""
    if not pages:
        return "", [], []

    raw_parts: list[str] = []
    page_spans: list[PageSpan] = []
    chunks: list[ParsedChunk] = []
    cursor = 0
    heading_stack: list[tuple[int, str]] = []
    extra_res = _compile_patterns(secret_patterns or [])

    for idx, page in enumerate(pages):
        if idx > 0:
            raw_parts.append("\n\n")
            cursor += 2
        start = cursor
        raw_parts.append(page.markdown)
        cursor += len(page.markdown)

        page_chunks, heading_stack = _chunk_single_page(
            page.markdown,
            page.page_number,
            start,
            heading_stack,
            chunk_size,
            chunk_overlap,
            max_tokens,
            extra_res,
            len(chunks),
        )
        chunks.extend(page_chunks)
        if page.page_number is not None:
            sec = page_chunks[0].section_path if page_chunks else _format_headings(heading_stack)
            page_spans.append(PageSpan(page=page.page_number, char_start=start, char_end=cursor, section_path=sec))

    return "".join(raw_parts), page_spans, chunks


def _compile_patterns(patterns: list[str]) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = [PEM_BLOCK_RE]
    for p in patterns:
        try:
            compiled.append(re.compile(p))
        except re.error:
            continue
    return compiled


def _chunk_single_page(
    text: str,
    page_num: int | None,
    base_offset: int,
    heading_stack: list[tuple[int, str]],
    chunk_size: int,
    chunk_overlap: int,
    max_tokens: int,
    protected_res: list[re.Pattern[str]],
    start_index: int,
) -> tuple[list[ParsedChunk], list[tuple[int, str]]]:
    blocks = _split_blocks_with_headings(text, heading_stack)
    out: list[ParsedChunk] = []
    prev_tail = ""
    chunk_idx = start_index

    for blk_type, sec_path, blk_text, rel_start, rel_end in blocks:
        if blk_type == "table":
            table_chunks = _split_table_block(
                blk_text, sec_path, page_num, base_offset + rel_start, chunk_size, max_tokens, chunk_idx
            )
            out.extend(table_chunks)
            chunk_idx += len(table_chunks)
            prev_tail = ""
            continue

        prose_chunks = _split_prose_block(
            blk_text,
            sec_path,
            page_num,
            base_offset + rel_start,
            prev_tail,
            chunk_size,
            chunk_overlap,
            max_tokens,
            protected_res,
            chunk_idx,
        )
        out.extend(prose_chunks)
        chunk_idx += len(prose_chunks)
        prev_tail = _compute_overlap_tail(blk_text, chunk_overlap, protected_res)

    return out, heading_stack


def _split_blocks_with_headings(
    text: str, heading_stack: list[tuple[int, str]]
) -> list[tuple[str, str, str, int, int]]:
    lines = text.splitlines(keepends=True)
    blocks: list[tuple[str, str, str, int, int]] = []
    buf: list[str] = []
    buf_type = "prose"
    buf_start = 0
    pos = 0

    def flush(end_pos: int) -> None:
        if not buf:
            return
        content = "".join(buf).strip()
        if content:
            blocks.append((buf_type, _format_headings(heading_stack), content, buf_start, end_pos))
        buf.clear()

    for line in lines:
        stripped = line.rstrip("\r\n")
        if m := HEADING_RE.match(stripped):
            flush(pos)
            level, title = len(m.group(1)), m.group(2).strip()
            heading_stack[:] = [h for h in heading_stack if h[0] < level]
            heading_stack.append((level, title))
            buf_type = "prose"
            buf_start = pos
            buf.append(line)
        elif TABLE_ROW_RE.match(stripped):
            if buf_type != "table":
                flush(pos)
                buf_type = "table"
                buf_start = pos
            buf.append(line)
        else:
            if buf_type == "table":
                flush(pos)
                buf_type = "prose"
                buf_start = pos
            if not buf:
                buf_start = pos
            buf.append(line)
        pos += len(line)

    flush(pos)
    return blocks


def _split_table_block(
    table_text: str,
    section_path: str,
    page_num: int | None,
    abs_start: int,
    chunk_size: int,
    max_tokens: int,
    start_idx: int,
) -> list[ParsedChunk]:
    lines = [ln for ln in table_text.splitlines() if ln.strip()]
    if len(lines) < 3 or not TABLE_SEP_RE.match(lines[1].strip()):
        return [
            ParsedChunk(
                chunk_index=start_idx,
                section_path=section_path,
                page_number=page_num,
                content_text=table_text,
                search_text=table_text,
                char_start=abs_start,
                char_end=abs_start + len(table_text),
            )
        ]

    header_block = lines[0] + "\n" + lines[1]
    body_rows = lines[2:]
    out: list[ParsedChunk] = []
    cur_rows: list[str] = []
    idx = start_idx

    for row in body_rows:
        candidate = header_block + "\n" + "\n".join([*cur_rows, row])
        if cur_rows and (len(candidate) > chunk_size or estimate_tokens(candidate) > max_tokens):
            chunk_text = header_block + "\n" + "\n".join(cur_rows)
            out.append(
                ParsedChunk(
                    chunk_index=idx,
                    section_path=section_path,
                    page_number=page_num,
                    content_text=chunk_text,
                    search_text=chunk_text,
                    char_start=abs_start,
                    char_end=abs_start + len(table_text),
                )
            )
            idx += 1
            cur_rows = [row]
        else:
            cur_rows.append(row)

    if cur_rows:
        chunk_text = header_block + "\n" + "\n".join(cur_rows)
        out.append(
            ParsedChunk(
                chunk_index=idx,
                section_path=section_path,
                page_number=page_num,
                content_text=chunk_text,
                search_text=chunk_text,
                char_start=abs_start,
                char_end=abs_start + len(table_text),
            )
        )
    return out


def _split_prose_block(
    text: str,
    section_path: str,
    page_num: int | None,
    abs_start: int,
    prev_tail: str,
    chunk_size: int,
    chunk_overlap: int,
    max_tokens: int,
    protected_res: list[re.Pattern[str]],
    start_idx: int,
) -> list[ParsedChunk]:
    protected = _collect_protected_spans(text, protected_res)
    spans = _slice_spans(text, chunk_size, chunk_overlap, max_tokens, protected)
    out: list[ParsedChunk] = []

    for i, (s, e) in enumerate(spans):
        snippet = text[s:e].strip()
        if not snippet:
            continue
        if i == 0 and prev_tail and len(prev_tail) + len(snippet) + 1 <= chunk_size + chunk_overlap:
            candidate = f"{prev_tail}\n{snippet}"
            if estimate_tokens(candidate) <= max_tokens:
                snippet = candidate
        out.append(
            ParsedChunk(
                chunk_index=start_idx + len(out),
                section_path=section_path,
                page_number=page_num,
                content_text=snippet,
                search_text=snippet,
                char_start=abs_start + s,
                char_end=abs_start + e,
            )
        )
    return out


def _collect_protected_spans(text: str, protected_res: list[re.Pattern[str]]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = [(m.start(), m.end()) for m in MD_LINK_RE.finditer(text)]
    for pat in protected_res:
        for m in pat.finditer(text):
            spans.append((m.start(), m.end()))
    return sorted(spans)


def _slice_spans(
    text: str,
    chunk_size: int,
    chunk_overlap: int,
    max_tokens: int,
    protected: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    n = len(text)
    if n == 0:
        return []
    spans: list[tuple[int, int]] = []
    start = 0

    while start < n:
        end = min(n, start + chunk_size)
        while end > start + 80 and estimate_tokens(text[start:end]) > max_tokens:
            end = start + max(80, int((end - start) * 0.8))
        end = _adjust_cut(text, start, end, protected)
        if end <= start:
            end = min(n, start + max(chunk_size, 128))
        spans.append((start, end))
        if end >= n:
            break
        next_start = max(start + 1, end - chunk_overlap)
        next_start = _avoid_mid_span(text, next_start, protected, forward=True)
        start = min(next_start, end)
    return spans


def _adjust_cut(text: str, start: int, end: int, protected: list[tuple[int, int]]) -> int:
    if end >= len(text):
        return len(text)
    for ps, pe in protected:
        if ps < end < pe:
            if pe - start <= len(text) - start and pe - ps <= 3500:
                return pe
            if ps > start + 40:
                return ps
    ws = text.rfind(" ", start + 40, end)
    nl = text.rfind("\n", start + 40, end)
    best = max(ws, nl)
    return best if best > start else end


def _avoid_mid_span(text: str, pos: int, protected: list[tuple[int, int]], forward: bool) -> int:
    for ps, pe in protected:
        if ps < pos < pe:
            return pe if forward else ps
    ws = text.find(" ", pos)
    if ws != -1 and ws - pos < 40:
        return ws + 1
    return pos


def _compute_overlap_tail(text: str, chunk_overlap: int, protected_res: list[re.Pattern[str]]) -> str:
    if chunk_overlap <= 0 or not text:
        return ""
    start = max(0, len(text) - chunk_overlap)
    protected = _collect_protected_spans(text, protected_res)
    start = _avoid_mid_span(text, start, protected, forward=True)
    return text[start:].strip()


def _format_headings(stack: list[tuple[int, str]]) -> str:
    return " > ".join(title for _, title in stack)
