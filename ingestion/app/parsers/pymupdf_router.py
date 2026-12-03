"""PDF parser using PyMuPDF for fast text/links and pdfplumber for table pages."""

from io import BytesIO
import logging

import fitz
import pdfplumber

from app.parsers import ParsedPage

logger = logging.getLogger("ingestion-worker.pdf")


def parse_pdf_bytes(data: bytes) -> list[ParsedPage]:
    """Extract normalized Markdown per physical PDF page."""
    pages: list[ParsedPage] = []
    with fitz.open(stream=data, filetype="pdf") as doc:
        table_pages = _detect_table_pages(doc)
        plumber_tables = _extract_tables_with_plumber(data, table_pages) if table_pages else {}

        for idx, page in enumerate(doc):
            page_num = idx + 1
            text = _extract_page_markdown(page)
            tables = plumber_tables.get(page_num, [])
            if tables:
                text = _merge_text_and_tables(text, tables)
            if text.strip():
                pages.append(ParsedPage(page_number=page_num, markdown=text.strip()))
    return pages


def _detect_table_pages(doc: fitz.Document) -> list[int]:
    flagged: list[int] = []
    for idx, page in enumerate(doc):
        drawings = page.get_drawings()
        if len(drawings) >= 6:
            flagged.append(idx + 1)
    return flagged


def _extract_tables_with_plumber(data: bytes, page_nums: list[int]) -> dict[int, list[str]]:
    result: dict[int, list[str]] = {}
    with pdfplumber.open(BytesIO(data)) as pdf:
        for page_num in page_nums:
            if page_num < 1 or page_num > len(pdf.pages):
                continue
            page = pdf.pages[page_num - 1]
            try:
                raw_tables = page.extract_tables() or []
                md_tables = [_table_to_markdown(tbl) for tbl in raw_tables if tbl]
                md_tables = [t for t in md_tables if t]
                if md_tables:
                    result[page_num] = md_tables
            except Exception as exc:  # pragma: no cover - defensive fallback
                logger.warning("pdfplumber failed on page %d: %s", page_num, exc)
            finally:
                page.flush_cache()
    return result


def _extract_page_markdown(page: fitz.Page) -> str:
    text = page.get_text("text") or ""
    links = _extract_links(page)
    if links:
        text = text.rstrip() + "\n\n" + "\n".join(links)
    return text


def _extract_links(page: fitz.Page) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for link in page.get_links():
        uri = (link.get("uri") or "").strip()
        if not uri or uri in seen:
            continue
        seen.add(uri)
        rect = fitz.Rect(link["from"])
        label = (page.get_textbox(rect) or uri).strip().replace("\n", " ")
        out.append(f"[{label}]({uri})")
    return out


def _table_to_markdown(rows: list[list[str | None]]) -> str:
    cleaned = [[_clean_cell(c) for c in row] for row in rows if any(row)]
    if len(cleaned) < 2:
        return ""
    width = max(len(r) for r in cleaned)
    normalized = [r + [""] * (width - len(r)) for r in cleaned]
    header = "| " + " | ".join(normalized[0]) + " |"
    sep = "| " + " | ".join("---" for _ in range(width)) + " |"
    body = ["| " + " | ".join(r) + " |" for r in normalized[1:]]
    return "\n".join([header, sep, *body])


def _clean_cell(cell: str | None) -> str:
    if not cell:
        return ""
    return " ".join(cell.replace("|", "\\|").splitlines()).strip()


def _merge_text_and_tables(text: str, tables: list[str]) -> str:
    joined = "\n\n".join(tables)
    if not text.strip():
        return joined
    return f"{text.rstrip()}\n\n{joined}"
