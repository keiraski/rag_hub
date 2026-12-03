"""DOCX parser preserving headings, Markdown tables, and hyperlinks."""

from io import BytesIO
from xml.etree import ElementTree as ET

from docx import Document as DocxDocument
from docx.oxml.ns import qn
from docx.table import Table
from docx.text.paragraph import Paragraph

from app.parsers import ParsedPage


def parse_docx_bytes(data: bytes) -> list[ParsedPage]:
    """Convert DOCX paragraphs, headings, hyperlinks, and tables into Markdown."""
    doc = DocxDocument(BytesIO(data))
    blocks: list[str] = []

    for child in doc.element.body.iterchildren():
        if child.tag.endswith("}p"):
            para = Paragraph(child, doc)
            rendered = _render_paragraph(para, doc)
            if rendered:
                blocks.append(rendered)
        elif child.tag.endswith("}tbl"):
            tbl = Table(child, doc)
            rendered = _render_table(tbl)
            if rendered:
                blocks.append(rendered)

    content = "\n\n".join(blocks).strip()
    if not content:
        return []
    return [ParsedPage(page_number=None, markdown=content)]


def _render_paragraph(para: Paragraph, doc: DocxDocument) -> str:
    text = _extract_paragraph_with_links(para, doc).strip()
    if not text:
        return ""
    style_name = (para.style.name if para.style else "") or ""
    lower = style_name.lower()
    if lower.startswith("heading"):
        level = _heading_level(lower)
        return f"{'#' * level} {text}"
    return text


def _heading_level(style_lower: str) -> int:
    for ch in style_lower:
        if ch.isdigit():
            val = int(ch)
            return min(max(val, 1), 6)
    return 2


def _extract_paragraph_with_links(para: Paragraph, doc: DocxDocument) -> str:
    parts: list[str] = []
    rels = doc.part.rels
    for elem in para._p:
        if elem.tag.endswith("}hyperlink"):
            rid = elem.get(qn("r:id"))
            label = "".join(t.text or "" for t in elem.iter() if t.tag.endswith("}t")).strip()
            target = rels[rid].target_ref if rid and rid in rels else ""
            if target and label:
                parts.append(f"[{label}]({target})")
            elif label:
                parts.append(label)
        elif elem.tag.endswith("}r"):
            run_text = "".join(t.text or "" for t in elem.iter() if t.tag.endswith("}t"))
            parts.append(run_text)
    if not parts:
        return para.text
    return "".join(parts)


def _render_table(tbl: Table) -> str:
    rows: list[list[str]] = []
    for row in tbl.rows:
        cells = [_clean_cell(cell.text) for cell in row.cells]
        if any(cells):
            rows.append(cells)
    if len(rows) < 2:
        return "\n".join(" | ".join(r) for r in rows)
    width = max(len(r) for r in rows)
    norm = [r + [""] * (width - len(r)) for r in rows]
    header = "| " + " | ".join(norm[0]) + " |"
    sep = "| " + " | ".join("---" for _ in range(width)) + " |"
    body = ["| " + " | ".join(r) + " |" for r in norm[1:]]
    return "\n".join([header, sep, *body])


def _clean_cell(text: str) -> str:
    return " ".join(text.replace("|", "\\|").splitlines()).strip()


# Keep ElementTree reference explicit for xml inspection compatibility if needed.
_ = ET.Element
