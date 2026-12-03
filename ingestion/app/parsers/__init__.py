"""Document parsers normalizing PDF, DOCX, HTML, MD, and TXT to Markdown."""

from dataclasses import dataclass


@dataclass(slots=True)
class ParsedPage:
    """Represents a single normalized logical or physical page."""

    page_number: int | None
    markdown: str


def parse_document(filename: str, mime_type: str, data: bytes) -> list[ParsedPage]:
    """Dispatch document bytes to the matching parser by extension or MIME type."""
    lower = filename.lower()
    mime = (mime_type or "").lower()

    if lower.endswith(".pdf") or "pdf" in mime:
        from app.parsers.pymupdf_router import parse_pdf_bytes

        return parse_pdf_bytes(data)
    if lower.endswith(".docx") or "wordprocessingml" in mime:
        from app.parsers.docx_parser import parse_docx_bytes

        return parse_docx_bytes(data)
    if lower.endswith((".html", ".htm")) or "html" in mime:
        from app.parsers.html_parser import parse_html_bytes

        return parse_html_bytes(data)
    if lower.endswith((".md", ".markdown")) or "markdown" in mime:
        from app.parsers.md_parser import parse_md_bytes

        return parse_md_bytes(data)

    from app.parsers.txt_parser import parse_txt_bytes

    return parse_txt_bytes(data)
