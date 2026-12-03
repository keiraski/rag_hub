"""Markdown parser normalizing line endings."""

from app.parsers import ParsedPage


def parse_md_bytes(data: bytes) -> list[ParsedPage]:
    """Decode Markdown bytes preserving headings, tables, and links."""
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").strip()
    if not text:
        return []
    return [ParsedPage(page_number=None, markdown=text)]
