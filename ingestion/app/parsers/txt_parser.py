"""Plain text parser normalizing line endings."""

from app.parsers import ParsedPage


def parse_txt_bytes(data: bytes) -> list[ParsedPage]:
    """Decode UTF-8 text safely."""
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").strip()
    if not text:
        return []
    return [ParsedPage(page_number=None, markdown=text)]
