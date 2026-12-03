"""HTML parser converting markup into clean Markdown with tables and links."""

from bs4 import BeautifulSoup
from markdownify import markdownify as to_md

from app.parsers import ParsedPage


def parse_html_bytes(data: bytes) -> list[ParsedPage]:
    """Strip scripts/styles and convert HTML into structured Markdown."""
    html = data.decode("utf-8", errors="replace")
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()

    markdown = to_md(str(soup), heading_style="ATX", strip=["img"]).strip()
    lines = [line.rstrip() for line in markdown.splitlines()]
    cleaned = "\n".join(lines).strip()
    if not cleaned:
        return []
    return [ParsedPage(page_number=None, markdown=cleaned)]
