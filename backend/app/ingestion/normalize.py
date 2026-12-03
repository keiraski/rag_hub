"""Нормализация PDF / DOCX / HTML / MD / TXT в markdown-подобный текст с сохранением
заголовков, таблиц (в виде | a | b |) и ссылок."""
from __future__ import annotations

import io
import os
import re

TEXT_EXT = {".md", ".markdown", ".txt", ".rst", ".csv", ".json", ".yaml", ".yml", ".py", ".ts", ".js",
            ".java", ".go", ".sql", ".toml", ".ini", ".cfg", ".adoc"}
SUPPORTED_EXT = TEXT_EXT | {".pdf", ".docx", ".html", ".htm"}


def detect_kind(filename: str | None, mime: str | None) -> str:
    ext = os.path.splitext(filename or "")[1].lower()
    mime = (mime or "").lower()
    if ext == ".pdf" or mime == "application/pdf":
        return "pdf"
    if ext == ".docx" or "wordprocessingml" in mime:
        return "docx"
    if ext in (".html", ".htm") or mime == "text/html":
        return "html"
    if ext in (".md", ".markdown") or mime == "text/markdown":
        return "markdown"
    return "text"


def _decode(content: bytes | str) -> str:
    if isinstance(content, str):
        return content
    for enc in ("utf-8-sig", "cp1251"):
        try:
            return content.decode(enc)
        except UnicodeDecodeError:
            continue
    return content.decode("utf-8", errors="replace")


def _md_table(rows: list[list[str]]) -> str:
    rows = [[c.replace("\n", " ").replace("|", "/").strip() for c in r] for r in rows if any(c.strip() for c in r)]
    if not rows:
        return ""
    width = max(len(r) for r in rows)
    rows = [r + [""] * (width - len(r)) for r in rows]
    lines = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * width]
    lines += ["| " + " | ".join(r) + " |" for r in rows[1:]]
    return "\n".join(lines)


def pdf_to_text(data: bytes) -> str:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    pages = []
    for i, page in enumerate(reader.pages, 1):
        text = (page.extract_text() or "").strip()
        if text:
            pages.append(f"## Страница {i}\n\n{text}")
    return "\n\n".join(pages)


def docx_to_text(data: bytes) -> str:
    import docx
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    document = docx.Document(io.BytesIO(data))
    out: list[str] = []
    for child in document.element.body.iterchildren():
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            p = Paragraph(child, document)
            text = p.text.strip()
            if not text:
                continue
            style = (p.style.name if p.style is not None else "") or ""
            m = re.match(r"(?:Heading|Заголовок)\s*(\d)", style)
            if m:
                out.append("#" * int(m.group(1)) + " " + text)
            elif style.lower().startswith("title"):
                out.append("# " + text)
            elif "List" in style:
                out.append("- " + text)
            else:
                out.append(text)
        elif tag == "tbl":
            table = Table(child, document)
            out.append(_md_table([[cell.text for cell in row.cells] for row in table.rows]))
    return "\n\n".join(x for x in out if x)


def html_to_text(content: bytes | str) -> str:
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(_decode(content), "html.parser")
    for tag in soup(["script", "style", "noscript", "head"]):
        tag.decompose()
    for table in soup.find_all("table"):
        rows = [[c.get_text(" ", strip=True) for c in tr.find_all(["td", "th"])] for tr in table.find_all("tr")]
        table.replace_with(soup.new_string("\n\n" + _md_table(rows) + "\n\n"))
    for a in soup.find_all("a"):
        href = a.get("href")
        text = a.get_text(" ", strip=True)
        if href and href.startswith("http") and text:
            a.replace_with(soup.new_string(f"{text} ({href})"))
    for level in range(1, 7):
        for h in soup.find_all(f"h{level}"):
            h.replace_with(soup.new_string("\n\n" + "#" * level + " " + h.get_text(" ", strip=True) + "\n\n"))
    for li in soup.find_all("li"):
        li.replace_with(soup.new_string("\n- " + li.get_text(" ", strip=True)))
    for br in soup.find_all(["br", "p", "div"]):
        br.insert_after(soup.new_string("\n"))
    return soup.get_text()


def clean(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace(" ", " ")
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def normalize(content: bytes | str, filename: str | None = None, mime: str | None = None) -> str:
    kind = detect_kind(filename, mime)
    if kind == "pdf":
        text = pdf_to_text(content if isinstance(content, bytes) else content.encode())
    elif kind == "docx":
        text = docx_to_text(content if isinstance(content, bytes) else content.encode())
    elif kind == "html":
        text = html_to_text(content)
    else:
        text = _decode(content)
    return clean(text)


def split_front_matter(text: str) -> tuple[dict, str]:
    """Простая YAML-шапка markdown: ---\\nkey: value\\n---"""
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---", 4)
    if end == -1:
        return {}, text
    meta = {}
    for line in text[4:end].splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip().lower()] = v.strip().strip('"').strip("'")
    return meta, text[end + 4:].lstrip("\n")
