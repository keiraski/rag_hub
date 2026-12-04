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


PAGE_MARK = re.compile(r"^\[\[page:(\d+)\]\]$", re.MULTILINE)


def page_marker(n: int) -> str:
    return f"[[page:{n}]]"


def strip_page_marks(text: str) -> str:
    return re.sub(r"\n{3,}", "\n\n", PAGE_MARK.sub("", text or "")).strip()


def _pdf_body_size(doc) -> float:
    sizes: list[float] = []
    for page in doc:
        for block in page.get_text("dict").get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    sizes += [round(span.get("size", 0), 1)] * max(1, len(span.get("text", "").strip()))
    sizes.sort()
    return sizes[len(sizes) // 2] if sizes else 10.0


def _inside(bbox, boxes) -> bool:
    cx, cy = (bbox[0] + bbox[2]) / 2, (bbox[1] + bbox[3]) / 2
    return any(b[0] - 1 <= cx <= b[2] + 1 and b[1] - 1 <= cy <= b[3] + 1 for b in boxes)


def _pdf_page_markdown(page, body: float, tables=()) -> str:
    """Текст страницы (PyMuPDF) с восстановлением заголовков по размеру/жирности шрифта; таблицы — Markdown
    на своём месте в порядке чтения (текст внутри таблиц не дублируется абзацами)."""
    boxes = [t.bbox for t in tables]
    items: list[tuple[float, str]] = []
    for block in page.get_text("dict").get("blocks", []):
        if boxes and _inside(block.get("bbox", (0, 0, 0, 0)), boxes):
            continue
        out: list[str] = []
        para: list[str] = []
        for line in block.get("lines", []):
            spans = [sp for sp in line.get("spans", []) if sp.get("text", "").strip()]
            if not spans:
                continue
            text = " ".join(sp["text"].strip() for sp in spans).strip()
            size = max(sp.get("size", 0) for sp in spans)
            bold = all(sp.get("flags", 0) & 16 for sp in spans)
            level = 0
            if len(text) <= 120 and size >= body * 1.6:
                level = 1
            elif len(text) <= 120 and size >= body * 1.25:
                level = 2
            elif bold and len(text) <= 80 and not text.endswith((".", ",", ";")):
                level = 3
            if level:
                if para:
                    out.append(" ".join(para))
                    para = []
                out.append("#" * level + " " + text)
            else:
                para.append(text)
        if para:
            out.append(" ".join(para))
        if out:
            items.append((block.get("bbox", (0, 0, 0, 0))[1], "\n\n".join(out)))
    for t in tables:
        md = _md_table([[c or "" for c in row] for row in t.extract()])
        if md:
            items.append((t.bbox[1], md))
    items.sort(key=lambda x: x[0])
    return "\n\n".join(text for _, text in items)


def pdf_to_text(data: bytes) -> str:
    """PyMuPDF постранично (номера страниц сохраняются маркерами [[page:N]]); таблицы находятся детектором
    PyMuPDF и превращаются в Markdown на своём месте, заголовки страниц с таблицами сохраняются."""
    import pymupdf

    doc = pymupdf.open(stream=data, filetype="pdf")
    body = _pdf_body_size(doc)
    pages: list[str] = []
    try:
        for i, page in enumerate(doc):
            try:
                tables = list(page.find_tables().tables)
            except Exception:  # детектор таблиц не должен ронять разбор
                tables = []
            pages.append(page_marker(i + 1) + "\n\n" + _pdf_page_markdown(page, body, tables).strip())
    finally:
        doc.close()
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


_SPACES = re.compile(r"[\u00a0\u2007\u202f\u2009\u200a]")
_HYPHENS = re.compile(r"[\u2010\u2011]")


def clean(text: str) -> str:
    """Единый вид текста для индекса и DLP: неразрывные и узкие пробелы → пробел, «неразрывный» дефис и
    мягкий перенос внутри слова → «-», мягкий перенос в конце строки (переносы слов в PDF) убирается.
    Иначе regex-правила (телефон, e-mail, карта) не срабатывают на тексте из PDF/DOCX."""
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u200b", "")
    text = text.replace("\u00ad\n", "").replace("\u00ad", "-")
    text = _HYPHENS.sub("-", _SPACES.sub(" ", text))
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
