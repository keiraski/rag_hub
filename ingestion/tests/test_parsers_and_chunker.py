"""Tests for PDF/DOCX/HTML/MD/TXT parsers and structure-aware chunker."""

from io import BytesIO

from docx import Document as DocxDocument
import fitz

from app.chunker import chunk_pages, estimate_tokens
from app.parsers import ParsedPage, parse_document


def _make_sample_pdf() -> bytes:
    doc = fitz.open()
    page1 = doc.new_page()
    page1.insert_text((72, 72), "Payments Gateway ADR-001\nSee docs for billing-core.")
    page1.insert_link(
        {"kind": fitz.LINK_URI, "from": fitz.Rect(72, 90, 220, 110), "uri": "https://docs.internal/adr-001"}
    )
    # Draw a 3x2 grid to trigger pdfplumber routing
    for y in (140, 160, 180):
        page1.draw_line((72, y), (300, y))
    for x in (72, 180, 300):
        page1.draw_line((x, 140), (x, 180))
    page1.insert_text((80, 155), "Service")
    page1.insert_text((190, 155), "Owner")
    page1.insert_text((80, 175), "billing-core")
    page1.insert_text((190, 175), "payments-team")

    page2 = doc.new_page()
    page2.insert_text((72, 72), "Page two operational notes.")
    return doc.tobytes()


def _make_sample_docx() -> bytes:
    doc = DocxDocument()
    doc.add_heading("Регламент инцидентов", level=1)
    doc.add_paragraph("При сбое auth-gateway проверьте статус PostgreSQL.")
    tbl = doc.add_table(rows=2, cols=2)
    tbl.cell(0, 0).text = "Код"
    tbl.cell(0, 1).text = "Описание"
    tbl.cell(1, 0).text = "ERR-503"
    tbl.cell(1, 1).text = "Upstream timeout"
    buf = BytesIO()
    doc.save(buf)
    return buf.getvalue()


def test_parse_all_formats() -> None:
    pdf_pages = parse_document("spec.pdf", "application/pdf", _make_sample_pdf())
    assert len(pdf_pages) == 2
    assert pdf_pages[0].page_number == 1
    assert "https://docs.internal/adr-001" in pdf_pages[0].markdown
    assert "| Service | Owner |" in pdf_pages[0].markdown

    docx_pages = parse_document("reg.docx", "", _make_sample_docx())
    assert len(docx_pages) == 1
    assert "# Регламент инцидентов" in docx_pages[0].markdown
    assert "| Код | Описание |" in docx_pages[0].markdown

    html_pages = parse_document(
        "wiki.html", "text/html", b"<html><script>alert(1)</script><h1>Title</h1><a href='https://x.io'>Ref</a></html>"
    )
    assert "alert(1)" not in html_pages[0].markdown
    assert "[Ref](https://x.io)" in html_pages[0].markdown

    md_pages = parse_document("readme.md", "", b"# Heading\r\nBody line")
    assert md_pages[0].markdown == "# Heading\nBody line"

    txt_pages = parse_document("note.txt", "", b"Plain text line")
    assert txt_pages[0].markdown == "Plain text line"


def test_chunker_table_header_injection_links_and_secrets() -> None:
    rows = "\n".join(f"| item-{i} | description value for row {i} |" for i in range(1, 20))
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + ("A" * 1300) + "\n-----END RSA PRIVATE KEY-----"
    md = (
        "# Раздел 1\n\n"
        "Текст с важной ссылкой [Документация API](https://api.example.ru/v1?x=1) и параметрами. "
        + ("Длинное предложение для проверки перекрытия чанков и бюджета токенов. " * 12)
        + f"\n\n{pem}\n\n"
        + "| Колонка A | Колонка B |\n| --- | --- |\n"
        + rows
    )
    raw, spans, chunks = chunk_pages([ParsedPage(page_number=1, markdown=md)], chunk_size=350, chunk_overlap=60, max_tokens=200)
    assert raw == md
    assert len(spans) == 1 and spans[0].page == 1

    table_chunks = [c for c in chunks if "| item-" in c.content_text]
    assert len(table_chunks) >= 2
    assert all(c.content_text.startswith("| Колонка A | Колонка B |\n| --- | --- |") for c in table_chunks)

    link_chunks = [c for c in chunks if "Документация API" in c.content_text or "https://api.example.ru" in c.content_text]
    assert any("[Документация API](https://api.example.ru/v1?x=1)" in c.content_text for c in link_chunks)

    pem_chunks = [c for c in chunks if "BEGIN RSA PRIVATE KEY" in c.content_text or "END RSA PRIVATE KEY" in c.content_text]
    assert len(pem_chunks) == 1
    assert "BEGIN RSA PRIVATE KEY" in pem_chunks[0].content_text and "END RSA PRIVATE KEY" in pem_chunks[0].content_text

    for c in chunks:
        if "BEGIN RSA PRIVATE KEY" not in c.content_text:
            assert estimate_tokens(c.content_text) <= 220
