"""Разбор PDF/DOCX из demo_data/files: заголовки и таблицы на своих местах, страницы PDF, и DLP по тексту
с типографскими символами (неразрывные пробелы, мягкий перенос)."""
from pathlib import Path

from app.ingestion.chunking import chunk_text
from app.ingestion.normalize import clean, normalize
from app.masking.engine import MaskingEngine
from app.masking.presets import PRESETS

FILES = Path(__file__).resolve().parents[2] / "demo_data" / "files"


def test_typography_does_not_break_dlp():
    raw = "Поддержка: helpdesk­demo@example.com, телефон +7 900 000‑00‑00, ИНН 1234567894"
    text = clean(raw)
    assert text == "Поддержка: helpdesk-demo@example.com, телефон +7 900 000-00-00, ИНН 1234567894"
    masked = MaskingEngine(PRESETS).apply(text, "output")
    assert masked.counts() == {"email": 1, "phone_ru": 1, "inn": 1}
    assert "900" not in masked.text and "example.com" not in masked.text
    assert clean("перено­\nсы") == "переносы"  # мягкий перенос в конце строки PDF склеивает слово


def test_pdf_page_with_table_keeps_headings_and_order():
    text = normalize((FILES / "regulation-remote-work.pdf").read_bytes(), "regulation-remote-work.pdf")
    page2 = text[text.index("[[page:2]]"):text.index("[[page:3]]")]
    assert "## 3. Оборудование и связь" in page2 and "## 4. Компенсации" in page2
    # таблица стоит в своём разделе, до абзаца, который идёт после неё в документе
    assert page2.index("## 4. Компенсации") < page2.index("| Домашний интернет | 1 500 руб. | ежемесячно |") \
        < page2.index("Компенсация начисляется")
    sections = {(c.section_path.split(" > ")[-1], c.page_number) for c in chunk_text(text, 900, 150)}
    assert {("3. Оборудование и связь", 2), ("4. Компенсации", 2), ("6. Информационная безопасность", 3)} <= sections


def test_docx_headings_and_table():
    text = normalize((FILES / "contract-approval.docx").read_bytes(), "contract-approval.docx")
    assert text.startswith("# Порядок согласования договоров")
    assert "| Проверка ИБ (при передаче ПДн) | 2 рабочих дня | служба ИБ |" in text
    masked = MaskingEngine(PRESETS).apply(text, "output")
    assert masked.counts() == {"inn": 1, "card_number": 1, "email": 1}
    assert "4111 1111 1111 1111" not in masked.text and "**** **** **** 1111" in masked.text
