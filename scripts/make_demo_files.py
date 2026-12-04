"""Генерирует синтетические демо-файлы PDF и DOCX для загрузки в RAG Hub (demo_data/files/).

Файлы уже лежат в репозитории; скрипт нужен, только чтобы пересобрать их после правки текста:
    python scripts/make_demo_files.py [--font путь/к/шрифту.ttf --font-bold путь/к/жирному.ttf]
Нужны pymupdf и python-docx (есть в backend/requirements.txt) и TTF-шрифт с кириллицей
(по умолчанию — Arial из Windows/macOS или DejaVu Sans из Linux).

Все данные выдуманы: контакты, ИНН и тестовый номер карты нужны, чтобы показать DLP-маскирование.
"""
from __future__ import annotations

import argparse
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "demo_data" / "files"
FONT_CANDIDATES = [
    ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
]

# ---------------- PDF: регламент дистанционной работы (3 страницы, таблица на 2-й) ----------------

PDF_PAGES = [
    [
        ("h1", "Регламент дистанционной работы"),
        ("p", "Документ ООО «Демо Компания», версия 2.1. Распространяется на всех штатных сотрудников."),
        ("h2", "1. Общие положения"),
        ("p", "Сотрудник может выполнять свои обязанности дистанционно, вне офиса, не чаще трёх раз в неделю. "
              "Конкретный график согласует непосредственный руководитель и фиксирует его в карточке сотрудника."),
        ("p", "Сотрудники на испытательном сроке первые два месяца трудятся только в офисе. Исключения "
              "утверждает директор по персоналу."),
        ("h2", "2. Как оформить дистанционный режим"),
        ("p", "Заявка подаётся в кадровом портале не позднее пятницы предыдущей недели. Руководитель "
              "рассматривает её в течение одного рабочего дня; без ответа заявка считается одобренной."),
    ],
    [
        ("h2", "3. Оборудование и связь"),
        ("p", "Компания выдаёт ноутбук с шифрованием диска. Подключение к корпоративным системам — только через "
              "VPN-клиент; публичные точки доступа в кафе и гостиницах без VPN использовать запрещено."),
        ("p", "Поддержка ИТ для удалённых сотрудников: helpdesk-demo@example.com, телефон +7 900 000-00-00."),
        ("h2", "4. Компенсации"),
        ("table", [["Статья расходов", "Сумма", "Периодичность"],
                   ["Домашний интернет", "1 500 руб.", "ежемесячно"],
                   ["Электроэнергия", "500 руб.", "ежемесячно"],
                   ["Эргономичное кресло", "15 000 руб.", "один раз в 3 года"]]),
        ("p", "Компенсация начисляется вместе с зарплатой при наличии не менее восьми дистанционных дней в месяце."),
    ],
    [
        ("h2", "5. Учёт рабочего времени"),
        ("p", "Обязательное время присутствия онлайн — с 11:00 до 16:00 по московскому времени. В это время "
              "сотрудник отвечает в корпоративном мессенджере не позднее чем через 30 минут."),
        ("h2", "6. Информационная безопасность"),
        ("p", "Запрещено распечатывать документы с персональными данными клиентов вне офиса и хранить их на "
              "личных устройствах. О потере ноутбука нужно сообщить в службу ИБ в течение одного часа."),
    ],
]


def make_pdf(font: str, font_bold: str) -> Path:
    import pymupdf

    doc = pymupdf.open()
    sizes = {"h1": 20, "h2": 14, "p": 11}
    for blocks in PDF_PAGES:
        page = doc.new_page(width=595, height=842)  # A4
        page.insert_font(fontname="R", fontfile=font)
        page.insert_font(fontname="B", fontfile=font_bold)
        y = 70
        for kind, data in blocks:
            if kind == "table":
                y = _pdf_table(page, data, y + 6)
                continue
            size = sizes[kind]
            rect = pymupdf.Rect(60, y, 535, y + 400)
            used = page.insert_textbox(rect, data, fontsize=size, fontname="B" if kind != "p" else "R",
                                       lineheight=1.35)
            height = 400 - used if used >= 0 else 400
            y += height + (14 if kind != "p" else 10)
    path = OUT / "regulation-remote-work.pdf"
    doc.subset_fonts()  # встраивать только использованные глифы, а не шрифт целиком
    doc.save(path, garbage=4, deflate=True)
    doc.close()
    return path


def _pdf_table(page, rows: list[list[str]], y: float) -> float:
    import pymupdf

    widths, row_h, x0 = [210, 120, 145], 24, 60
    for r, row in enumerate(rows):
        x = x0
        for c, cell in enumerate(row):
            rect = pymupdf.Rect(x, y, x + widths[c], y + row_h)
            page.draw_rect(rect, color=(0, 0, 0), width=0.8)
            page.insert_textbox(rect + (5, 6, -5, 0), cell, fontsize=10, fontname="B" if r == 0 else "R")
            x += widths[c]
        y += row_h
    return y + 16


# ---------------- DOCX: порядок согласования договоров ----------------

def make_docx() -> Path:
    import docx

    d = docx.Document()
    d.add_heading("Порядок согласования договоров", level=1)
    d.add_paragraph("Документ ООО «Демо Компания». Действует для всех договоров с контрагентами, кроме трудовых.")
    d.add_heading("1. Кто участвует в согласовании", level=2)
    d.add_paragraph("Инициатор загружает проект в систему документооборота. Затем документ последовательно "
                    "проверяют юридический отдел и финансовый контроль.")
    d.add_paragraph("Если по договору контрагент получит доступ к персональным данным наших клиентов, обязательна "
                    "дополнительная проверка службой информационной безопасности и подписание соглашения "
                    "о конфиденциальности.")
    d.add_heading("2. Сроки рассмотрения", level=2)
    t = d.add_table(rows=1, cols=3)
    t.style = "Table Grid"
    for cell, text in zip(t.rows[0].cells, ["Этап", "Срок", "Ответственный"], strict=True):
        cell.text = text
    for row in [["Юридическая экспертиза", "3 рабочих дня", "юридический отдел"],
                ["Финансовый контроль", "2 рабочих дня", "финансовый контролёр"],
                ["Проверка ИБ (при передаче ПДн)", "2 рабочих дня", "служба ИБ"],
                ["Подписание", "1 рабочий день", "уполномоченное лицо"]]:
        cells = t.add_row().cells
        for cell, text in zip(cells, row, strict=True):
            cell.text = text
    d.add_heading("3. Лимиты подписи", level=2)
    d.add_paragraph("Договоры на сумму до 1 млн руб. подписывает руководитель направления. Свыше 1 млн руб. — "
                    "только финансовый директор. Свыше 10 млн руб. — генеральный директор после решения "
                    "тендерного комитета.")
    d.add_heading("4. Реквизиты и контакты", level=2)
    d.add_paragraph("Реквизиты для тестового контрагента: ИНН 1234567894, корпоративная карта для "
                    "предоплаты 4111 1111 1111 1111. Вопросы по процессу: contracts-demo@example.com.")
    path = OUT / "contract-approval.docx"
    d.save(path)
    return path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--font")
    ap.add_argument("--font-bold")
    args = ap.parse_args()
    font, bold = args.font, args.font_bold
    if not font:
        font, bold = next(((r, b) for r, b in FONT_CANDIDATES if Path(r).exists() and Path(b).exists()),
                          (None, None))
    if not font:
        raise SystemExit("не найден TTF-шрифт с кириллицей: укажите --font и --font-bold")
    OUT.mkdir(parents=True, exist_ok=True)
    print(make_pdf(font, bold or font))
    print(make_docx())


if __name__ == "__main__":
    main()
