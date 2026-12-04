"""Документы по ссылке и архивом; LLM-провайдер из консоли (OpenAI-совместимый API, GigaChat). Без сети:
внешние сервисы подменены httpx.MockTransport."""
import io
import json
import zipfile

import httpx
import pytest

from conftest import ADMIN, OWNER, SECOPS, agent, ids


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


# ---------------- ссылки ----------------

def test_plan_recognizes_storages():
    from app.ingestion.remote import RemoteError, plan

    assert plan("https://disk.yandex.ru/d/AbC123")[0] == "yandex"
    assert plan("https://yadi.sk/i/xyz")[0] == "yandex"
    assert plan("https://docs.google.com/document/d/1AbC_d-9/edit?usp=sharing") == (
        "google", "https://docs.google.com/document/d/1AbC_d-9/export?format=docx")
    assert plan("https://docs.google.com/spreadsheets/d/S1/edit")[1].endswith("/spreadsheets/d/S1/export?format=csv")
    assert plan("https://drive.google.com/file/d/F1x/view?usp=drive_link")[1] == \
        "https://drive.usercontent.google.com/download?id=F1x&export=download&confirm=t"
    assert plan("https://drive.google.com/open?id=F2")[1].endswith("id=F2&export=download&confirm=t")
    assert plan("https://github.com/o/r/blob/main/docs/a.md") == (
        "github", "https://raw.githubusercontent.com/o/r/main/docs/a.md")
    assert plan("https://example.org/a.pdf") == ("direct", "https://example.org/a.pdf")
    for bad, why in [("https://drive.google.com/drive/folders/X", "ZIP"), ("https://github.com/o/r", "GitHub"),
                     ("ftp://x/y", "http"), ("file:///etc/passwd", "http")]:
        with pytest.raises(RemoteError, match=why):
            plan(bad)


def test_ssrf_internal_addresses_rejected():
    from app.ingestion.remote import RemoteError, check_public_url

    for url in ["http://127.0.0.1:8000/health", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/a.pdf",
                "http://[::1]/x", "http://192.168.1.10/doc.md"]:
        with pytest.raises(RemoteError, match="внутреннюю сеть"):
            check_public_url(url)


def test_zip_expand_limits_and_safe_names():
    from app.ingestion.remote import expand

    data = _zip({"docs/a.md": "# A", "../../etc/evil.md": "# E", "__MACOSX/docs/._a.md": "x", "img.png": "x",
                 "docs/.hidden.md": "x", "b.txt": "B"})
    items = expand("архив.zip", data, None, origin="upload://u/архив.zip")
    names = sorted(i.name for i in items)
    assert names == ["архив/b.txt", "архив/docs/a.md", "архив/etc/evil.md"]  # без «..», мусора и картинок
    assert all(i.external_id.startswith("upload:архив/") for i in items)


@pytest.fixture
def web(monkeypatch):
    """Фальшивый интернет: Яндекс Диск, Google, GitHub raw и прямые ссылки."""
    from app.ingestion import remote

    pages: dict[str, httpx.Response] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.startswith(remote.YANDEX_API + "/download"):
            return httpx.Response(200, json={"href": "https://downloader.disk.yandex.ru/disk/abc"})
        if url.startswith(remote.YANDEX_API):
            pk = req.url.params.get("public_key")
            if pk.endswith("missing"):
                return httpx.Response(404, json={"error": "DiskNotFoundError"})
            return httpx.Response(200, json={"name": "Регламент ИТ.md", "type": "file"})
        for prefix, resp in pages.items():
            if url.startswith(prefix):
                return resp
        return httpx.Response(404)

    monkeypatch.setattr(remote, "guard", lambda url: None)
    monkeypatch.setattr(remote, "transport", httpx.MockTransport(handler))
    return pages


def test_import_url_yandex_google_github_and_errors(client, web):
    src = ids(client)["Загруженные файлы"]
    web["https://downloader.disk.yandex.ru/disk/abc"] = httpx.Response(
        200, content="# Регламент ИТ\n\nНоутбук ремонтирует служба ИТ, срок — 2 дня.".encode(),
        headers={"content-type": "application/octet-stream"})
    web["https://drive.usercontent.google.com/download?id=GZ"] = httpx.Response(
        200, content=_zip({"Политики/отпуск.md": "# Отпуск\n\nЗаявку подают за 14 дней.",
                           "Политики/командировки.txt": "Командировки согласует руководитель."}),
        headers={"content-type": "application/zip",
                 "content-disposition": "attachment; filename*=UTF-8''%D0%9F%D0%BE%D0%BB%D0%B8%D1%82%D0%B8%D0%BA%D0%B8.zip"})
    web["https://raw.githubusercontent.com/o/r/main/README.md"] = httpx.Response(
        200, content=b"# Readme\n\nDeploy with docker compose.", headers={"content-type": "text/plain"})
    web["https://drive.usercontent.google.com/download?id=PRIVATE"] = httpx.Response(
        200, content=b"<html><a href='https://accounts.google.com/ServiceLogin'>Sign in</a></html>",
        headers={"content-type": "text/html"})

    urls = ["https://disk.yandex.ru/d/reglament", "https://drive.google.com/file/d/GZ/view",
            "https://github.com/o/r/blob/main/README.md", "https://drive.google.com/file/d/PRIVATE/view",
            "https://disk.yandex.ru/d/missing", "https://drive.google.com/drive/folders/F"]
    r = client.post(f"/api/v1/admin/sources/{src}/import-url", headers=OWNER,
                    json={"urls": urls, "flags": ["PII_EMAIL"]})
    assert r.status_code == 200, r.text
    by_file = {x["file"]: x for x in r.json()}
    assert by_file["Регламент ИТ.md"]["status"] == "created"
    assert by_file["Политики/Политики/отпуск.md"]["status"] == "created"  # архив Google Диска распакован
    assert by_file["Политики/Политики/командировки.txt"]["status"] == "created"
    assert by_file["README.md"]["status"] == "created"
    errors = {x["source"]: x["error"] for x in r.json() if x["status"] == "error"}
    assert "Все, у кого есть ссылка" in errors["https://drive.google.com/file/d/PRIVATE/view"]
    assert "не найден" in errors["https://disk.yandex.ru/d/missing"]
    assert "ZIP" in errors["https://drive.google.com/drive/folders/F"]

    # карточка документа ведёт на исходную ссылку
    card = client.get(f"/api/v1/admin/documents/{by_file['Регламент ИТ.md']['document_id']}", headers=OWNER).json()
    assert card["url"] == "https://disk.yandex.ru/d/reglament"
    # повторный импорт той же ссылки — та же запись, без дубликата
    again = client.post(f"/api/v1/admin/sources/{src}/import-url", headers=OWNER,
                        json={"urls": ["https://disk.yandex.ru/d/reglament"]}).json()
    assert again[0]["status"] == "unchanged"
    assert client.post(f"/api/v1/admin/sources/{src}/import-url", headers=SECOPS,
                       json={"urls": urls[:1]}).status_code == 403


def test_import_url_size_limit(client, web, monkeypatch):
    from app.ingestion import remote

    monkeypatch.setattr(remote, "MAX_DOWNLOAD", 1000)
    web["https://example.org/big.pdf"] = httpx.Response(200, content=b"x" * 5000,
                                                        headers={"content-type": "application/pdf"})
    src = ids(client)["Загруженные файлы"]
    r = client.post(f"/api/v1/admin/sources/{src}/import-url", headers=OWNER,
                    json={"urls": ["https://example.org/big.pdf"]}).json()
    assert r[0]["status"] == "error" and "больше" in r[0]["error"]


def test_upload_zip_archive(client):
    src = ids(client)["Загруженные файлы"]
    data = _zip({"handbook/onboarding.md": "# Онбординг\n\nПервый день: получить пропуск.", "handbook/logo.png": "x"})
    r = client.post(f"/api/v1/admin/sources/{src}/upload", headers=OWNER,
                    files=[("files", ("handbook.zip", data, "application/zip")),
                           ("files", ("notes.exe", b"MZ", "application/octet-stream"))]).json()
    ok = [x for x in r if x["status"] == "created"]
    assert [x["file"] for x in ok] == ["handbook/handbook/onboarding.md"]
    assert any(x["status"] == "error" and "не поддерживается" in x["error"] for x in r)


# ---------------- LLM из консоли ----------------

@pytest.fixture
def llm_net(monkeypatch):
    """Фальшивые OpenAI-совместимый API и GigaChat (OAuth + chat/completions)."""
    from app.llm import openai_compat

    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        url = str(req.url)
        if url == openai_compat.GIGACHAT_AUTH_URL:
            assert req.headers["authorization"] == "Basic giga-auth-key-0001"
            return httpx.Response(200, json={"access_token": "giga-token", "expires_at": 9999999999000})
        if url.endswith("/chat/completions"):
            if req.headers.get("authorization") not in ("Bearer sk-test-123456", "Bearer giga-token"):
                return httpx.Response(401, json={"error": {"message": "bad key"}})
            body = json.loads(req.content)
            return httpx.Response(200, json={"model": body["model"], "choices": [
                {"message": {"content": "Заявку на отпуск подают за 14 дней [1]."}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
        return httpx.Response(404)

    monkeypatch.setattr(openai_compat, "DEFAULT_TRANSPORT", httpx.MockTransport(handler))
    yield calls
    from app.db import SessionLocal
    from app.llm import store

    with SessionLocal() as db:  # следующие тесты — снова без LLM
        store.save(db, store.merge(store.load(db), {"provider": "none"}), "test")


def test_llm_settings_openai_compatible(client, llm_net):
    cur = client.get("/api/v1/admin/llm", headers=ADMIN).json()
    assert cur["origin"] in ("env", "console") and any(p["id"] == "deepseek" for p in cur["presets"])
    assert client.get("/api/v1/admin/llm", headers=SECOPS).status_code == 403  # настраивает только администратор

    bad = client.put("/api/v1/admin/llm", headers=ADMIN, json={"provider": "openai", "openai": {"base_url": "x"}})
    assert bad.status_code == 422

    cfg = {"provider": "openai", "openai": {"base_url": "https://api.example-llm.ru/v1", "api_key": "sk-test-123456",
                                            "model": "demo-chat", "label": "Тестовый API"}}
    test = client.post("/api/v1/admin/llm/test", headers=ADMIN, json=cfg).json()
    assert test["ok"] and test["model"] == "demo-chat"
    saved = client.put("/api/v1/admin/llm", headers=ADMIN, json=cfg).json()
    assert saved["active"] == "openai:demo-chat" and saved["openai"]["api_key"] == {"set": True, "hint": "…3456"}
    assert "sk-test-123456" not in json.dumps(saved, ensure_ascii=False)
    assert client.get("/health").json()["llm"] == "openai:demo-chat"

    # пустой ключ в форме — сохранённый не теряется
    kept = client.put("/api/v1/admin/llm", headers=ADMIN, json={"provider": "openai", "openai": {"api_key": "",
                                                                                                "model": "demo-chat"}})
    assert kept.json()["openai"]["api_key"]["set"] is True

    ans = client.post("/api/v1/answer", headers=agent("ivan.petrov"),
                      json={"question": "За сколько дней подавать заявку на отпуск?"}).json()
    assert ans["status"] == "answered" and ans["model"] == "demo-chat" and ans["citations"]
    sent = json.loads(llm_net[-1].content)
    assert sent["model"] == "demo-chat" and sent["messages"][0]["role"] == "system"

    audit = client.get("/api/v1/admin/audit?event_type=admin&limit=20", headers=SECOPS).json()["items"]
    change = next(e for e in audit if e["action"] == "llm_config")
    assert "openai:demo-chat" in change["reason"] and "sk-test" not in json.dumps(change, ensure_ascii=False)


def test_llm_gigachat_oauth_and_wrong_key(client, llm_net):
    cfg = {"provider": "gigachat", "gigachat": {"auth_key": "giga-auth-key-0001", "scope": "GIGACHAT_API_PERS",
                                                "model": "GigaChat-Pro", "verify_ssl": True}}
    assert client.post("/api/v1/admin/llm/test", headers=ADMIN, json=cfg).json()["ok"]
    client.put("/api/v1/admin/llm", headers=ADMIN, json=cfg)
    ans = client.post("/api/v1/answer", headers=agent("ivan.petrov"),
                      json={"question": "За сколько дней подавать заявку на отпуск?"}).json()
    assert ans["status"] == "answered" and ans["model"] == "GigaChat-Pro"
    assert any(str(c.url).endswith("/oauth") for c in llm_net)

    wrong = {"provider": "openai", "openai": {"base_url": "https://api.example-llm.ru/v1", "api_key": "sk-wrong-000",
                                              "model": "demo-chat"}}
    t = client.post("/api/v1/admin/llm/test", headers=ADMIN, json=wrong).json()
    assert not t["ok"] and "401" in t["detail"]
    assert client.put("/api/v1/admin/llm", headers=ADMIN,
                      json={"provider": "gigachat", "gigachat": {"auth_key": "k", "scope": "WRONG"}}).status_code == 422
