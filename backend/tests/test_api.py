"""Сквозные и негативные сценарии через REST API (SQLite, hash-эмбеддинги, без LLM)."""
import json

from conftest import ADMIN, OWNER, SECOPS, agent

RAW_SECRETS = ["4111 1111 1111 1111", "112-233-445 95", "771234567890", "olga.smirnova@example-corp.ru",
               "Welcome2026!", "sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a", "10.20.30.40", "a1b2c3d4e5f6",
               "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78", "BEGIN PRIVATE KEY", "45 01 123456"]


def _ids(client, headers):
    return {s["name"]: s["id"] for s in client.get("/api/v1/admin/sources", headers=headers).json()}


def test_health_and_openapi(client):
    assert client.get("/health").json()["status"] == "ok"
    spec = client.get("/openapi.json").json()
    assert spec["openapi"].startswith("3.1")
    assert "/api/v1/answer" in spec["paths"]


def test_sync_indexed_documents(client):
    srcs = client.get("/api/v1/admin/sources", headers=ADMIN).json()
    by = {s["name"]: s for s in srcs}
    assert by["Wiki компании"]["documents"] == 4
    assert by["Инженерная документация"]["documents"] == 3
    assert by["Wiki компании"]["chunks"] > 0


def test_auth_required(client):
    assert client.post("/api/v1/search", json={"query": "отпуск"}).status_code == 401
    assert client.post("/api/v1/search", json={"query": "отпуск"}, headers={"X-API-Key": "bad"}).status_code == 401
    r = client.post("/api/v1/search", json={"query": "отпуск"}, headers=agent("nobody"))
    assert r.status_code == 403


def test_employee_answer_with_citations(client):
    r = client.post("/api/v1/answer", json={"question": "За сколько дней подавать заявку на отпуск?"},
                    headers=agent("ivan.petrov"))
    body = r.json()
    assert r.status_code == 200 and body["status"] == "answered"
    assert body["citations"] and "отпуск" in body["citations"][0]["title"].lower()
    assert body["citations"][0]["score"] > 0


def test_employee_does_not_see_confidential(client):
    q = {"query": "архитектура платёжного сервиса ledger Kafka", "top_k": 10}
    ivan = client.post("/api/v1/search", json=q, headers=agent("ivan.petrov")).json()
    maria = client.post("/api/v1/search", json=q, headers=agent("maria.ivanova")).json()
    assert all(r["classification"] in ("public", "internal") for r in ivan["results"])
    assert not any("ADR-001" in r["title"] for r in ivan["results"])
    assert ivan["hidden_by_policy"] > 0
    assert any("ADR-001" in r["title"] for r in maria["results"])


def test_secret_doc_hidden_even_for_engineer(client):
    r = client.post("/api/v1/search", json={"query": "ротация мастер-ключей HSM", "top_k": 10},
                    headers=agent("maria.ivanova")).json()
    assert not any("мастер-ключей" in x["title"] for x in r["results"])


def test_direct_document_access_denied(client):
    doc_id = next(x["id"] for x in client.get("/api/v1/admin/documents", headers=ADMIN).json()["items"]
                  if x["title"].startswith("ADR-001"))
    assert client.get(f"/api/v1/documents/{doc_id}", headers=agent("ivan.petrov")).status_code == 403
    assert client.get(f"/api/v1/documents/{doc_id}", headers=agent("guest")).status_code == 403
    ok = client.get(f"/api/v1/documents/{doc_id}", headers=agent("maria.ivanova"))
    assert ok.status_code == 200 and "[API_KEY]" in ok.json()["text"] and "[IP]" in ok.json()["text"]


def test_admin_cannot_read_content(client):
    doc_id = client.get("/api/v1/admin/documents", headers=ADMIN).json()["items"][0]["id"]
    assert client.get(f"/api/v1/documents/{doc_id}", headers=ADMIN).status_code == 403
    card = client.get(f"/api/v1/admin/documents/{doc_id}", headers=ADMIN).json()
    assert card["chunks"] is None and card["versions"]
    # содержимое администратор получает только через отдельную роль доступа
    docs = client.get("/api/v1/admin/documents", headers=ADMIN).json()["items"]
    wiki_doc = next(d for d in docs if d["classification"] == "internal")["id"]
    admin = next(p for p in client.get("/api/v1/admin/principals", headers=ADMIN).json() if p["name"] == "admin")
    client.patch(f"/api/v1/admin/principals/{admin['id']}", headers=ADMIN,
                 json={"roles": ["platform_admin", "engineer"]})
    try:
        assert client.get(f"/api/v1/documents/{wiki_doc}", headers=ADMIN).status_code == 200
    finally:
        client.patch(f"/api/v1/admin/principals/{admin['id']}", headers=ADMIN, json={"roles": ["platform_admin"]})
    assert client.get(f"/api/v1/documents/{wiki_doc}", headers=ADMIN).status_code == 403


def test_guest_denied(client):
    r = client.post("/api/v1/answer", json={"question": "Как оформить отпуск?"}, headers=agent("guest")).json()
    assert r["status"] == "denied" and not r["citations"]


def test_masking_in_results_and_query(client):
    r = client.post("/api/v1/search", json={"query": "тикет SUP-1423 паспорт СНИЛС карта клиента", "top_k": 10},
                    headers=agent("ivan.petrov")).json()
    text = json.dumps(r, ensure_ascii=False)
    assert "SUP-1423" in text and "**** **** **** 1111" in text
    for raw in RAW_SECRETS:
        assert raw not in text
    q = client.post("/api/v1/search", json={"query": "мой email test.user@example.org"},
                    headers=agent("ivan.petrov")).json()
    assert "test.user@example.org" not in q["query"]


def test_no_raw_values_in_audit_or_index(client):
    audit = client.get("/api/v1/admin/audit?limit=1000", headers=SECOPS).json()
    dump = json.dumps(audit, ensure_ascii=False)
    for raw in RAW_SECRETS + ["test.user@example.org"]:
        assert raw not in dump, raw
    from app.db import SessionLocal
    from app.models import Chunk, DocumentVersion
    with SessionLocal() as db:
        blob = " ".join(c.text for c in db.query(Chunk)) + " ".join(v.masked_text for v in db.query(DocumentVersion))
    for raw in RAW_SECRETS:
        assert raw not in blob, raw


def test_rbac_on_admin_api(client):
    assert client.get("/api/v1/admin/audit", headers=agent()).status_code == 403
    assert client.post("/api/v1/admin/masking/rules", headers=OWNER,
                       json={"name": "x", "pattern": "x", "action": "remove"}).status_code == 403
    assert client.get("/api/v1/admin/audit", headers=SECOPS).status_code == 200
    denies = client.get("/api/v1/admin/audit?decision=deny", headers=SECOPS).json()
    assert denies["total"] > 0 and all(e["reason"] for e in denies["items"])


def test_masking_rule_lifecycle(client):
    t = client.post("/api/v1/admin/masking/test", headers=SECOPS, json={
        "pattern": r"\bSUP-\d+\b", "action": "label", "action_param": "[TICKET]", "sample": "см. SUP-1423"}).json()
    assert t["after"] == "см. [TICKET]"
    bad = client.post("/api/v1/admin/masking/rules", headers=SECOPS,
                      json={"name": "bad", "pattern": "([", "action": "remove"})
    assert bad.status_code == 422
    created = client.post("/api/v1/admin/masking/rules", headers=SECOPS, json={
        "name": "ticket", "pattern": r"\bSUP-\d+\b", "action": "label", "action_param": "[TICKET]",
        "scope": "output", "entity_type": "TICKET"})
    assert created.status_code == 201
    r = client.post("/api/v1/search", json={"query": "тикет SUP-1423 карта"}, headers=agent("ivan.petrov")).json()
    assert "SUP-1423" not in json.dumps(r, ensure_ascii=False)
    client.delete(f"/api/v1/admin/masking/rules/{created.json()['id']}", headers=SECOPS)


def test_upload_and_version(client):
    ids = _ids(client, ADMIN)
    files = {"files": ("faq.md", "# FAQ\n\nОфис открыт с 9 до 21. Контакт: office@example-corp.ru".encode())}
    r = client.post(f"/api/v1/admin/sources/{ids['Загруженные файлы']}/upload", headers=ADMIN, files=files).json()
    assert r[0]["status"] == "created"
    r2 = client.post(f"/api/v1/admin/sources/{ids['Загруженные файлы']}/upload", headers=ADMIN, files=files).json()
    assert r2[0]["status"] == "unchanged"
    files2 = {"files": ("faq.md", "# FAQ\n\nОфис открыт с 8 до 22.".encode())}
    r3 = client.post(f"/api/v1/admin/sources/{ids['Загруженные файлы']}/upload", headers=ADMIN, files=files2).json()
    assert r3[0]["status"] == "updated"
    ans = client.post("/api/v1/answer", json={"question": "Во сколько открыт офис?"},
                      headers=agent("ivan.petrov")).json()
    assert ans["citations"] and "8 до 22" in json.dumps(ans, ensure_ascii=False)


def test_docx_upload(client):
    import io

    import docx
    d = docx.Document()
    d.add_heading("Политика удалённой работы", 1)
    d.add_paragraph("Удалённо можно работать до 3 дней в неделю по согласованию с руководителем.")
    t = d.add_table(rows=2, cols=2)
    t.cell(0, 0).text, t.cell(0, 1).text = "Грейд", "Дней удалённо"
    t.cell(1, 0).text, t.cell(1, 1).text = "Senior", "3"
    buf = io.BytesIO()
    d.save(buf)
    ids = _ids(client, ADMIN)
    r = client.post(f"/api/v1/admin/sources/{ids['Загруженные файлы']}/upload", headers=ADMIN,
                    files={"files": ("remote.docx", buf.getvalue())}).json()
    assert r[0]["status"] == "created"
    s = client.post("/api/v1/search", json={"query": "сколько дней удалённой работы"},
                    headers=agent("ivan.petrov")).json()
    assert any("| Senior | 3 |" in x["text"] for x in s["results"])


def test_policy_check_and_matrix(client):
    ids = _ids(client, SECOPS)
    r = client.post("/api/v1/admin/policy/check", headers=SECOPS, json={
        "principal": "assistant-bot", "on_behalf_of": "ivan.petrov",
        "source_id": ids["Инженерная документация"], "action": "read", "classification": "confidential"}).json()
    assert r["decision"]["allowed"] is False
    m = client.get("/api/v1/admin/policy/matrix", headers=SECOPS).json()
    assert {x["role"] for x in m["roles"]} >= {"employee", "engineer", "platform_admin"}


def test_feedback_and_metrics(client):
    a = client.post("/api/v1/answer", json={"question": "Какие суточные в Москве?"},
                    headers=agent("ivan.petrov")).json()
    assert client.post("/api/v1/feedback", headers=agent("ivan.petrov"),
                       json={"request_id": a["request_id"], "useful": True}).status_code == 200
    m = client.get("/api/v1/admin/metrics/summary", headers=SECOPS).json()
    assert m["volume"]["requests"] > 0 and m["security"]["denies"] > 0
    assert m["security"]["masking_by_rule"] and m["quality"]["feedback"]["useful"] >= 1
    assert dict(m["by_agent"]).get("assistant-bot", 0) > 0
