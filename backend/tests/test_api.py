"""Сквозные и негативные сценарии через REST API (SQLite, hash-эмбеддинги, без LLM)."""
import json

from conftest import ADMIN, OWNER, SECOPS, agent, doc_id, ids

RAW_SECRETS = ["4111 1111 1111 1111", "112-233-445 95", "771234567890", "olga.smirnova@example-corp.ru",
               "Welcome2026!", "sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a", "10.20.30.40", "a1b2c3d4e5f6",
               "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78", "BEGIN PRIVATE KEY", "45 01 123456"]


def retrieve(client, user, query, **kw):
    r = client.post("/api/v1/retrieve", json={"query": query, **kw}, headers=agent(user))
    assert r.status_code == 200, r.text
    return r.json()


def test_health_and_openapi(client):
    h = client.get("/health").json()
    assert h["status"] == "ok" and h["embeddings_status"]["provider"] == "hash"
    spec = client.get("/openapi.json").json()
    assert spec["openapi"].startswith("3.1")
    assert {"/api/v1/retrieve", "/api/v1/answer", "/api/v1/graph/explore", "/mcp"} <= set(spec["paths"])


def test_sync_indexed_documents(client):
    by = {s["name"]: s for s in client.get("/api/v1/admin/sources", headers=ADMIN).json()}
    assert by["Wiki компании"]["documents"] == 4
    assert by["Инженерная документация"]["documents"] == 3
    assert by["Wiki компании"]["chunks"] > 0 and by["Wiki компании"]["config_encrypted"]


def test_auth_required(client):
    assert client.post("/api/v1/retrieve", json={"query": "отпуск"}).status_code == 401
    assert client.post("/api/v1/retrieve", json={"query": "отпуск"}, headers={"X-API-Key": "bad"}).status_code == 401
    assert client.post("/api/v1/retrieve", json={"query": "отпуск"}, headers=agent("nobody")).status_code == 403
    # X-User-ID — синоним X-On-Behalf-Of (как в спецификации)
    r = client.post("/api/v1/retrieve", json={"query": "отпуск"}, headers=agent("ivan.petrov", "X-User-ID"))
    assert r.status_code == 200 and r.json()["results"]


def test_retrieve_contract(client):
    r = retrieve(client, "ivan.petrov", "За сколько дней подавать заявку на отпуск?")
    assert r["strategy"] == "tri_hybrid" and r["policy"]["decision"] == "partial_deny"
    top = r["results"][0]
    assert "отпуск" in top["title"].lower() and top["section_path"] and top["version"] >= 1
    assert top["score"] > 0 and "bm25" in top["channels"] and top["ranks"]
    assert {"auth", "rbac", "bm25", "vector", "graph", "rerank", "dlp", "total"} <= set(r["spans_ms"])


def test_answer_with_citations(client):
    r = client.post("/api/v1/answer", json={"question": "За сколько дней подавать заявку на отпуск?"},
                    headers=agent("ivan.petrov")).json()
    assert r["status"] == "answered" and r["citations"]
    c = r["citations"][0]
    assert "отпуск" in c["title"].lower() and c["score"] > 0 and c["section_path"]


def test_deny_by_default(client):
    r = retrieve(client, "guest", "Как оформить отпуск?")
    assert r["results"] == [] and r["policy"]["decision"] == "deny"
    a = client.post("/api/v1/answer", json={"question": "Как оформить отпуск?"}, headers=agent("guest")).json()
    assert a["status"] == "denied" and not a["citations"]
    ev = client.get("/api/v1/admin/audit?decision=deny&user=guest", headers=SECOPS).json()["items"]
    assert any(e["event_type"] == "policy_decision" for e in ev)


def test_employee_does_not_see_engineering(client):
    q = "архитектура платёжного сервиса ledger Kafka"
    ivan = retrieve(client, "ivan.petrov", q, top_k=10)
    assert not any("ADR-001" in h["title"] for h in ivan["results"])
    assert "hidden_by_policy" not in ivan  # закрытые документы не раскрываются даже счётчиком
    maria = retrieve(client, "maria.ivanova", q)
    assert any("ADR-001" in h["title"] for h in maria["results"])


def test_explicit_deny_wins_over_source_allow(client):
    did = doc_id(client, "мастер-ключей")
    r = retrieve(client, "maria.ivanova", "ротация мастер-ключей HSM", top_k=10)
    assert not any("мастер-ключей" in h["title"] for h in r["results"])
    assert client.get(f"/api/v1/documents/{did}", headers=agent("maria.ivanova")).status_code == 403
    sim = client.post("/api/v1/admin/acl/check", headers=SECOPS, json={"user": "maria.ivanova", "document_id": did}).json()
    assert sim["documents"][0]["allowed"] is False and "явный запрет" in sim["documents"][0]["reason"]
    # владелец документа читает его (права владельца), агент от имени владельца — тоже
    assert client.get(f"/api/v1/documents/{did}", headers=agent("owner")).status_code == 200


def test_direct_document_access(client):
    did = doc_id(client, "ADR-001")
    assert client.get(f"/api/v1/documents/{did}", headers=agent("ivan.petrov")).status_code == 403
    assert client.get(f"/api/v1/documents/{did}", headers=agent("guest")).status_code == 403
    ok = client.get(f"/api/v1/documents/{did}", headers=agent("maria.ivanova"))
    assert ok.status_code == 200 and "[API_KEY]" in ok.json()["text"] and "[IP]" in ok.json()["text"]
    assert ok.json()["versions"] == [1]


def test_admin_content_isolation(client):
    r = client.post("/api/v1/retrieve", json={"query": "отпуск"}, headers=ADMIN)
    assert r.status_code == 403 and "admin_content_isolation" in r.text
    wiki_doc = doc_id(client, "отпусков")
    assert client.get(f"/api/v1/documents/{wiki_doc}", headers=ADMIN).status_code == 403
    card = client.get(f"/api/v1/admin/documents/{wiki_doc}", headers=ADMIN).json()
    assert card["chunks"] is None and card["versions"]
    rep = client.get("/api/v1/admin/security/report", headers=SECOPS).json()
    assert any(a["category"] == "admin_content_probe" and a["severity"] == "orange" for a in rep["alerts"])
    # с отдельной ролью чтения администратор получает содержимое
    admin = next(p for p in client.get("/api/v1/admin/principals", headers=ADMIN).json() if p["name"] == "admin")
    client.patch(f"/api/v1/admin/principals/{admin['id']}", headers=ADMIN, json={"roles": ["platform_admin", "employee"]})
    try:
        assert client.get(f"/api/v1/documents/{wiki_doc}", headers=ADMIN).status_code == 200
    finally:
        client.patch(f"/api/v1/admin/principals/{admin['id']}", headers=ADMIN, json={"roles": ["platform_admin"]})
    assert client.get(f"/api/v1/documents/{wiki_doc}", headers=ADMIN).status_code == 403


def test_masking_on_the_fly(client):
    r = retrieve(client, "ivan.petrov", "тикет SUP-1423 паспорт СНИЛС карта клиента", top_k=10)
    text = json.dumps(r, ensure_ascii=False)
    assert "SUP-1423" in text and "**** **** **** 1111" in text
    for raw in RAW_SECRETS:
        assert raw not in text
    q = retrieve(client, "ivan.petrov", "мой email test.user@example.org")
    assert "test.user@example.org" not in q["query"]


def test_raw_stored_but_never_leaks(client):
    """Исходный текст хранится полностью (маскирование только при выдаче), но индекс поиска и журналы чисты."""
    from app.db import SessionLocal
    from app.models import AuditEvent, Chunk, DlpEvent, DocumentVersion, SecurityAlert
    with SessionLocal() as db:
        raw_blob = " ".join(v.raw_content for v in db.query(DocumentVersion))
        chunk_raw = " ".join(c.text for c in db.query(Chunk))
        search_blob = " ".join(c.search_text for c in db.query(Chunk))
        logs = json.dumps([[e.data, e.reason] for e in db.query(AuditEvent)], ensure_ascii=False, default=str)
        logs += json.dumps([[a.summary, a.details] for a in db.query(SecurityAlert)], ensure_ascii=False)
        logs += json.dumps([[e.rule_name, e.location] for e in db.query(DlpEvent)], ensure_ascii=False)
    assert "4111 1111 1111 1111" in raw_blob and "4111 1111 1111 1111" in chunk_raw
    for raw in RAW_SECRETS + ["test.user@example.org"]:
        assert raw not in search_blob, raw
        assert raw not in logs, raw


def test_rbac_on_admin_api(client):
    assert client.get("/api/v1/admin/audit", headers=agent()).status_code == 403
    assert client.get("/api/v1/admin/audit", headers=ADMIN).status_code == 403  # админ видит KPI, не журнал
    assert client.post("/api/v1/admin/masking/rules", headers=ADMIN,
                       json={"name": "x", "flag_code": "X_X", "pattern": "x", "action": "remove"}).status_code == 403
    assert client.post("/api/v1/admin/masking/rules", headers=OWNER,
                       json={"name": "x", "flag_code": "X_X", "pattern": "x", "action": "remove"}).status_code == 403
    assert client.get("/api/v1/admin/audit", headers=SECOPS).status_code == 200
    denies = client.get("/api/v1/admin/audit?decision=deny", headers=SECOPS).json()
    assert denies["total"] > 0 and all(e["reason"] for e in denies["items"])


def test_masking_rule_lifecycle(client):
    t = client.post("/api/v1/admin/masking/test", headers=SECOPS, json={
        "pattern": r"\bSUP-\d+\b", "action": "label", "action_param": "[TICKET]", "sample": "см. SUP-1423"}).json()
    assert t["after"] == "см. [TICKET]"
    bad = client.post("/api/v1/admin/masking/rules", headers=SECOPS,
                      json={"name": "bad", "flag_code": "X_BAD", "pattern": "([", "action": "remove"})
    assert bad.status_code == 422
    created = client.post("/api/v1/admin/masking/rules", headers=SECOPS, json={
        "name": "ticket", "flag_code": "TICKET_ID", "pattern": r"\bSUP-\d+\b", "action": "label",
        "action_param": "[TICKET]", "scope": "output", "entity_type": "TICKET"})
    assert created.status_code == 201
    # без переиндексации: правило применяется к выдаче сразу
    r = retrieve(client, "ivan.petrov", "тикет SUP-1423 карта")
    assert "SUP-1423" not in json.dumps(r["results"], ensure_ascii=False) and r["dlp"].get("ticket")
    client.delete(f"/api/v1/admin/masking/rules/{created.json()['id']}", headers=SECOPS)


def test_upload_versions_and_flags(client):
    src = ids(client)["Загруженные файлы"]
    files = {"files": ("faq.md", "# FAQ\n\nОфис открыт с 9 до 21. Контакт: office@example-corp.ru".encode())}
    r = client.post(f"/api/v1/admin/sources/{src}/upload", headers=OWNER, files=files, data={"flags": "PII_EMAIL"}).json()
    assert r[0]["status"] == "created"
    card = client.get(f"/api/v1/admin/documents/{r[0]['document_id']}", headers=OWNER).json()
    assert card["flags"] == ["PII_EMAIL"] and card["owner"] == "owner"
    assert client.post(f"/api/v1/admin/sources/{src}/upload", headers=OWNER, files=files).json()[0]["status"] == "unchanged"
    files2 = {"files": ("faq.md", "# FAQ\n\nОфис открыт с 8 до 22.".encode())}
    assert client.post(f"/api/v1/admin/sources/{src}/upload", headers=OWNER, files=files2).json()[0]["status"] == "updated"
    card = client.get(f"/api/v1/admin/documents/{r[0]['document_id']}", headers=OWNER).json()
    assert [v["version"] for v in card["versions"]] == [1, 2] and card["flags"] == ["PII_EMAIL"]  # флаги наследуются
    ans = client.post("/api/v1/answer", json={"question": "Во сколько открыт офис?"}, headers=agent("ivan.petrov")).json()
    assert ans["citations"] and "8 до 22" in json.dumps(ans, ensure_ascii=False)
    # обычный пользователь загружать не может
    assert client.post(f"/api/v1/admin/sources/{src}/upload", headers=SECOPS, files=files).status_code == 403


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
    src = ids(client)["Загруженные файлы"]
    r = client.post(f"/api/v1/admin/sources/{src}/upload", headers=ADMIN,
                    files={"files": ("remote.docx", buf.getvalue())}).json()
    assert r[0]["status"] == "created"
    s = retrieve(client, "ivan.petrov", "сколько дней удалённой работы")
    assert any("| Senior | 3 |" in x["text"] for x in s["results"])


def test_feedback_and_dashboard(client):
    src = ids(client)["Загруженные файлы"]
    unused = client.post(f"/api/v1/admin/sources/{src}/upload", headers=OWNER, files={
        "files": ("never-asked.md", "# Устаревший регламент\n\nПорядок списания дискет.".encode())}).json()[0]
    a = client.post("/api/v1/answer", json={"question": "Какие суточные в Москве?"}, headers=agent("ivan.petrov")).json()
    assert client.post("/api/v1/feedback", headers=agent("ivan.petrov"),
                       json={"request_id": a["request_id"], "useful": True}).status_code == 200
    m = client.get("/api/v1/admin/monitoring/dashboard", headers=ADMIN).json()
    assert m["volume"]["requests"] > 0 and m["security"]["denies"] > 0
    stages = {s["stage"]: s for s in m["latency"]["stages"]}
    assert {"auth", "rbac", "bm25", "graph", "total"} <= set(stages)
    assert stages["total"]["p95"] >= stages["total"]["p50"] > 0
    assert m["security"]["masking_by_rule"] and m["quality"]["feedback"]["useful"] >= 1
    assert dict(m["by_agent"]).get("assistant-bot", 0) > 0
    assert any(d["document_id"] == unused["document_id"] for d in m["popularity"]["dead_knowledge"])
    assert m["popularity"]["top_documents"]


def test_audit_grouped_by_request(client):
    """Журнал по запросам: отказ — одна запись (итог запроса + решение политики с причиной), успешный ответ —
    одна запись со всеми этапами; события без запроса (вход в консоль) — отдельными записями."""
    q = {"question": "Как оформить отпуск?"}
    denied = client.post("/api/v1/answer", json=q, headers=agent("guest")).json()
    ok = client.post("/api/v1/answer", json=q, headers=agent("ivan.petrov")).json()
    client.post("/api/v1/auth/login", json={"username": "secops", "password": "demo123"})

    g = client.get(f"/api/v1/admin/audit?grouped=true&request_id={denied['request_id']}", headers=SECOPS).json()
    assert g["total"] == 1
    grp = g["items"][0]
    assert grp["main"]["event_type"] == "api_request" and grp["main"]["status"] == "denied"
    assert grp["decision"] == "deny" and "deny-by-default" in grp["deny_reason"]
    assert {e["event_type"] for e in grp["events"]} >= {"policy_decision", "api_request"}

    grp = client.get(f"/api/v1/admin/audit?grouped=true&request_id={ok['request_id']}",
                     headers=SECOPS).json()["items"][0]
    assert grp["decision"] == "allow" and grp["deny_reason"] is None and grp["main"]["status"] in ("answered", "ok")
    assert {e["event_type"] for e in grp["events"]} >= {"policy_decision", "retrieval", "generation", "api_request"}

    flat = client.get("/api/v1/admin/audit?limit=1000", headers=SECOPS).json()
    groups = client.get("/api/v1/admin/audit?grouped=true&limit=1000", headers=SECOPS).json()
    assert groups["total"] < flat["total"]  # события одного запроса схлопнуты
    assert sum(len(x["events"]) for x in groups["items"]) == flat["total"]  # и ни одно не потерялось
    logins = [x for x in groups["items"] if x["main"]["event_type"] == "auth"]
    assert logins and all({e["event_type"] for e in x["events"]} == {"auth"} for x in logins)
    ingests = [x for x in groups["items"] if x["main"]["event_type"] == "ingest"]  # без запроса — по одному
    assert ingests and all(x["key"].startswith("#") and len(x["events"]) == 1 for x in ingests)
    # фильтр отбирает группы, но в группе видны все её события
    by_type = client.get("/api/v1/admin/audit?grouped=true&event_type=generation", headers=SECOPS).json()
    assert by_type["items"] and all(len(x["events"]) > 1 for x in by_type["items"])
