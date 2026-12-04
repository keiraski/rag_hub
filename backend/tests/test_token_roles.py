"""Роли на токене агента: администратор задаёт скоуп токена; агент подключается по MCP своим токеном."""
from conftest import ADMIN, SECOPS, agent, doc_id
from test_mcp import rpc, tool

SUPPORT = {"X-API-Key": "rh_demo_support"}  # демо-токен support-bot с ролью employee
ADR = "ADR-001"  # закрыт для employee, открыт для engineer
PAYMENTS = "архитектура платёжного сервиса ledger Kafka"


def titles(result: dict) -> list[str]:
    return [h["title"] for h in result["structuredContent"]["results"]]


def new_agent(client, name: str, roles: list[str]) -> tuple[str, str, str]:
    r = client.post("/api/v1/admin/principals", headers=ADMIN,
                    json={"name": name, "kind": "agent", "issue_key": True, "key_label": "тест", "key_roles": roles})
    assert r.status_code == 201, r.text
    body = r.json()
    return body["id"], body["keys"][0]["id"], body["api_key"]


def test_mcp_agent_with_token_role_works_without_user(client):
    init = rpc(client, "initialize", {"protocolVersion": "2025-06-18"}, SUPPORT).json()["result"]
    assert init["serverInfo"]["name"] == "rag-hub"
    who = tool(client, "whoami", {}, SUPPORT)["structuredContent"]
    assert who["kind"] == "agent" and who["user"] is None and who["access_mode"] == "token_roles"
    assert who["token"]["roles"] == ["employee"] and who["admin_actions"] == []
    # те же источники, что у пользователя с той же ролью (ivan.petrov — employee); инженерные — нет
    ivan = tool(client, "whoami", {}, agent("ivan.petrov"))["structuredContent"]
    names = {s["name"] for s in who["sources"]}
    assert names == {s["name"] for s in ivan["sources"]} and "Wiki компании" in names
    assert "Инженерная документация" not in names
    ans = tool(client, "ask_knowledge", {"question": "За сколько дней подавать заявку на отпуск?"}, SUPPORT)
    assert ans["isError"] is False and ans["structuredContent"]["citations"]
    found = tool(client, "search_knowledge", {"query": PAYMENTS, "top_k": 10}, SUPPORT)
    assert not any(ADR in t for t in titles(found))
    denied = tool(client, "get_document_section", {"document_id": doc_id(client, ADR)}, SUPPORT)
    assert denied["isError"] is True and "403" in denied["content"][0]["text"]


def test_token_without_roles_and_without_user_sees_nothing(client):
    r = tool(client, "search_knowledge", {"query": "отпуск"}, agent())
    assert r["structuredContent"]["results"] == [] and r["structuredContent"]["policy"]["decision"] == "deny"
    assert tool(client, "whoami", {}, agent())["structuredContent"]["access_mode"] == "no_access"


def test_token_roles_intersect_with_user(client):
    # maria (engineer) видит ADR-001 сама, но через токен с ролью employee — нет: доступ = пользователь ∩ токен
    h = {**SUPPORT, "X-User-ID": "maria.ivanova"}
    assert tool(client, "whoami", {}, h)["structuredContent"]["access_mode"] == "user∩token"
    assert not any(ADR in t for t in titles(tool(client, "search_knowledge", {"query": PAYMENTS, "top_k": 10}, h)))
    assert any(ADR in t for t in titles(tool(client, "search_knowledge", {"query": PAYMENTS, "top_k": 10},
                                             agent("maria.ivanova"))))
    denied = tool(client, "get_document_section", {"document_id": doc_id(client, ADR)}, h)
    assert denied["isError"] is True and "скоупа токена" in denied["content"][0]["text"]
    # guest без прав: пересечение пустое, хотя у токена роль есть
    g = tool(client, "search_knowledge", {"query": "отпуск"}, {**SUPPORT, "X-User-ID": "guest"})
    assert g["structuredContent"]["results"] == []


def test_admin_sets_and_changes_token_role(client):
    _, key_id, raw = new_agent(client, "analytics-bot", ["engineer"])
    h = {"X-API-Key": raw}
    assert any(ADR in t for t in titles(tool(client, "search_knowledge", {"query": PAYMENTS, "top_k": 10}, h)))
    r = client.patch(f"/api/v1/admin/keys/{key_id}", headers=ADMIN, json={"roles": ["employee"]})
    assert r.status_code == 200 and r.json()["roles"] == ["employee"]
    assert not any(ADR in t for t in titles(tool(client, "search_knowledge", {"query": PAYMENTS, "top_k": 10}, h)))
    assert client.patch(f"/api/v1/admin/keys/{key_id}", headers=ADMIN, json={"roles": []}).json()["roles"] == []
    assert tool(client, "search_knowledge", {"query": "отпуск"}, h)["structuredContent"]["results"] == []
    events = client.get("/api/v1/admin/audit?event_type=policy_change", headers=SECOPS).json()["items"]
    assert any(e["action"] == "key_roles" and "analytics-bot" in (e["reason"] or "") for e in events)


def test_token_role_validation_and_rbac(client):
    pid, key_id, _ = new_agent(client, "strict-bot", [])
    # системные роли (админ, ИБ, user) токену не выдаются — у агента нет административных операций
    for bad in (["platform_admin"], ["security_officer"], ["user"], ["nope"]):
        assert client.patch(f"/api/v1/admin/keys/{key_id}", headers=ADMIN, json={"roles": bad}).status_code == 422
    # роли на токене пользователя не задаются
    ivan = next(p for p in client.get("/api/v1/admin/principals", headers=ADMIN).json() if p["name"] == "ivan.petrov")
    assert client.post(f"/api/v1/admin/principals/{ivan['id']}/keys", headers=ADMIN,
                       json={"roles": ["employee"]}).status_code == 422
    # менять роли токена может только администратор пользователей
    assert client.patch(f"/api/v1/admin/keys/{key_id}", headers=SECOPS, json={"roles": ["engineer"]}).status_code == 403
    assert client.patch(f"/api/v1/admin/keys/{key_id}", headers=SUPPORT, json={"roles": ["engineer"]}).status_code == 403
    r = client.post(f"/api/v1/admin/principals/{pid}/keys", headers=ADMIN, json={"label": "v2", "roles": ["engineer"]})
    assert r.status_code == 201 and r.json()["api_key"].startswith("rh_")
    keys = next(p for p in client.get("/api/v1/admin/principals", headers=ADMIN).json() if p["id"] == pid)["keys"]
    assert {(k["label"], tuple(k["roles"])) for k in keys} == {("тест", ()), ("v2", ("engineer",))}


def test_token_role_gives_no_admin_ops(client):
    assert client.get("/api/v1/admin/principals", headers=SUPPORT).status_code == 403
    assert client.get("/api/v1/admin/audit", headers=SUPPORT).status_code == 403


def test_simulator_and_matrix_for_token(client):
    support_key = next(k["id"] for p in client.get("/api/v1/admin/principals", headers=ADMIN).json()
                       if p["name"] == "support-bot" for k in p["keys"])
    adr = doc_id(client, ADR)
    only_token = client.post("/api/v1/admin/acl/check", headers=SECOPS,
                             json={"key_id": support_key, "document_id": adr}).json()
    assert only_token["allowed"] == 0
    both = client.post("/api/v1/admin/acl/check", headers=SECOPS,
                       json={"key_id": support_key, "user": "maria.ivanova", "document_id": adr}).json()
    assert both["allowed"] == 0 and "скоупа токена" in both["documents"][0]["reason"]
    user_only = client.post("/api/v1/admin/acl/check", headers=SECOPS,
                            json={"user": "maria.ivanova", "document_id": adr}).json()
    assert user_only["allowed"] == 1
    employee = next(s for s in client.get("/api/v1/admin/acl/matrix", headers=ADMIN).json()["subjects"]
                    if s["name"] == "employee")
    assert any("support-bot" in m for m in employee["members"])
