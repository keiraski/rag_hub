"""MCP-канал: протокол JSON-RPC и те же гарантии политики/маскирования/аудита, что у REST."""
import json

from conftest import ADMIN, SECOPS, agent
from test_api import RAW_SECRETS


def rpc(client, method, params=None, headers=None, mid=1):
    body = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        body["params"] = params
    return client.post("/mcp", json=body, headers=headers or {})


def tool(client, name, args, headers):
    r = rpc(client, "tools/call", {"name": name, "arguments": args}, headers)
    assert r.status_code == 200, r.text
    return r.json()["result"]


def test_auth_required(client):
    r = rpc(client, "initialize", {"protocolVersion": "2025-06-18"})
    assert r.status_code == 401 and r.json()["error"]["code"] == -32001
    assert "WWW-Authenticate" in r.headers
    assert rpc(client, "tools/list", headers={"X-API-Key": "bad"}).status_code == 401
    assert rpc(client, "tools/list", headers=agent("nobody")).status_code == 403


def test_bearer_auth_and_handshake(client):
    h = {"Authorization": "Bearer rh_demo_assistant"}
    init = rpc(client, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                      "clientInfo": {"name": "test", "version": "1"}}, h).json()["result"]
    assert init["protocolVersion"] == "2025-03-26" and init["serverInfo"]["name"] == "rag-hub"
    assert "tools" in init["capabilities"]
    unknown = rpc(client, "initialize", {"protocolVersion": "1999-01-01"}, h).json()["result"]
    assert unknown["protocolVersion"] == "2025-06-18"
    note = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h)
    assert note.status_code == 202
    assert rpc(client, "ping", {}, h).json()["result"] == {}
    assert client.get("/mcp", headers=h).status_code == 405


def test_tools_list(client):
    tools = rpc(client, "tools/list", {}, agent()).json()["result"]["tools"]
    names = {t["name"] for t in tools}
    assert names == {"ask_knowledge", "search_knowledge", "explore_entity_graph", "get_document_section",
                     "list_sources", "whoami", "submit_feedback"}
    assert all(t["inputSchema"]["type"] == "object" for t in tools)


def test_errors(client):
    assert rpc(client, "resources/list", {}, agent()).json()["error"]["code"] == -32601
    assert rpc(client, "tools/call", {"name": "drop_db", "arguments": {}}, agent()).json()["error"]["code"] == -32602
    bad = tool(client, "search_knowledge", {"query": ""}, agent("ivan.petrov"))
    assert bad["isError"] is True
    batch = client.post("/mcp", headers=agent(), json=[
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]).json()
    assert [x["id"] for x in batch] == [1, 2]
    broken = client.post("/mcp", headers={**agent(), "Content-Type": "application/json"}, content=b"{not json")
    assert broken.status_code == 400 and broken.json()["error"]["code"] == -32700
    no_auth = client.post("/mcp", headers={"Content-Type": "application/json"}, content=b"{not json")
    assert no_auth.status_code == 401  # сначала аутентификация: без токена сервер не разбирает тело


def test_ask_with_citations_and_masking(client):
    r = tool(client, "ask_knowledge", {"question": "Что произошло с данными клиента в тикете SUP-1423?"},
             agent("ivan.petrov"))
    assert r["isError"] is False
    assert r["structuredContent"]["citations"]
    text = r["content"][0]["text"] + json.dumps(r["structuredContent"], ensure_ascii=False)
    assert "Источники:" in text and "document_id=" in text
    for raw in RAW_SECRETS:
        assert raw not in text, raw


def test_policy_enforced_over_mcp(client):
    s_ivan = tool(client, "search_knowledge", {"query": "архитектура платёжного сервиса ledger Kafka", "top_k": 10},
                  agent("ivan.petrov"))
    assert not any("ADR-001" in h["title"] for h in s_ivan["structuredContent"]["results"])
    s_maria = tool(client, "search_knowledge", {"query": "архитектура платёжного сервиса ledger Kafka"},
                   agent("maria.ivanova"))
    assert s_maria["structuredContent"]["strategy"] == "tri_hybrid"
    adr = next(h for h in s_maria["structuredContent"]["results"] if "ADR-001" in h["title"])
    denied = tool(client, "get_document_section", {"document_id": adr["document_id"]}, agent("ivan.petrov"))
    assert denied["isError"] is True and "403" in denied["content"][0]["text"]
    ok = tool(client, "get_document_section", {"document_id": adr["document_id"], "version": 1},
              agent("maria.ivanova"))
    assert ok["isError"] is False and "[API_KEY]" in ok["content"][0]["text"]
    guest = tool(client, "ask_knowledge", {"question": "Как оформить отпуск?"}, agent("guest"))
    assert guest["structuredContent"]["status"] == "denied"
    gs = tool(client, "search_knowledge", {"query": "отпуск"}, agent("guest"))
    assert gs["structuredContent"]["results"] == [] and gs["structuredContent"]["policy"]["decision"] == "deny"
    who = tool(client, "whoami", {}, agent("guest"))
    assert who["structuredContent"]["sources"] == []


def test_graph_tool(client):
    g = tool(client, "explore_entity_graph", {"entity_name": "ADR-001", "hops": 2}, agent("maria.ivanova"))
    assert g["isError"] is False and g["structuredContent"]["nodes"]
    none = tool(client, "explore_entity_graph", {"entity_name": "ADR-001"}, agent("ivan.petrov"))
    assert none["structuredContent"]["nodes"] == []  # сущность только в закрытом для Ивана документе


def test_admin_key_cannot_read_via_mcp(client):
    r = tool(client, "ask_knowledge", {"question": "Как оформить отпуск?"}, ADMIN)
    assert r["isError"] is True and "admin_content_isolation" in r["content"][0]["text"]


def test_mcp_calls_are_audited(client):
    tool(client, "list_sources", {}, agent("maria.ivanova"))
    a = tool(client, "ask_knowledge", {"question": "Какие суточные в Москве?"}, agent("ivan.petrov"))
    rid = a["structuredContent"]["request_id"]
    assert tool(client, "submit_feedback", {"request_id": rid, "useful": True}, agent("ivan.petrov"))["isError"] is False
    events = client.get(f"/api/v1/admin/audit?request_id={rid}", headers=SECOPS).json()["items"]
    assert {e["event_type"] for e in events} >= {"policy_decision", "retrieval", "generation", "api_request"}
    assert all(e["client_id"] == "mcp" for e in events)
