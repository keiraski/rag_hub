"""Вход в консоль по паролю, персоны, управление пользователями и упрощённая матрица доступа."""
from conftest import ADMIN, SECOPS, agent


def login(client, user, password="demo123"):
    return client.post("/api/v1/auth/login", json={"username": user, "password": password})


def bearer(token):
    return {"X-API-Key": token}


def test_login_personas(client):
    assert login(client, "ivan.petrov", "wrong").status_code == 401
    assert login(client, "assistant-bot", "demo123").status_code == 401  # агент не входит в консоль
    adm = login(client, "admin", "admin123").json()
    assert adm["persona"] == "admin" and "manage_users" in adm["admin_actions"]
    sec = login(client, "secops").json()
    assert sec["persona"] == "secops" and "manage_users" not in sec["admin_actions"]
    assert {"manage_masking", "manage_policies", "view_audit"} <= set(sec["admin_actions"])
    ivan = login(client, "ivan.petrov").json()
    assert ivan["persona"] == "user" and ivan["admin_actions"] == []
    me = client.get("/api/v1/me", headers=bearer(ivan["token"])).json()
    assert me["user"] == "ivan.petrov" and me["agent"] == "web-console" and me["sources"]
    # пользователь работает через агента в рамках своих прав и не видит админку
    assert client.post("/api/v1/answer", headers=bearer(ivan["token"]),
                       json={"question": "Как оформить отпуск?"}).json()["status"] == "answered"
    assert client.get("/api/v1/admin/audit", headers=bearer(ivan["token"])).status_code == 403
    # ИБ: аудит и маскирование — да; источники и пользователи — нет
    st = bearer(sec["token"])
    assert client.get("/api/v1/admin/audit", headers=st).status_code == 200
    assert client.post("/api/v1/admin/sources", headers=st, json={"name": "x", "type": "files"}).status_code == 403
    assert client.post("/api/v1/admin/principals", headers=st, json={"name": "x", "kind": "user"}).status_code == 403
    events = client.get("/api/v1/admin/audit?event_type=auth", headers=SECOPS).json()["items"]
    assert {e["decision"] for e in events} == {"allow", "deny"}
    assert all("wrong" not in str(e) and "demo123" not in str(e) for e in events)


def test_bad_session_tokens(client):
    tok = login(client, "maria.ivanova").json()["token"]
    pid, exp, sig = tok.removeprefix("rhs_").split(".")
    assert client.get("/api/v1/me", headers=bearer(f"rhs_{pid}.{int(exp) + 9999}.{sig}")).status_code == 401
    assert client.get("/api/v1/me", headers=bearer("rhs_garbage")).status_code == 401
    assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 200


def test_user_management_by_admin(client):
    r = client.post("/api/v1/admin/principals", headers=ADMIN, json={
        "name": "olga.test", "kind": "user", "display_name": "Ольга", "roles": ["user", "employee"],
        "password": "secret1"})
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    tok = login(client, "olga.test", "secret1").json()["token"]
    assert client.get("/api/v1/me", headers=bearer(tok)).json()["sources"]
    # смена пароля аннулирует старую сессию
    client.patch(f"/api/v1/admin/principals/{uid}", headers=ADMIN, json={"password": "secret2"})
    assert client.get("/api/v1/me", headers=bearer(tok)).status_code == 401
    # назначить ИБ-роль
    p = client.patch(f"/api/v1/admin/principals/{uid}", headers=ADMIN,
                     json={"roles": ["security_officer"]}).json()
    assert p["persona"] == "secops" and p["access_roles"] == []
    # агенту роли не назначаются
    assert client.post("/api/v1/admin/principals", headers=ADMIN,
                       json={"name": "bot2", "kind": "agent", "roles": ["engineer"]}).status_code == 422
    # нельзя удалить себя и последнего админа
    me_id = next(x["id"] for x in client.get("/api/v1/admin/principals", headers=ADMIN).json() if x["name"] == "admin")
    assert client.delete(f"/api/v1/admin/principals/{me_id}", headers=ADMIN).status_code == 400
    assert client.patch(f"/api/v1/admin/principals/{me_id}", headers=ADMIN,
                        json={"roles": ["user"]}).status_code == 400
    assert client.delete(f"/api/v1/admin/principals/{uid}", headers=ADMIN).status_code == 200
    assert login(client, "olga.test", "secret2").status_code == 401


def test_simple_access_matrix(client):
    m = client.get("/api/v1/admin/policy/access", headers=SECOPS).json()
    emp = next(r for r in m["roles"] if r["name"] == "employee")
    eng_src = next(s for s in m["sources"] if s["name"] == "Инженерная документация")
    assert emp["levels"][eng_src["id"]] is None and "ivan.petrov" in emp["members"]
    assert {r["name"] for r in m["system_roles"]} >= {"platform_admin", "security_officer", "user"}
    q = {"query": "архитектура платёжного сервиса ledger Kafka", "top_k": 10}
    before = client.post("/api/v1/search", json=q, headers=agent("ivan.petrov")).json()
    assert not any("ADR-001" in h["title"] for h in before["results"])
    body = {"role_id": emp["id"], "source_id": eng_src["id"], "level": "confidential"}
    assert client.put("/api/v1/admin/policy/access", headers=SECOPS, json=body).status_code == 200
    try:
        after = client.post("/api/v1/search", json=q, headers=agent("ivan.petrov")).json()
        assert any("ADR-001" in h["title"] for h in after["results"])  # агент сразу получил права пользователя
    finally:
        client.put("/api/v1/admin/policy/access", headers=SECOPS, json={**body, "level": None})
    again = client.post("/api/v1/search", json=q, headers=agent("ivan.petrov")).json()
    assert not any("ADR-001" in h["title"] for h in again["results"])
    sysrole = next(r for r in m["system_roles"] if r["name"] == "platform_admin")
    assert client.put("/api/v1/admin/policy/access", headers=SECOPS,
                      json={**body, "role_id": sysrole["id"]}).status_code == 400
    assert client.put("/api/v1/admin/policy/access", headers=agent("ivan.petrov"), json=body).status_code == 403


def test_agent_without_user_has_no_rights(client):
    me = client.get("/api/v1/me", headers=agent()).json()
    assert me["sources"] == [] and me["admin_actions"] == [] and me["roles"] == []
    r = client.post("/api/v1/answer", json={"question": "Как оформить отпуск?"}, headers=agent()).json()
    assert r["status"] == "denied"
