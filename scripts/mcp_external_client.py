"""Внешний сервис подключается к RAG Hub по MCP — проверка сервера «снаружи».

Сценарий моделирует партнёрскую интеграцию (бот хелпдеска), которая знает только адрес /mcp и выданный ей токен:

  0. Администратор заводит агента partner-helpdesk и выпускает токен с ролью engineer (REST, ключ администратора).
  1. Сервис подключается официальным MCP SDK (Streamable HTTP, Bearer) — как Claude Desktop / Claude Code / IDE.
  2. Получает инструменты и вызывает каждый: whoami, list_sources, search, ask, get_document_section, граф, feedback.
  3. Все полученные тексты проверяются на утечку ПДн: e-mail, телефоны, номера карт должны быть замаскированы.
  4. Администратор меняет роли токена на лету → следующий вызов агента видит новые права; от имени пользователя
     (X-User-ID) доступ сужается.
  5. Ошибки протокола: без токена 401, неизвестный инструмент, неверные аргументы, GET /mcp → 405, batch.
  6. После отзыва токена подключение отклоняется.
  7. В журнале аудита видны запросы сервиса с его client_id.
  8. (--llm) Claude сам решает, какие инструменты RAG Hub вызвать, и отвечает пользователю с цитатами.

Запуск в чистом контейнере (без кода проекта), стенд должен быть поднят (make up):
  docker run --rm --network host --env-file .env -v "$PWD/scripts:/s:ro" python:3.12-slim \\
    sh -c "pip install -q mcp anthropic && python /s/mcp_external_client.py --url http://localhost:3000 --llm"
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import re
import sys
import time

import httpx
from mcp import ClientSession

try:  # MCP SDK 2.x: заголовки задаются на HTTP-клиенте
    from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

    def http_client(url: str, headers: dict):
        return streamable_http_client(url, http_client=create_mcp_http_client(headers=headers))
except ImportError:  # MCP SDK 1.x
    from mcp.client.streamable_http import streamablehttp_client as http_client

AGENT = "partner-helpdesk"
CLIENT_ID = "partner-helpdesk"
RESULTS: list[tuple[bool, str]] = []

# что не должно уйти внешнему сервису в открытом виде
LEAKS = {
    "e-mail": re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
    "телефон": re.compile(r"(?:\+7|\b8)[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}\b"),
    "карта": re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"),
}


def head(t: str) -> None:
    print(f"\n=== {t}")


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((ok, name))
    print(f"  [{'OK ' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def short(s: str, n: int = 150) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def leaks(text: str) -> list[str]:
    return [f"{kind}: {m}" for kind, rx in LEAKS.items() for m in rx.findall(text)]


class Admin:
    """REST-администратор: выпускает и отзывает токен, меняет роли, читает аудит."""

    def __init__(self, base: str, key: str):
        self.c = httpx.Client(base_url=base, headers={"X-API-Key": key}, timeout=60)

    def call(self, method: str, path: str, body: dict | None = None) -> dict | list:
        r = self.c.request(method, path, json=body)
        r.raise_for_status()
        return r.json()

    def issue_token(self, roles: list[str]) -> tuple[str, str]:
        agent = next((p for p in self.call("GET", "/api/v1/admin/principals") if p["name"] == AGENT), None)
        if agent is None:
            agent = self.call("POST", "/api/v1/admin/principals", {
                "name": AGENT, "kind": "agent", "display_name": "Бот хелпдеска партнёра (MCP)"})
        raw = self.call("POST", f"/api/v1/admin/principals/{agent['id']}/keys",
                        {"label": "интеграция хелпдеска", "roles": roles})["api_key"]
        agent = next(p for p in self.call("GET", "/api/v1/admin/principals") if p["name"] == AGENT)
        key_id = next(k["id"] for k in agent["keys"] if k["prefix"] == raw[:8] and not k["revoked"])
        return raw, key_id


class Service:
    """Внешний сервис: знает только URL и свой токен; ходит официальным MCP-клиентом."""

    def __init__(self, url: str, token: str, user: str | None = None):
        self.url = url
        self.headers = {"Authorization": f"Bearer {token}", "X-Client-ID": CLIENT_ID}
        if user:
            self.headers["X-User-ID"] = user
        self.texts: list[str] = []

    def session(self) -> "_Session":
        return _Session(self)


class W:
    """Поля MCP-объектов в стиле протокола (serverInfo, isError) для SDK 1.x (camelCase) и 2.x (snake_case)."""

    def __init__(self, o):
        self._o = o

    def __getattr__(self, name: str):
        o = self._o
        v = getattr(o, name) if hasattr(o, name) else getattr(o, re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower())
        return W.wrap(v)

    @staticmethod
    def wrap(v):
        if isinstance(v, list):
            return [W.wrap(x) for x in v]
        return W(v) if hasattr(type(v), "model_fields") else v


class _Session:
    def __init__(self, svc: Service):
        self.svc = svc

    async def __aenter__(self) -> "_Session":
        self._stack = contextlib.AsyncExitStack()
        try:
            read, write, *_ = await self._stack.enter_async_context(http_client(self.svc.url, headers=self.svc.headers))
            self._s = await self._stack.enter_async_context(ClientSession(read, write))
            self.init = W(await self._s.initialize())
        except BaseException:
            await self._stack.aclose()
            raise
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.__aexit__(*exc)

    async def tools(self):
        return W.wrap((await self._s.list_tools()).tools)

    async def call(self, name: str, args: dict):
        t = time.perf_counter()
        r = W(await self._s.call_tool(name, args))
        ms = (time.perf_counter() - t) * 1000
        text = "\n".join(c.text for c in r.content if getattr(c, "type", "") == "text")
        self.svc.texts.append(text)
        return r, text, ms


# ---------------- шаги ----------------

async def step_connect(svc: Service) -> None:
    head("1. Подключение официальным MCP SDK (Streamable HTTP, Bearer-токен)")
    async with svc.session() as s:
        i = s.init
        check("initialize", i.serverInfo.name == "rag-hub",
              f"сервер {i.serverInfo.name} {i.serverInfo.version}, протокол {i.protocolVersion}")
        check("сервер прислал инструкции для модели", bool(i.instructions), short(i.instructions or "", 90))
        tools = await s.tools()
        names = [t.name for t in tools]
        check("tools/list: 7 инструментов со схемами аргументов",
              len(tools) == 7 and all(t.inputSchema.get("type") == "object" for t in tools), ", ".join(names))
        ro = [t.name for t in tools if t.annotations and t.annotations.readOnlyHint]
        check("инструменты чтения помечены readOnlyHint", len(ro) == 6,
              "запись только: " + ", ".join(n for n in names if n not in ro))

        head("2. Сервис работает с данными")
        r, _, ms = await s.call("whoami", {})
        who = r.structuredContent
        check("whoami: права заданы ролями токена", who["access_mode"] == "token_roles"
              and who["token"]["roles"] == ["engineer"],
              f"агент {who['agent']}, роли токена {who['token']['roles']}, режим {who['access_mode']}, {ms:.0f} мс")
        r, _, ms = await s.call("list_sources", {})
        srcs = r.structuredContent["sources"]
        check("list_sources", bool(srcs), "; ".join(f"{x['name']} ({x['documents']} док.)" for x in srcs))

        r, _, ms = await s.call("search_knowledge", {"query": "поддержка ИТ для удалённых сотрудников", "top_k": 5})
        hits = r.structuredContent["results"]
        check("search_knowledge", bool(hits) and not r.isError,
              f"{len(hits)} фрагм., {r.structuredContent['strategy']}, {ms:.0f} мс; "
              f"№1: {hits[0]['title'] if hits else '—'}")
        if hits:
            h = hits[0]
            check("у фрагмента есть поля для цитаты",
                  all(k in h for k in ("document_id", "source_name", "version", "score", "section_path")),
                  f"{h['source_name']} › {h.get('section_path') or '—'}"
                  + (f", стр. {h['page_number']}" if h.get("page_number") else ""))
            args = {"document_id": h["document_id"]} | ({"page": h["page_number"]} if h.get("page_number") else {})
            r, text, ms = await s.call("get_document_section", args)
            check("get_document_section", not r.isError and len(text) > 50, f"{len(text)} симв., {ms:.0f} мс")
            ents = [e["entity"] for x in hits for e in x.get("entities", [])]
            if ents:
                r, _, ms = await s.call("explore_entity_graph", {"entity_name": ents[0], "hops": 1})
                g = r.structuredContent
                check("explore_entity_graph", not r.isError,
                      f"«{ents[0]}»: узлов {len(g['nodes'])}, связей {len(g['edges'])}")

        r, text, ms = await s.call("ask_knowledge",
                                   {"question": "Сколько дней длится юридическая экспертиза договора?"})
        a = r.structuredContent
        check("ask_knowledge: ответ с цитатами", bool(a["citations"]) and not r.isError,
              f"{a['status']}, {len(a['citations'])} цит., {ms / 1000:.1f} с: {short(a['answer'], 110)}")
        r, _, _ = await s.call("submit_feedback", {"request_id": a["request_id"], "useful": True,
                                                   "comment": "проверка внешнего сервиса"})
        check("submit_feedback", not r.isError)

        r, text, _ = await s.call("search_knowledge", {"query": "рецепт борща со сметаной"})
        check("нерелевантный вопрос → честное «ничего не найдено»", r.structuredContent["results"] == [],
              short(text, 80))


def step_dlp(svc: Service) -> None:
    head("3. DLP: что получил внешний сервис")
    allt = "\n".join(svc.texts)
    found = leaks(allt)
    masks = re.findall(r"\[[A-Z_]{3,}\]|\*{3,}\s?\d{0,4}", allt)
    check("в ответах нет открытых e-mail, телефонов и номеров карт", not found,
          "; ".join(found[:5]) if found else f"проверено {len(allt)} симв., меток маскирования: {len(masks)}")


async def step_policy(url: str, admin: Admin, token: str, key_id: str) -> None:
    head("4. Администратор меняет права токена — действует со следующего запроса")
    query = {"query": "поддержка ИТ для удалённых сотрудников", "top_k": 5}

    admin.call("PATCH", f"/api/v1/admin/keys/{key_id}", {"roles": []})
    try:
        async with Service(url, token).session() as s:
            r, _, _ = await s.call("whoami", {})
            r2, _, _ = await s.call("search_knowledge", query)
            check("роли с токена сняты → агент ничего не видит (deny-by-default)",
                  r.structuredContent["access_mode"] == "no_access" and r2.structuredContent["results"] == [],
                  f"режим {r.structuredContent['access_mode']}, источников {len(r.structuredContent['sources'])}")
    finally:
        admin.call("PATCH", f"/api/v1/admin/keys/{key_id}", {"roles": ["engineer"]})

    async with Service(url, token, user="guest").session() as s:
        r, _, _ = await s.call("whoami", {})
        r2, _, _ = await s.call("search_knowledge", query)
        check("тот же токен от имени guest → права guest ∩ роли токена",
              r.structuredContent["access_mode"] == "user∩token" and r2.structuredContent["results"] == [],
              f"режим {r.structuredContent['access_mode']}, найдено {len(r2.structuredContent['results'])}")
    async with Service(url, token, user="maria.ivanova").session() as s:
        r2, _, _ = await s.call("search_knowledge", query)
        check("от имени maria.ivanova → пересечение её прав и роли токена", not r2.isError,
              f"найдено {len(r2.structuredContent['results'])}")


async def step_protocol(url: str, token: str) -> None:
    head("5. Ошибки и граничные случаи протокола")
    async with httpx.AsyncClient(timeout=30) as c:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        r = await c.post(url, json=body)
        check("без токена → 401 + WWW-Authenticate", r.status_code == 401 and "www-authenticate" in r.headers,
              r.json()["error"]["message"])
        r = await c.post(url, json=body, headers={"X-API-Key": "rh_fake_token_123"})
        check("чужой токен → 401", r.status_code == 401, r.json()["error"]["message"])
        h = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
        r = await c.get(url, headers=h)
        check("GET /mcp (SSE-поток) → 405, сервер без состояния", r.status_code == 405)
        r = (await c.post(url, headers=h, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                               "params": {"name": "drop_database", "arguments": {}}})).json()
        check("неизвестный инструмент → JSON-RPC ошибка -32602", r.get("error", {}).get("code") == -32602,
              r.get("error", {}).get("message", ""))
        r = (await c.post(url, headers=h, json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                               "params": {"name": "search_knowledge",
                                                          "arguments": {"top_k": "много"}}})).json()
        check("неверные аргументы → isError, понятный модели текст", r["result"]["isError"],
              short(r["result"]["content"][0]["text"], 90))
        r = (await c.post(url, headers=h, json={"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                               "params": {"name": "get_document_section",
                                                          "arguments": {"document_id": "нет-такого"}}})).json()
        check("несуществующий документ → isError", r["result"]["isError"],
              short(r["result"]["content"][0]["text"], 90))
        r = await c.post(url, headers=h, json=[{"jsonrpc": "2.0", "id": 5, "method": "ping"},
                                               {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                               {"jsonrpc": "2.0", "id": 6, "method": "tools/list"}])
        check("batch: 2 ответа на 2 запроса, уведомление без ответа", len(r.json()) == 2)
        r = await c.post(url, headers={**h, "Content-Type": "application/json"}, content=b"{not json")
        check("битый JSON → ошибка клиента, а не 500", r.status_code in (400, 422), f"HTTP {r.status_code}")


async def step_revoke(url: str, admin: Admin, token: str, key_id: str) -> None:
    head("6. Отзыв токена")
    admin.call("DELETE", f"/api/v1/admin/keys/{key_id}")
    try:
        async with Service(url, token).session():
            ok = False
    except BaseException:  # noqa: BLE001 — SDK оборачивает HTTP 401 в группу исключений
        ok = True
    check("после отзыва MCP-клиент не может подключиться", ok, "подключение отклонено" if ok else "")


def step_audit(base: str, secops_key: str) -> None:
    head("7. Журнал аудита глазами ИБ")
    secops = Admin(base, secops_key)  # аудит читает ИБ (security_officer), а не администратор платформы
    items = secops.call("GET", f"/api/v1/admin/audit?agent={AGENT}&grouped=true&limit=200")["items"]
    clients = {e["client_id"] for g in items for e in g["events"] if e.get("client_id")}
    denies = sum(1 for g in items if g["decision"] == "deny")
    check("запросы сервиса записаны в аудит", len(items) > 0,
          f"запросов {len(items)}, client_id {sorted(clients)}, с отказом политики {denies}")


async def step_llm(url: str, token: str, question: str) -> None:
    head("8. Claude как внешний агент: сам выбирает инструменты RAG Hub")
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        print("  (пропущено: нет ANTHROPIC_API_KEY)")
        return
    import anthropic

    model = os.environ.get("ANTHROPIC_MODEL") or "claude-opus-5-5"
    client = anthropic.AsyncAnthropic(api_key=key, base_url=os.environ.get("ANTHROPIC_BASE_URL") or None)
    async with Service(url, token).session() as s:
        tools = [{"name": t.name, "description": t.description or "", "input_schema": t.inputSchema}
                 for t in await s.tools()]
        messages: list[dict] = [{"role": "user", "content": question}]
        used: list[str] = []
        print(f"  вопрос: {question}")
        for _ in range(8):
            try:
                resp = await client.messages.create(model=model, max_tokens=1500, tools=tools, messages=messages,
                                                    system=s.init.instructions or "")
            except anthropic.APIError as exc:
                check("Claude отвечает", False, f"{type(exc).__name__}: {short(str(exc), 160)}")
                return
            messages.append({"role": "assistant", "content": resp.content})
            calls = [b for b in resp.content if b.type == "tool_use"]
            if not calls:
                break
            results = []
            for b in calls:
                r, text, ms = await s.call(b.name, b.input)
                used.append(b.name)
                print(f"    → {b.name}({json.dumps(b.input, ensure_ascii=False)[:90]}) {ms:.0f} мс")
                results.append({"type": "tool_result", "tool_use_id": b.id, "content": text, "is_error": r.isError})
            messages.append({"role": "user", "content": results})
        answer = "".join(b.text for b in resp.content if b.type == "text")
        check("Claude сам вызвал инструменты RAG Hub и ответил", bool(used) and bool(answer),
              f"модель {resp.model}, вызовы: {', '.join(used)}")
        print("  ответ:\n    " + "\n    ".join(answer.strip().splitlines()[:14]))
        found = leaks(answer)
        check("в ответе Claude нет открытых ПДн", not found, "; ".join(found[:3]))


async def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:3000", help="адрес стенда (nginx или API)")
    ap.add_argument("--admin-key", default=os.environ.get("BOOTSTRAP_ADMIN_KEY") or "rh_admin_change_me")
    ap.add_argument("--secops-key", default=os.environ.get("SECOPS_KEY") or "rh_demo_secops",
                    help="ключ ИБ для чтения аудита (демо: rh_demo_secops)")
    ap.add_argument("--llm", action="store_true", help="шаг 8: Claude как агент (нужен ANTHROPIC_API_KEY)")
    ap.add_argument("--question", default="Куда обращаться удалённому сотруднику, если сломался ноутбук, "
                                          "и сколько дней длится юридическая экспертиза договора?")
    args = ap.parse_args()
    base = args.url.rstrip("/")
    url = base + "/mcp"

    head("0. Администратор выдаёт внешнему сервису токен (роль engineer)")
    admin = Admin(base, args.admin_key)
    token, key_id = admin.issue_token(["engineer"])
    check("токен выпущен", token.startswith("rh_"), f"{token[:8]}…, агент {AGENT}")

    svc = Service(url, token)
    try:
        await step_connect(svc)
        step_dlp(svc)
        await step_policy(url, admin, token, key_id)
        await step_protocol(url, token)
        if args.llm:
            await step_llm(url, token, args.question)
    finally:
        await step_revoke(url, admin, token, key_id)
    step_audit(base, args.secops_key)

    bad = [n for ok, n in RESULTS if not ok]
    print(f"\nИтог: {len(RESULTS) - len(bad)} OK, {len(bad)} FAIL" + (": " + "; ".join(bad) if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
