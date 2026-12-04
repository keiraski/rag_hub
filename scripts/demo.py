#!/usr/bin/env python3
"""Сквозное демо RAG Hub на запущенном стенде (make up): GitHub → индекс → семантический поиск → PDF/DOCX → MCP.

    python3 scripts/demo.py                       # или: make demo
    python3 scripts/demo.py --repo owner/name --api http://localhost:8000

Шаги (всё через публичный API, как это делал бы администратор и агент):
  1. Состояние стенда: БД, LLM, модель эмбеддингов.
  2. Администратор подключает публичный репозиторий GitHub и синхронизирует его; роли engineer выдаётся доступ.
  3. Администратор загружает синтетические PDF и DOCX (demo_data/files) в «Загруженные файлы».
  4. Администратор создаёт агента demo-agent и выдаёт его токену роль engineer.
  5. Семантический поиск: вопросы по-русски, сформулированные иначе, чем в тексте (для GitHub — вообще на другом
     языке). Для каждого вопроса — векторный канал против BM25 и итог гибридного поиска.
  6. Ответ Claude с цитатами (страница PDF, раздел DOCX).
  7. MCP: рукопожатие, список инструментов и вызов каждого инструмента токеном агента; отказы политики.

Нужен только Python 3.9+ (стандартная библиотека). Ключ администратора берётся из --admin-key, переменной
BOOTSTRAP_ADMIN_KEY или файла .env. Для приватного репозитория или при лимите GitHub API — --github-token / GITHUB_TOKEN.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "demo_data" / "files"
DEFAULT_REPO = "fastapi/full-stack-fastapi-template"
DEFAULT_PATHS = ["README.md", "backend/README.md", "frontend/README.md", "deployment", "development.md",
                 "CONTRIBUTING.md"]
AGENT = "demo-agent"
UPLOADS = "Загруженные файлы"

# Вопросы для семантического поиска: формулировки намеренно не совпадают с текстом документа по словам.
# expect — подстрока заголовка документа, который должен оказаться в топ-3 векторного канала.
QUERIES = [
    {"source": "github", "expect": "deployment",
     "q": "Как выкатить приложение на свой сервер и получить HTTPS-сертификат?"},
    {"source": "github", "expect": "backend/README",
     "q": "Как прогнать автотесты серверной части?"},
    {"source": "github", "expect": "development",
     "q": "Где поменять секретный ключ и пароль суперпользователя для локальной разработки?"},
    {"source": "uploads", "expect": "regulation-remote-work",
     "q": "Как часто разрешена удалёнка?"},
    {"source": "uploads", "expect": "regulation-remote-work",
     "q": "Платит ли работодатель за вай-фай в квартире?"},
    {"source": "uploads", "expect": "contract-approval",
     "q": "Привлекать ли безопасников, когда исполнителю передаём базу покупателей?"},
    {"source": "uploads", "expect": "contract-approval",
     "q": "Чья виза нужна на сделке в пять миллионов?"},
]

OK, FAIL, WARN = "\033[32m✔\033[0m", "\033[31m✘\033[0m", "\033[33m!\033[0m"
results: list[tuple[str, bool, str]] = []


def say(text: str = "") -> None:
    print(text, flush=True)


def head(text: str) -> None:
    say(f"\n\033[1;36m== {text}\033[0m")


def check(name: str, ok: bool, detail: str = "", soft: bool = False) -> bool:
    mark = OK if ok else (WARN if soft else FAIL)
    say(f"  {mark} {name}" + (f" — {detail}" if detail else ""))
    results.append((name, ok or soft, detail))
    return ok


# ---------------- HTTP ----------------

class Api:
    def __init__(self, base: str):
        self.base = base.rstrip("/")

    def call(self, method: str, path: str, key: str, body=None, headers: dict | None = None,
             raw: bytes | None = None, content_type: str | None = None, ok=(200, 201, 202)):
        h = {"X-API-Key": key, **(headers or {})}
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        elif content_type:
            h["Content-Type"] = content_type
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                status, text = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode()
        payload = json.loads(text) if text else None
        if status not in ok:
            raise RuntimeError(f"{method} {path} → HTTP {status}: {text[:300]}")
        return status, payload

    def get(self, path, key, **kw):
        return self.call("GET", path, key, **kw)[1]

    def post(self, path, key, body=None, **kw):
        return self.call("POST", path, key, body=body if body is not None else {}, **kw)[1]

    def upload(self, path: str, key: str, files: list[Path], flags: str = ""):
        boundary = uuid.uuid4().hex
        parts = []
        for f in files:
            mime = {".pdf": "application/pdf", ".docx": "application/vnd.openxmlformats-officedocument."
                    "wordprocessingml.document"}.get(f.suffix, "application/octet-stream")
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="{f.name}"\r\n'
                         f"Content-Type: {mime}\r\n\r\n".encode() + f.read_bytes() + b"\r\n")
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="flags"\r\n\r\n{flags}\r\n'.encode())
        parts.append(f"--{boundary}--\r\n".encode())
        return self.call("POST", path, key, raw=b"".join(parts),
                         content_type=f"multipart/form-data; boundary={boundary}")[1]


def env_value(name: str) -> str | None:
    if os.environ.get(name):
        return os.environ[name]
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith(name + "="):
                return line.split("=", 1)[1].strip().strip('"') or None
    return None


# ---------------- шаги ----------------

def step_health(api: Api) -> dict:
    head("1. Состояние стенда")
    h = api.get("/health", "-")
    say(f"  БД: {h['db']}; LLM: {h['llm']}; эмбеддинги: {h['embeddings']}")
    emb = str(h.get("embeddings") or "")
    semantic = emb.startswith("local:")
    check("модель эмбеддингов для семантического поиска", semantic,
          emb if semantic else f"{emb}: векторы не смысловые — задайте EMBEDDINGS_PROVIDER=local", soft=True)
    check("LLM для ответов", h["llm"] != "none",
          h["llm"] if h["llm"] != "none" else "ответы будут из фрагментов: задайте ANTHROPIC_API_KEY", soft=True)
    return h


def wait_sync(api: Api, admin: str, source_id: str, timeout: int = 900) -> dict:
    started = time.time()
    while time.time() - started < timeout:
        s = next(x for x in api.get("/api/v1/admin/sources", admin) if x["id"] == source_id)
        job = s.get("last_job") or {}
        if job.get("status") in ("done", "failed") and s["status"] != "syncing":
            return s
        say(f"    … синхронизация {int((job.get('progress') or 0) * 100)}%")
        time.sleep(3)
    raise RuntimeError("синхронизация не закончилась за отведённое время")


def step_github(api: Api, admin: str, repo: str, token: str | None) -> str:
    head(f"2. Подключение GitHub: {repo}")
    name = f"GitHub: {repo}"
    config = {"repo": repo, "paths": DEFAULT_PATHS if repo == DEFAULT_REPO else ["README.md", "docs/"],
              "extensions": [".md"], "max_files": 25}
    chk = api.post("/api/v1/admin/sources/check", admin, {"type": "github", "config": config, "secret": token})
    check("проверка соединения с GitHub", chk["ok"], chk["detail"])
    if not chk["ok"]:
        raise RuntimeError("репозиторий недоступен — проверьте имя или передайте --github-token")
    existing = next((s for s in api.get("/api/v1/admin/sources", admin) if s["name"] == name), None)
    if existing:
        sid = existing["id"]
        api.post(f"/api/v1/admin/sources/{sid}/sync", admin)
        say("  источник уже был подключён — запущена повторная синхронизация")
    else:
        sid = api.post("/api/v1/admin/sources", admin, {"name": name, "type": "github", "config": config,
                                                        "secret": token, "schedule": "daily", "sync_now": True})["id"]
    s = wait_sync(api, admin, sid)
    stats = (s.get("last_job") or {}).get("stats") or {}
    check("синхронизация GitHub", s["last_job"]["status"] == "done" and s["documents"] > 0,
          f"документов {s['documents']}, фрагментов {s['chunks']}, статистика {stats}"
          + (f", ошибка: {s['last_error']}" if s.get("last_error") else ""))
    api.call("PUT", "/api/v1/admin/acl/cell", admin,
             body={"subject_type": "role", "subject": "engineer", "source_id": sid, "effect": "allow"})
    check("доступ к источнику выдан роли engineer (deny-by-default для остальных)", True)
    return sid


def step_uploads(api: Api, admin: str) -> str:
    head("3. Загрузка PDF и DOCX")
    src = next(s for s in api.get("/api/v1/admin/sources", admin) if s["name"] == UPLOADS)
    files = [FILES / "regulation-remote-work.pdf", FILES / "contract-approval.docx"]
    for r in api.upload(f"/api/v1/admin/sources/{src['id']}/upload", admin, files):
        check(f"{r['file']}", r["status"] in ("created", "updated", "unchanged"),
              r["status"] + (f": {r['error']}" if r.get("error") else ""))
    docs = api.get(f"/api/v1/admin/documents?source_id={src['id']}", admin)["items"]
    for d in docs:
        if any(f.stem in d["title"] for f in files):
            say(f"    {d['title']}: версия {d.get('version')}, фрагментов {d.get('chunks')}, статус {d.get('status')}")
    return src["id"]


def step_agent(api: Api, admin: str) -> str:
    head("4. Агент с ролью на токене")
    principals = api.get("/api/v1/admin/principals", admin)
    agent = next((p for p in principals if p["name"] == AGENT), None)
    if agent is None:
        r = api.post("/api/v1/admin/principals", admin, {
            "name": AGENT, "kind": "agent", "display_name": "Демо-агент (MCP)", "issue_key": True,
            "key_label": "демо", "key_roles": ["engineer"]})
        key = r["api_key"]
    else:
        key = api.post(f"/api/v1/admin/principals/{agent['id']}/keys", admin,
                       {"label": "демо", "roles": ["engineer"]})["api_key"]
    check("токен агента выпущен, роль engineer назначена администратором", key.startswith("rh_"), f"{key[:8]}…")
    return key


def top(results_: list[dict], n: int = 3) -> list[dict]:
    return results_[:n]


def fmt_hit(h: dict | None) -> str:
    if not h:
        return "ничего не найдено"
    where = h.get("section_path") or ""
    if h.get("page_number"):
        where += f", стр. {h['page_number']}"
    sim = f", косинус {h['vector_similarity']:.2f}" if h.get("vector_similarity") is not None else ""
    return f"{h['title']} › {where}{sim}"


def step_semantic(api: Api, key: str, sources: dict[str, str], semantic_model: bool) -> None:
    head("5. Семантический поиск: вектор против BM25")
    agent_h = {}
    vector_ok = only_meaning = 0
    for item in QUERIES:
        sid = sources.get(item["source"])
        if not sid:
            continue
        body = {"query": item["q"], "top_k": 5, "source_ids": [sid]}
        vec = api.post("/api/v1/retrieve", key, {**body, "strategy": "vector"}, headers=agent_h)
        bm = api.post("/api/v1/retrieve", key, {**body, "strategy": "bm25"}, headers=agent_h)
        hyb = api.post("/api/v1/retrieve", key, body, headers=agent_h)
        found = any(item["expect"] in h["title"] for h in top(vec["results"]))
        bm_found = any(item["expect"] in h["title"] for h in top(bm["results"]))
        vector_ok += found
        only_meaning += found and not bm_found
        say(f"\n  «{item['q']}»")
        say(f"    вектор : {fmt_hit(vec['results'][0] if vec['results'] else None)}")
        say(f"    BM25   : {fmt_hit(bm['results'][0] if bm['results'] else None)}")
        say(f"    гибрид : {fmt_hit(hyb['results'][0] if hyb['results'] else None)}  [{hyb['strategy']}]")
        check(f"вектор: «{item['expect']}» в топ-3", found,
              ("BM25 тоже нашёл" if bm_found else "BM25 не нашёл — совпадение только по смыслу") if found
              else "перефразировка не распознана" + ("" if semantic_model else " (hash-эмбеддинги)"), soft=True)
    say(f"\n  Итог: векторный канал нашёл нужный документ в {vector_ok} из {len(QUERIES)} вопросов, из них "
        f"{only_meaning} — там, где BM25 по словам не нашёл.")
    if not semantic_model:
        say(f"  {WARN} hash-эмбеддинги не понимают смысл: запустите стенд с EMBEDDINGS_PROVIDER=local.")
    check("семантический поиск находит документы без совпадения слов", only_meaning > 0,
          f"{only_meaning} из {len(QUERIES)}", soft=not semantic_model)


def step_answer(api: Api, key: str, uploads: str) -> None:
    head("6. Ответ Claude с цитатами")
    r = api.post("/api/v1/answer", key, {"question": "Какие компенсации положены при дистанционной работе?",
                                         "source_ids": [uploads]})
    say(f"  модель: {r['model']}; статус: {r['status']}")
    say("  " + r["answer"].replace("\n", "\n  ")[:1200])
    for c in r["citations"]:
        say(f"    [{c['n']}] {c['title']} › {c.get('section_path') or ''}"
            + (f", стр. {c['page_number']}" if c.get("page_number") else ""))
    check("ответ с цитатами", bool(r["citations"]), f"{len(r['citations'])} цитат")


# ---------------- MCP ----------------

class Mcp:
    def __init__(self, api: Api, key: str, user: str | None = None):
        self.api, self.key, self.mid = api, key, 0
        self.headers = {"Accept": "application/json, text/event-stream", "X-Client-ID": "demo-mcp"}
        if user:
            self.headers["X-User-ID"] = user

    def rpc(self, method: str, params: dict | None = None) -> dict:
        self.mid += 1
        msg = {"jsonrpc": "2.0", "id": self.mid, "method": method, "params": params or {}}
        return self.api.call("POST", "/mcp", self.key, body=msg, headers=self.headers, ok=(200, 401, 403))[1]

    def tool(self, name: str, args: dict) -> dict:
        return self.rpc("tools/call", {"name": name, "arguments": args})["result"]


def step_mcp(api: Api, key: str, base: str, github: str | None, uploads: str, semantic: bool) -> None:
    head("7. Подключение агента по MCP")
    m = Mcp(api, key)
    init = m.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "rag-hub-demo", "version": "1"}})["result"]
    check("initialize", init["serverInfo"]["name"] == "rag-hub", f"протокол {init['protocolVersion']}")
    tools = [t["name"] for t in m.rpc("tools/list")["result"]["tools"]]
    check("tools/list", len(tools) == 7, ", ".join(tools))

    who = m.tool("whoami", {})["structuredContent"]
    check("whoami", who["access_mode"] == "token_roles",
          f"агент {who['agent']}, роли токена {who['token']['roles']}, режим {who['access_mode']}")
    srcs = m.tool("list_sources", {})["structuredContent"]["sources"]
    check("list_sources", bool(srcs), "; ".join(f"{s['name']} ({s['documents']} док.)" for s in srcs))

    if github:
        s = m.tool("search_knowledge", {"query": "Как развернуть проект на сервере с докером?", "source_ids": [github],
                                        "top_k": 3})
        hits = s["structuredContent"]["results"]
        check("search_knowledge (GitHub, вопрос по-русски)", bool(hits), fmt_hit(hits[0] if hits else None),
              soft=not semantic)
        ents = [e["entity"] for h in hits for e in h.get("entities", [])]
        if ents:
            g = m.tool("explore_entity_graph", {"entity_name": ents[0], "hops": 1})["structuredContent"]
            check("explore_entity_graph", not g.get("error"), f"«{ents[0]}»: узлов {len(g['nodes'])}, "
                                                              f"связей {len(g['edges'])}")
    a = m.tool("ask_knowledge", {"question": "Сколько дней длится юридическая экспертиза договора?",
                                 "source_ids": [uploads]})["structuredContent"]
    check("ask_knowledge (DOCX)", bool(a["citations"]), a["answer"].replace("\n", " ")[:160])
    pdf_hit = m.tool("search_knowledge", {"query": "поддержка ИТ для удалённых сотрудников", "source_ids": [uploads],
                                          "top_k": 3})["structuredContent"]["results"]
    pdf = next((h for h in pdf_hit if "regulation" in h["title"]), None)
    if pdf:
        page = m.tool("get_document_section", {"document_id": pdf["document_id"], "page": 2})
        text = page["content"][0]["text"]
        masked = "helpdesk-demo@example.com" not in text and "900 000" not in text
        check("get_document_section (PDF, стр. 2): e-mail и телефон замаскированы", masked,
              "фрагмент: " + text[text.find("Поддержка"):text.find("Поддержка") + 90].replace("\n", " "))
    fb = m.tool("submit_feedback", {"request_id": a["request_id"], "useful": True, "comment": "демо"})
    check("submit_feedback", not fb["isError"])

    head("7б. Политика работает и через MCP")
    guest = Mcp(api, key, user="guest").tool("search_knowledge", {"query": "компенсации дистанционной работы"})
    check("тот же токен + X-User-ID: guest → пусто (права пользователя ∩ роли токена)",
          guest["structuredContent"]["results"] == [], guest["structuredContent"]["policy"]["reason"])
    if github:
        support = Mcp(api, "rh_demo_support").tool("search_knowledge", {"query": "deployment docker",
                                                                        "source_ids": [github]})
        check("support-bot (роль employee) не видит GitHub-источник", support["structuredContent"]["results"] == [],
              support["structuredContent"]["policy"]["reason"])

    head("Подключить своего MCP-клиента")
    say(f"  claude mcp add --transport http rag-hub {base}/mcp --header \"X-API-Key: {key}\"")
    say("  или в .mcp.json / Claude Desktop:")
    say("  " + json.dumps({"mcpServers": {"rag-hub": {"type": "http", "url": f"{base}/mcp",
                                                       "headers": {"X-API-Key": key}}}}, ensure_ascii=False))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", default=os.environ.get("RAG_HUB_API", "http://localhost:8000"))
    ap.add_argument("--admin-key", default=None)
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--github-token", default=None)
    ap.add_argument("--skip-github", action="store_true", help="без GitHub (нет сети): только PDF/DOCX и MCP")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    admin = args.admin_key or env_value("BOOTSTRAP_ADMIN_KEY") or "rh_admin_change_me"
    token = args.github_token or env_value("GITHUB_TOKEN")
    api = Api(args.api)
    try:
        health = step_health(api)
        github = None if args.skip_github else step_github(api, admin, args.repo, token)
        uploads = step_uploads(api, admin)
        key = step_agent(api, admin)
        semantic = str(health.get("embeddings") or "").startswith("local:")
        step_semantic(api, key, {"github": github, "uploads": uploads}, semantic)
        step_answer(api, key, uploads)
        step_mcp(api, key, args.api.rstrip("/"), github, uploads, semantic)
    except (RuntimeError, urllib.error.URLError, KeyError, StopIteration) as exc:
        say(f"\n{FAIL} демо остановлено: {exc!r}")
        return 1
    failed = [r for r in results if not r[1]]
    head("Итог")
    say(f"  проверок: {len(results)}, не прошло: {len(failed)}")
    for name, _, detail in failed:
        say(f"  {FAIL} {name}: {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
