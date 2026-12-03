# RAG Hub — защищённый слой знаний для ИИ-агентов

Кейс 1 хакатона 03.12.2026. Self-hosted **Knowledge & Security Middleware** между источниками знаний
(Wiki/Notion, GitHub, файлы) и любыми ИИ-агентами: Tri-Hybrid поиск (BM25 + вектор + граф сущностей), ACL от
имени пользователя (deny-by-default, explicit deny wins, изоляция администратора), DLP-маскирование на лету с
флагами чувствительности, «Светофор угроз» ИБ, мягкое удаление с 30-дневным удержанием и мониторинг.
Контракты — REST (OpenAPI 3.1) и MCP. LLM и эмбеддинги — **GigaChat**, офлайн — `multilingual-e5-small`.

- Архитектура, модель данных, потоки, политика, DLP, граф: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Отчёт о безопасности (модель угроз, роли, DLP-правила, негативные тесты, ограничения): [docs/SECURITY.md](docs/SECURITY.md)
- Демо-данные (синтетические): [demo_data/](demo_data/README.md)

## Быстрый старт на Linux (Docker Engine + compose v2)

```bash
git clone https://github.com/keiraski/rag_hub.git && cd rag_hub
make setup      # .env со случайными секретами, ключ GigaChat (или офлайн-профиль), сертификат, сборка и запуск
```

Или вручную: `cp .env.example .env`, заполнить, `make up`. Команды: `make help` (`logs`, `down`, `reset` —
пересоздать БД с демо-данными, `test`, `dev`). Контейнеры: `db` (PostgreSQL 17 + pgvector), `api` (UID 10001),
`web` (nginx без root).

- **Консоль: http://localhost:3000** — экран входа, демо-учётки кликабельны
- API и Swagger: http://localhost:8000/docs · OpenAPI: http://localhost:8000/openapi.json · MCP: `POST /mcp` · Prometheus: `/metrics`

Профили эмбеддингов (`EMBEDDINGS_PROVIDER`): `gigachat` (основной, при сбое — локальная модель), `local`
(`intfloat/multilingual-e5-small` на CPU, ~120 МБ, скачивается один раз в том `models`, дальше офлайн), `hash` —
только тесты. Если векторы недоступны, поиск работает в режиме `bm25_graph_fallback` без ошибки.
LLM для `/answer` (`LLM_PROVIDER`): `gigachat` или `anthropic` (Claude, по умолчанию `claude-opus-5-5`, ключ
`ANTHROPIC_API_KEY` из console.anthropic.com); без LLM ответ строится экстрактивно. При сбое LLM (ключ, сеть, TLS)
ответ тоже строится из фрагментов со статусом `llm_error`, а не ошибкой 500. После правки `.env`:
`docker compose up -d --force-recreate api`.

> Обновление со старой версии: схема БД изменилась. В демо-режиме (`SEED_DEMO=true`) API пересоздаст БД сам;
> иначе — `make reset`.

## Роли и вход (демо-учётки — только для локального демо)

| Логин | Пароль | Роль | Что видит |
|---|---|---|---|
| admin | `admin123` (`BOOTSTRAP_ADMIN_PASSWORD`) | Администратор платформы | источники, каталог (без текста), пользователи и агенты, ACL и флаги, KPI. Содержимое — **403 `admin_content_isolation`**, пока не назначена отдельная роль чтения |
| secops | `demo123` | ИБ-специалист | Центр ИБ (Светофор 🟢🟠🔴, инциденты, заявки на флаги, блокировка, Denied Demand), DLP-правила, мониторинг, аудит, живая лента; знания не читает |
| owner | `demo123` | Владелец знаний | загрузка файлов с флагами, свои документы: права, флаги, локальные regex, корзина, заявки ИБ в 1 клик |
| ivan.petrov | `demo123` | Пользователь + `employee` | чат: Wiki и загруженные файлы |
| maria.ivanova | `demo123` | Пользователь + `engineer` | чат: все источники, кроме явно запрещённого документа |
| guest | `demo123` | Пользователь без прав | чат с отказом (deny-by-default) |

**Агент — не роль.** У `assistant-bot` (ключ `rh_demo_assistant`) нет своих прав: он передаёт `X-User-ID`
(или `X-On-Behalf-Of`) и получает ровно права пользователя; без пользователя не видит ничего. Веб-чат — встроенный
агент `web-console` от имени вошедшего.

## Веб-консоль

| Раздел | Что показывает |
|---|---|
| Чат-ассистент | ответ с цитатами (раздел, страница, версия) или «Поиск»: каналы BM25/вектор/граф с рангами, связи графа, стратегия, решение политики |
| Источники | мастер подключения (токен шифруется AES-256-GCM), прогресс синка, расписание, загрузка файлов с флагами |
| Каталог знаний | документы «Все / Мои / 🗑 Корзина», флаги, владелец, обращения за 30 дней; карточка: версии, ACL документа, флаги, локальные regex, инциденты и заявки ИБ, сущности и граф, удаление/восстановление, блокировка |
| Пользователи и доступ | матрица «роль/пользователь × источник» с выбором «разрешить / запретить / —», системные роли, пользователи, агенты и ключи, симулятор доступа по документам с причиной и правилом |
| Центр ИБ | Светофор угроз за сутки/7/30 дней, инциденты с действиями, заявки владельцам, Denied Demand, живая лента (SSE) |
| DLP-правила | правила с флагом, страховкой и уровнем угрозы, regex-редактор, тестер «до → после», статистика (по флагу / без флага) |
| Мониторинг | p50/p95 по этапам, топ документов, мёртвые знания, пробелы, разрезы по агентам/пользователям/источникам, отказы, DLP |
| Журнал аудита | события с фильтрами, waterfall этапов каждого запроса |

## Контракт для агентов

```bash
# Tri-Hybrid подборка: фрагменты, цитаты, раздел, страница, версия, связи графа, политика, DLP, тайминги
curl -s localhost:8000/api/v1/retrieve -H 'X-API-Key: rh_demo_assistant' -H 'X-User-ID: maria.ivanova' \
  -H 'Content-Type: application/json' -d '{"query":"архитектура платёжного сервиса","top_k":5}'

# Граф сущностей в пределах прав пользователя
curl -s localhost:8000/api/v1/graph/explore -H 'X-API-Key: rh_demo_assistant' -H 'X-User-ID: maria.ivanova' \
  -H 'Content-Type: application/json' -d '{"entity":"ADR-001","hops":2}'

# Демо-ответ GigaChat с цитатами
curl -s localhost:8000/api/v1/answer -H 'X-API-Key: rh_demo_assistant' -H 'X-User-ID: ivan.petrov' \
  -H 'Content-Type: application/json' -d '{"question":"За сколько дней подавать заявку на отпуск?"}'
```

| Метод | Путь | Назначение |
|---|---|---|
| POST | `/api/v1/retrieve` (`/search` — синоним) | подборка: `results[]` (text, section_path, page_number, version, score, ranks, channels, entities, flags), `policy`, `dlp`, `strategy`, `spans_ms` |
| POST | `/api/v1/answer` | ответ с цитатами |
| GET | `/api/v1/documents/{id}?version=&page=` | очищенный документ, версия или страница PDF |
| POST | `/api/v1/graph/explore` | подграф сущности (provenance ACL) |
| GET | `/api/v1/sources`, `/api/v1/me` | доступные источники, эффективные права |
| POST | `/api/v1/feedback` | «полезно / не полезно» |
| * | `/api/v1/admin/...` | источники, каталог и корзина, флаги, ACL, пользователи и агенты, DLP, Светофор, заявки на флаги, мониторинг, Denied Demand, аудит, SSE |

## MCP-сервер

`POST http://<host>:8000/mcp` (Streamable HTTP, JSON). Аутентификация: `X-API-Key` или `Authorization: Bearer`,
пользователь — `X-User-ID`. Инструменты: `search_knowledge`, `explore_entity_graph`, `get_document_section`,
`list_sources`, `ask_knowledge`, `whoami`, `submit_feedback`. Политика, DLP и аудит — те же, что у REST.

```bash
claude mcp add --transport http rag-hub http://localhost:8000/mcp \
  --header "X-API-Key: rh_demo_assistant" --header "X-User-ID: ivan.petrov"
```

Клиенты без HTTP-транспорта (Claude Desktop, Cursor) — через `npx -y mcp-remote http://localhost:8000/mcp
--header X-API-Key:rh_demo_assistant --header X-User-ID:maria.ivanova`.

## Разработка без Docker (SQLite)

```bash
make dev        # API на SQLite (:8000) + Vite (:5173); эмбеддинги hash, без сети
make test       # pytest: 57 тестов
```

Локальная модель e5 в режиме разработки: `pip install -r backend/requirements-e5.txt` (нужен Python ≤ 3.13 для
onnxruntime) и `EMBEDDINGS_PROVIDER=local`.

## Что проверяют тесты (`backend/tests`, 57)

- политика: deny-by-default, allow на источник/документ, **explicit deny wins**, владелец, изоляция администратора,
  агент = права пользователя;
- поиск: контракт `/retrieve` (каналы, ранги, разделы, тайминги), страницы PDF, повтор шапки таблицы, граф без
  утечки через закрытый документ, `bm25_graph_fallback`;
- DLP и ИБ: маскирование на лету (вкл. новые правила без переиндексации), сырой текст хранится, но не утекает ни в
  индекс, ни в журналы; Светофор (🔴 за неразмеченный секрет, 🟢 по флагу), цикл заявки на флаг, ослабление флага,
  серия отказов, prompt-injection, блокировка документа, Denied Demand только для ИБ, SSE;
- жизненный цикл: версии, наследование флагов, мягкое удаление, восстановление, очистка с сохранением аудита;
- платформа: вход и сессии, управление пользователями, шифрование конфигурации источников, MCP (протокол и права).

## Статус

- [x] PostgreSQL 17 + pgvector: FTS (`russian`, GIN), HNSW на модель эмбеддингов; SQLite для разработки
- [x] Сырое версионированное хранение, DLP на лету, флаги чувствительности, страховочный контур
- [x] ACL по спецификации: роль/пользователь × источник/документ, allow/deny, владелец, изоляция администратора
- [x] Светофор угроз 🟢🟠🔴, заявки на флаги, блокировка документа
- [x] Граф сущностей с provenance ACL, Tri-Hybrid поиск (BM25 + вектор + граф → RRF)
- [x] Мягкое удаление, корзина, восстановление, ночная очистка через 30 дней
- [x] Чанкинг: страницы PDF, путь по разделам, шапка таблицы в каждом фрагменте
- [x] Эмбеддинги: GigaChat → multilingual-e5-small → bm25_graph_fallback
- [x] AES-256-GCM для токенов источников, контейнеры без root
- [x] Мониторинг: p50/p95 по этапам, мёртвые знания, Denied Demand (только ИБ), живая лента
- [x] MCP-сервер, вход в консоль, управление пользователями и агентами
