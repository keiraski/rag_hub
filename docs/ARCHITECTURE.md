# RAG Hub — архитектура (версия 0.2, по архитектурной спецификации)

RAG Hub — self-hosted **Knowledge & Security Middleware** между корпоративными источниками и любыми ИИ-агентами.
Платформа подключает источники, версионирует документы, выполняет **Tri-Hybrid поиск** (BM25 + вектор + граф
сущностей), применяет **ACL от имени пользователя** и **DLP-маскирование на лету**, и отдаёт агенту проверенную
подборку контекста (фрагменты, цитаты, страницы, разделы, связи графа, оценки) через **REST (OpenAPI 3.1)** и **MCP**.
Генерация ответа (GigaChat) — опциональная демо-функция, основной контракт — `POST /api/v1/retrieve`.

## 1. Архитектурные инварианты

1. **Middleware, а не чат-бот.** Агент получает подборку и сам строит ответ; `/answer` — демо.
2. **Безопасность в детерминированном коде.** Политика, DLP и аудит — в ядре, одинаково для всех источников и
   агентов; никаких решений «в промпте».
3. **У агента нет собственной роли.** Агент аутентифицируется ключом (идентификация клиента, аналитика), а все
   проверки выполняются от имени пользователя (`X-User-ID` / `X-On-Behalf-Of`, в консоли — сессия).
4. **Сырое версионированное хранение + флаги + страховочный контур.** Исходный текст хранится полностью и
   маскируется только при выдаче и перед любым обращением к LLM. Владелец ставит флаги чувствительности; если
   ПДн/секрет найден в документе без флага, он всё равно маскируется, а ИБ получает 🟠/🔴.
5. **Мягкое удаление с удержанием 30 дней.** `deleted_at` мгновенно скрывает документ из поиска, графа и API;
   ночная очистка стирает его физически, аудит сохраняется.
6. **Автономность.** `docker compose up` на ноутбуке без GPU; без интернета — локальная модель эмбеддингов или
   режим `bm25_graph_fallback`.

## 2. Топология и стек

| Контейнер | Образ | Роль |
|---|---|---|
| `db` | `pgvector/pgvector:pg17` | PostgreSQL 17: каталог, версии, сырой текст, ACL, DLP, граф, аудит; `tsvector` (словарь `russian`, GIN) и pgvector (HNSW, cosine) |
| `api` | `python:3.12-slim`, UID 10001 | FastAPI: REST + MCP, политика, DLP, конвейер, Tri-Hybrid поиск, планировщик (синки по расписанию, ночная очистка), SSE-лента |
| `web` | `nginx-unprivileged` (UID 101, :8080) | React-консоль, прокси на API, SSE без буферизации |

| Слой | Технология |
|---|---|
| Разбор документов | PyMuPDF (постранично, заголовки по размеру шрифта) + pdfplumber для страниц с таблицами; python-docx; BeautifulSoup |
| Чанкинг | structure-aware: `section_path`, `page_number`, смещения; таблицы режутся по строкам с повтором шапки |
| Морфология | pymorphy3 (леммы для BM25 в SQLite-режиме и для сопоставления запроса с сущностями) |
| Полнотекст | PostgreSQL FTS: `to_tsvector('russian', section_path ‖ search_text)` + GIN, ранжирование `ts_rank_cd` (ParadeDB не используется) |
| Векторы | pgvector, столбец без фиксированной размерности, частичный HNSW-индекс на каждую модель: `((embedding::vector(N)) vector_cosine_ops) WHERE embedding_model = '…'` |
| Эмбеддинги | GigaChat Embeddings (основной) → `intfloat/multilingual-e5-small` (ONNX, CPU, ~120 МБ, офлайн после загрузки) → без векторов |
| Граф | `entities`, `entity_mentions`, `entity_edges` (provenance `document_id`), обход `WITH RECURSIVE` |
| DLP | модуль `regex` с таймаутом 0,5 с, линтер ReDoS/жадности, валидатор Луна, 5 действий |
| Секреты источников | AES-256-GCM (`cryptography`), ключ `MASTER_ENCRYPTION_KEY` |
| Сессии консоли | PBKDF2-SHA256 для паролей, HMAC-подписанный токен (12 ч) |
| Frontend | React + Vite + TypeScript |

Режим разработки и тестов: SQLite + Python-BM25 + косинус в Python + `hash`-эмбеддинги (без сети).

GigaChat: OAuth `POST https://ngw.devices.sberbank.ru:9443/api/v2/oauth` (`Basic`, `RqUID`, `scope`), токен 30 мин
кешируется; `https://gigachat.devices.sberbank.ru/api/v1/{chat/completions,embeddings}`; TLS — сертификат
НУЦ Минцифры (`make certs`).

## 3. Модель данных (`backend/app/models.py`)

```
sources ──< documents ──< document_versions (raw_content — полный текст, SHA-256)
   │           │  sensitivity_flags[], owner_id, deleted_at, purge_after, blocked
   │           └──< chunks (text — исходный, search_text — очищенный, section_path, page_number,
   │                        char_start/end, embedding, embedding_model, search_tsv)
   │                   └──< entity_mentions >── entities (issue, document_ref, abbreviation, term,
   │                                                      component, repo, tag; alias_of)
   │           entity_edges (from, to, relation, document_id — provenance для ACL)
   └ config_encrypted (AES-GCM: настройки + токен)

principals (user|agent) >──< roles (системные: platform_admin, security_officer, knowledge_owner, user;
                                     роли доступа: employee, engineer, …)
acl_rules (subject role|user, resource source|document, actions[search, read, manage_acl, manage_flags],
           effect allow|deny)
masking_rules (flag_code, is_global_safety_net, severity_if_unflagged, owner_doc_id — правило владельца)
flag_requests (ИБ → владелец документа)
audit_events (api_request со spans_ms, policy_decision, retrieval, generation, sync, ingest, auth, …)
document_usage_events (was_permitted=false → Denied Demand)   dlp_events (без значений)
security_alerts (green|orange|red, category, status)          schema_meta (версия схемы)
```

Версия схемы хранится в `schema_meta`; при несовпадении в демо-режиме БД пересоздаётся и засевается заново
(`ALLOW_SCHEMA_RESET`), иначе API не стартует и просит `make reset`.

## 4. Поток индексации

1. Коннектор (`files`, `github`, `notion`, загрузка) выдаёт `RawDocument`; синк по кнопке, при загрузке или по
   расписанию (`hourly`, `daily`, cron `m h * * *`).
2. Нормализация в Markdown (PDF — с маркерами страниц `[[page:N]]`), YAML-шапка: `title`, `labels`, `flags`,
   `owner`, `acl_allow`/`acl_deny` (импорт прав при первом появлении документа).
3. SHA-256: без изменений — пропуск; иначе новая версия (флаги и ACL наследуются). Документ в корзине синк не
   воскрешает; исчезнувший из источника — мягко удаляется.
4. Чанкинг → `search_text = DLP(text)` (гигиена индекса) → эмбеддинги по `search_text` → сущности и рёбра
   (тоже по очищенному тексту — секреты не становятся узлами).
5. Первичный DLP-скан сырого текста: срабатывание по флагу — 🟢 `dlp_event`, страховки без флага — инцидент 🟠/🔴.

## 5. Поток выдачи (`/retrieve`, `/answer`, MCP)

```mermaid
sequenceDiagram
  participant A as Агент / MCP-клиент
  participant H as RAG Hub
  participant P as Политика
  participant S as Поиск (BM25 + вектор + граф)
  participant D as DLP
  participant L as Аудит/Светофор
  A->>H: X-API-Key + X-User-ID, query
  H->>D: маскировать запрос; детектор prompt-injection → 🔴
  H->>P: изоляция admin? → 403 admin_content_isolation + 🟠
  P-->>H: список разрешённых document_id (deny-by-default, explicit deny wins, владелец, deleted_at, blocked)
  H->>S: каналы только по разрешённым документам → взвешенный RRF → rerank
  S-->>H: фрагменты + Denied Demand (закрытые релевантные документы — только в журнал)
  H->>D: DLP на лету: правила флагов ∪ правила владельца ∪ глобальная страховка
  D-->>L: dlp_events (без значений), неразмеченные данные → 🟠/🔴
  H-->>A: подборка: текст, section_path, page_number, version, score, ranks, entities, policy, spans_ms
  H->>L: api_request (spans_ms: auth, rbac, embed, bm25, vector, graph, rerank, dlp, llm), usage
```

RRF: `score = Σ w_c / (k + rank_c)`, `k = 60`, веса `bm25=1.0, vector=1.0, graph=0.6` (`RRF_WEIGHTS`);
нормировка на все запрошенные каналы, затем `0.7·RRF + 0.3·покрытие терминов + 0.05 за совпадение заголовка +
0.02 за свежесть`. Если векторов нет (сеть, ключ, модель) — `strategy = bm25_graph_fallback`, HTTP 200.

## 6. Политика доступа

| Роль | Источники, пользователи, ключи | ACL и флаги | Содержимое | DLP, аудит, Светофор |
|---|---|---|---|---|
| `platform_admin` | полное | на все документы | **запрещено по умолчанию** (только через отдельную роль чтения) | KPI без содержимого |
| `knowledge_owner` | загрузка файлов | свои документы: права, флаги, локальные regex | свои + по ACL | входящие заявки ИБ |
| `security_officer` | нет | заявки владельцам, блокировка документа | **запрещено** | полное: DLP, аудит, Светофор, Denied Demand |
| `user` и роли доступа | нет | нет | строго по `acl_rules` | нет |

Документ разрешён ⇔ (allow на источник ∨ allow на документ ∨ владелец) ∧ нет deny на источник/документ ∧ не
удалён ∧ не заблокирован. ACL на роли `platform_admin`/`security_officer` игнорируется (изоляция); если у
администратора нет другой роли с разрешениями — `403 admin_content_isolation`, запись в аудит и 🟠.
Список разрешённых документов передаётся внутрь всех трёх каналов поиска (pre-filtering), а не постфильтром.

## 7. DLP, флаги и «Светофор угроз»

Эффективные правила документа = правила его флагов ∪ правила владельца ∪ глобальная страховка
(`is_global_safety_net`). Применение: вопрос, фрагменты, заголовки, имена сущностей, документ, ответ LLM.

| Уровень | События |
|---|---|
| 🟢 | разрешённые запросы, маскирование по флагам документа, успешные синки |
| 🟠 | одиночный отказ, ПДн без флага, попытка админа прочитать содержимое, снятие флага/правила владельцем |
| 🔴 | секреты/карты/токены без флага, ≥3 отказов одного пользователя за 5 минут, prompt-injection |

Цикл: ИБ открывает инцидент → «Запросить флаг» → `flag_request` владельцу → владелец в 1 клик добавляет флаг →
инцидент `resolved`. При критичной утечке ИБ может заблокировать документ.

## 8. Граф сущностей и защита от Graph Inference Leakage

Узел виден, только если упомянут в разрешённом документе; переход по ребру — только если документ-доказательство
ребра разрешён. Обход на 1–2 шага — один запрос `WITH RECURSIVE` (PostgreSQL и SQLite). Если два открытых
документа связаны только через закрытый, переход невозможен (тест `test_graph_inference_leakage`).

## 9. Контракты

| Метод | Путь | Назначение |
|---|---|---|
| POST | `/api/v1/retrieve` (`/search` — синоним) | Tri-Hybrid подборка с цитатами, страницами, связями, policy, dlp, spans |
| POST | `/api/v1/answer` | демо-ответ GigaChat с цитатами |
| GET | `/api/v1/documents/{id}?version=&page=` | очищенный документ/страница/версия |
| POST | `/api/v1/graph/explore` | подграф сущности в пределах прав |
| GET | `/api/v1/sources`, `/api/v1/me` | доступные источники, эффективные права |
| POST | `/mcp` | MCP: `search_knowledge`, `explore_entity_graph`, `get_document_section`, `list_sources`, `ask_knowledge`, `whoami`, `submit_feedback` |
| * | `/api/v1/admin/...` | источники, каталог и корзина, флаги, ACL (матрица, правила, симулятор), пользователи и агенты, DLP, Светофор, заявки на флаги, мониторинг, Denied Demand, аудит, SSE |

## 10. Мониторинг

Встроенный дашборд + `/metrics` (Prometheus): запросы по агентам/пользователям/источникам, p50/p95 по этапам и
waterfall каждого запроса, топ документов, **мёртвые знания** (0 обращений), **пробелы знаний** (0 фрагментов или
низкий score), обратная связь, стратегии поиска; **Denied Demand** — только `security_officer`; **живая лента** —
SSE `GET /api/v1/admin/monitoring/stream` (через `fetch`, токен в заголовке, не в URL).

## 11. Ограничения версии

- Полнотекстовый канал — встроенный FTS PostgreSQL (`ts_rank_cd`), а не «честный» BM25 (ParadeDB `pg_search`
  сознательно не используется); в SQLite-режиме — Okapi BM25.
- Векторный канал ищет только по векторам той модели, которой проиндексированы фрагменты; смена профиля
  эмбеддингов требует переиндексации (до неё — fallback).
- Код PostgreSQL-специфичных частей (FTS, HNSW, `SET LOCAL hnsw.*`) проверяется при первом запуске в Docker;
  автотесты выполняются на SQLite.
