# RAG Hub — архитектурный набросок (MVP)

> Статус: черновик v0.1 для MVP хакатона. Архитектура следует референсной схеме кейса;
> ниже — как каждый блок схемы ложится на наши модули, модель данных, контракт и ключевые решения.

## 1. Контекст и границы

RAG Hub — единый слой знаний между корпоративными источниками и любыми ИИ-агентами.
Агенты не строят свой RAG: они ходят в Hub по одному контракту (REST/OpenAPI 3.1, позже MCP),
а доступ, маскирование и аудит обеспечиваются **платформой**, а не агентом.

```mermaid
flowchart TB
  subgraph SRC[Источники]
    N[Notion / Wiki]
    GH[GitHub]
    F[Файлы PDF/DOCX/MD/TXT/HTML]
  end
  subgraph HUB[RAG Hub]
    CON[Коннекторы и синхронизация<br/>токен · инкрементальность · идемпотентность]
    PIPE[Конвейер знаний<br/>нормализация → чанкинг → метаданные/ACL → маскирование#1 → эмбеддинги]
    CAT[(Каталог и метаданные<br/>PostgreSQL)]
    VEC[(Векторный индекс<br/>pgvector)]
    LEX[(Лексический индекс<br/>BM25)]
    POL[Политика доступа<br/>RBAC · deny-by-default · аудит]
    RET[Retrieval API<br/>гибридный поиск + RRF + rerank]
    GEN[RAG-ответ<br/>GigaChat · маскирование#2]
    MON[Мониторинг: аудит · метрики · дашборд]
    ADM[Admin UI: источники · роли · правила · playground]
  end
  LLM[[GigaChat API]]
  A1[Демо-чат-агент]
  A2[Внешние агенты / MCP-клиенты]

  N & GH & F --> CON --> PIPE --> CAT & VEC & LEX
  CAT & VEC & LEX --> RET
  POL --> RET
  RET --> GEN --> LLM
  RET --> A1 & A2
  GEN --> A1 & A2
  MON -.-> CON & PIPE & POL & RET & GEN
  ADM -.-> CON & POL & PIPE
```

## 2. Соответствие референсной схеме

| Блок референсной схемы | Наш компонент (MVP) | Где в коде |
|---|---|---|
| Коннекторы и синхронизация | `Connector` → `RawDocument`; Notion, GitHub, загрузка файлов; синк как фоновая задача, идемпотентность по `content_hash` | `backend/app/ingestion/connectors/` |
| Конвейер знаний | normalize → chunk (перекрытие) → маскирование (рубеж «индексация») → эмбеддинги | `backend/app/ingestion/pipeline.py` |
| Каталог знаний и метаданные | PostgreSQL: sources, documents, versions, chunks, entities | `backend/app/models.py` |
| Векторный индекс | pgvector в том же PostgreSQL (меньше движущихся частей на ноутбуке) | `backend/app/retrieval/vector.py` |
| Полнотекстовый индекс | BM25 (Okapi) по разрешённым фрагментам | `backend/app/retrieval/bm25.py` |
| Политика доступа | RBAC: роль доступа × источник → потолок классификации, deny-by-default, агент берёт права пользователя | `backend/app/policy/` |
| Retrieval API | REST `/api/v1/*`, гибрид BM25 + вектор, слияние RRF, rerank | `backend/app/api/`, `backend/app/retrieval/hybrid.py` |
| Агенты / MCP-клиенты | демо-чат, любой HTTP-агент, MCP-клиенты через `/mcp` (Streamable HTTP) | `frontend/`, `backend/app/api/mcp.py` |
| Мониторинг (сквозной) | события аудита в БД + агрегаты для дашборда + `/metrics` (Prometheus) | `backend/app/audit/` |
| Admin UI (сквозной) | мастер источников, каталог, матрица ролей, редактор/тестер regex, дашборд | `frontend/` |

## 3. Технологический выбор

| Решение | Выбор | Почему |
|---|---|---|
| API | Python 3.12, FastAPI, OpenAPI 3.1 из коробки | контракт генерируется автоматически |
| Хранилище | PostgreSQL 16 + pgvector | каталог, ACL, векторы и аудит в одной БД; транзакционно; одна команда `docker compose up` |
| Лексический поиск | BM25 в приложении (по фрагментам, прошедшим ACL-фильтр) | честный BM25; при росте — OpenSearch/ParadeDB, интерфейс не меняется |
| LLM | **GigaChat** (OAuth2 → access token на 30 мин, `chat/completions`) | токены есть у команды; провайдер за интерфейсом `LLMProvider` |
| Эмбеддинги | GigaChat `Embeddings` (1024) / локальный провайдер `hash` для офлайна и тестов | демо работает и без сети |
| Фоновые задачи | MVP: BackgroundTasks FastAPI; этап 2: Celery + Redis | меньше инфраструктуры на старте |
| Regex | модуль `regex` с таймаутом | защита от ReDoS в пользовательских правилах |
| Frontend | React + Vite | админка и демо-чат |

### Особенности GigaChat, которые учтены
- Авторизация: `POST https://ngw.devices.sberbank.ru:9443/api/v2/oauth`, заголовки `Authorization: Basic <ключ авторизации>`, `RqUID: <uuid4>`, тело `scope=GIGACHAT_API_PERS` (или `_B2B`/`_CORP`). Токен живёт 30 мин → кешируем и обновляем заранее.
- API: `https://gigachat.devices.sberbank.ru/api/v1` — `/chat/completions`, `/embeddings`, `/models`.
- TLS: сертификат НУЦ Минцифры. Либо монтируем `russian_trusted_root_ca.pem` (`GIGACHAT_CA_BUNDLE`), либо `GIGACHAT_VERIFY_SSL=false` только для демо.
- В LLM уходит **только** текст после маскирования (вопрос и фрагменты).

## 4. Модель знаний

`документ → фрагмент → сущность → права → версия`

```mermaid
erDiagram
  SOURCE ||--o{ DOCUMENT : contains
  SOURCE ||--o{ SYNC_JOB : runs
  DOCUMENT ||--o{ DOCUMENT_VERSION : has
  DOCUMENT_VERSION ||--o{ CHUNK : split_into
  CHUNK ||--o{ ENTITY : mentions
  ROLE ||--o{ GRANT : has
  SOURCE ||--o{ GRANT : "scoped by"
  PRINCIPAL }o--o{ ROLE : assigned
  PRINCIPAL ||--o{ API_KEY : owns
  MASKING_RULE ||--o{ AUDIT_EVENT : "fires in"
```

- **Source** — подключение: тип (`notion|github|files`), конфиг, секрет (токен), расписание, статус синка, классификация по умолчанию.
- **Document** — внешняя сущность (`external_id`, `url`, `title`, `classification`: `public|internal|confidential`), `current_version`.
- **DocumentVersion** — снимок контента: `content_hash` (идемпотентность и дедупликация), время, номер версии. Старые версии остаются в каталоге, индексируется текущая.
- **Chunk** — фрагмент текущей версии: уже **замаскированный** текст, позиция, заголовок раздела, эмбеддинг, модель эмбеддинга, `content_hash`.
- **Entity** — извлечённые сущности фрагмента: метки/теги источника, ключи задач, а также **типы** скрытых данных (`EMAIL`, `CARD`), без значений.
- **Права** — `Role` → `Grant(role, source|*, action, max_classification)`; `Principal` (user/agent) ↔ роли; `ApiKey` (хранится хеш).
- **MaskingRule** — имя, regex, флаги, действие, область (`index|output|both`), приоритет, исключения, включено/выключено.
- **AuditEvent** — тип, request_id, принципал, агент, пользователь, решение, правило, метрики; **без исходных значений**.

## 5. Политика доступа

Принципы: **deny by default**, минимальные привилегии, проверка **в момент запроса**, каждое решение — в аудит.

- **Действия над содержимым** (в разрезе источника): `search`, `read`, `answer`.
- **Административные действия** (глобальные): `manage_sources`, `manage_users`, `manage_policies`, `manage_masking`, `view_catalog`, `view_audit`.
- **Классификация**: grant содержит `max_classification`; документ `confidential` не виден роли с потолком `internal`.
- **Агент — не роль**: агент аутентифицируется ключом и передаёт `X-On-Behalf-Of: <user>`; эффективные права = права пользователя к содержимому (без админ-прав). Без пользователя агент не видит ничего. Веб-чат — встроенный агент `web-console` от имени вошедшего в консоль.
- **Вход в консоль**: `POST /api/v1/auth/login` (логин/пароль, PBKDF2) → подписанный HMAC токен сессии на 12 ч; меню UI строится по административным правам, сервер проверяет каждый запрос.
- Фильтр прав применяется **внутри retrieval** (до ранжирования), а не постфильтром ответа: закрытый фрагмент не попадает ни в топ, ни в LLM.

| Роль | Источники (содержимое) | Админ-действия |
|---|---|---|
| platform_admin | — (только через отдельную роль доступа) | manage_sources, manage_users, manage_policies, manage_masking, view_catalog, view_audit |
| security_officer | — (знания не меняет) | manage_masking, manage_policies, view_audit |
| knowledge_owner | — (через роль доступа) | manage_sources, view_catalog, view_audit |
| user | через роли доступа | — (чат через агента) |
| employee (роль доступа) | Wiki и загруженные файлы, `max=internal` | — |
| engineer (роль доступа) | все источники, `max=confidential` | — |
| агент | не роль: права пользователя из `X-On-Behalf-Of` | — |

## 6. Обфускация (два рубежа)

1. **Индексация.** Правила со scope `index|both` применяются к тексту, заголовкам и метаданным до чанкинга и эмбеддингов → в индексе и векторах нет исходных значений.
2. **Выдача.** Правила со scope `output|both` применяются к вопросу (до отправки в LLM), к фрагментам и цитатам, к ответу LLM — до возврата клиенту.

Действия: `mask_tail` (оставить N последних символов), `remove`, `label` (`[CARD_NUMBER]`), `hash` (HMAC-SHA256, усечённый), `template` (`***-***-*** **`).
Конфликты: правила применяются по приоритету, пересекающиеся совпадения у правила с меньшим приоритетом отбрасываются. Исключения — список regex/литералов, которые не маскируются.
Стартовый набор: СНИЛС, ИНН, телефон, e-mail (из ТЗ) + карта (проверка Луна), паспорт РФ, JWT, API-ключи (`sk-`, `ghp_`, `AKIA`…), приватные ключи PEM, IPv4, URL с токеном.
Тестер: подсветка совпадений, «до → после», предупреждения о жадных/широких выражениях; образец не сохраняется и не логируется.

## 7. Поток запроса `/api/v1/answer`

```mermaid
sequenceDiagram
  participant A as Агент
  participant H as RAG Hub API
  participant P as Policy
  participant R as Retrieval
  participant M as Masking
  participant G as GigaChat
  participant L as Audit
  A->>H: POST /answer (X-API-Key, X-On-Behalf-Of, question)
  H->>P: эффективные права (права пользователя)
  P-->>L: policy_decision allow/deny + правило
  H->>M: маскировать вопрос (output)
  H->>R: hybrid(BM25 + vector) по разрешённым источникам → RRF → rerank
  R-->>L: retrieval: doc/chunk ids, scores, стратегия
  H->>M: маскировать фрагменты (output)
  H->>G: prompt с пронумерованными источниками
  G-->>H: ответ с [n]
  H->>M: маскировать ответ (output)
  M-->>L: masking hits (правило, место, действие)
  H-->>L: generation: модель, токены, задержка, статус
  H-->>A: answer + citations(url, score) + request_id
```

Если релевантных фрагментов нет или нет прав — честный ответ «не знаю / нет доступа» (статус `no_answer` / `denied`), это тоже метрика.

## 8. Контракт для агентов (REST, OpenAPI 3.1)

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/api/v1/sources` | список доступных источников |
| POST | `/api/v1/search` | гибридный поиск: фрагменты + score + ссылки |
| GET | `/api/v1/documents/{id}` | документ (замаскированный) |
| POST | `/api/v1/answer` | RAG-ответ с цитатами |
| POST | `/api/v1/feedback` | «полезно / не полезно» по `request_id` |

Админ-контур: `/api/v1/admin/*` — источники и синк, загрузка файлов, каталог, роли/гранты/принципалы/ключи, проверка доступа, правила маскирования и тестер, аудит, метрики.
Аутентификация: `X-API-Key` (хеш в БД). Документация: `/docs`, схема — `/openapi.json`.

## 9. Мониторинг

События: `api_request`, `retrieval`, `policy_decision`, `masking`, `generation`, `feedback`, `sync`.
Дашборд: запросы по агентам / пользователям / источникам; доля отказов и причины; срабатывания правил; топ документов; вопросы без ответа; доля ответов с цитатами; задержка и токены.
Экспорт: `/metrics` для Prometheus (опционально Grafana).

## 10. Развёртывание

`docker compose up` → `db` (pgvector/pgvector:pg16), `api` (FastAPI), `web` (React, nginx).
Секреты только в `.env` (в git — `.env.example`). Демо-данные синтетические, загружаются скриптом `seed`.

## 11. План MVP (несколько часов)

1. ✅ Набросок архитектуры, каркас репозитория.
2. Ядро: модель данных, маскирование + тесты, политика + тесты, аудит.
3. Конвейер: файлы → чанкинг → эмбеддинги → гибридный поиск; GitHub и Notion.
4. GigaChat: токен, ответ с цитатами; фолбэк без LLM (экстрактивный ответ).
5. Админ-API, метрики, сид демо-данных.
6. Frontend: чат с переключением роли, тестер regex, матрица ролей, дашборд.
7. README, отчёт о безопасности, негативные тесты.

**Этап 2 (после MVP):** Celery/Redis и расписания, вебхуки, cross-encoder rerank, OpenTelemetry, Alembic-миграции, Jira/Confluence, OIDC для пользователей.

## 12. Известные ограничения MVP
- BM25 считается в процессе по разрешённым фрагментам: подходит для объёмов демо (до ~десятков тысяч фрагментов).
- Пользователь передаётся агентом в заголовке и доверяется по ключу агента (нет OIDC).
- Синк запускается вручную или кнопкой, расписание хранится, но планировщик появится на этапе 2.
