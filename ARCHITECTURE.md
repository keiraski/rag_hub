# Архитектурная спецификация: RAG Hub — защищённый слой знаний для ИИ-агентов

---

## 1. Философия, Концепция и Границы Системы

### 1.1. Суть проекта
В компаниях знания разбросаны по разным системам (документы в облаке, репозитории кода, локальные файлы), и каждая команда строит собственный RAG-конвейер со своими правилами парсинга, доступа и защиты данных. Это приводит к дублированию индексов, рассинхронизации версий, утечкам конфиденциальных данных и отсутствию аудита.

**RAG Hub** — это self-hosted платформа класса **Knowledge & Security Middleware**, которая выступает единым стандартизированным слоем знаний между корпоративными источниками и любыми внешними ИИ-агентами.

### 1.2. Ключевые архитектурные инварианты
1. **Middleware, а не чат-бот:** RAG Hub не подменяет собой клиентского ИИ-агента. Главная задача платформы — подключить источники, индексировать версии, выполнить гибридный поиск, применить ролевые политики доступа, скрыть чувствительные данные и вернуть внешнему агенту **верифицированную безопасную подборку контекста** (фрагменты, цитаты, номера страниц, ссылки, графовые связи, оценки релевантности) через **REST API (OpenAPI 3.1)** и **MCP (Model Context Protocol)**. Для совместимости с контрактом и демо-проверки предусмотрен тонкий опциональный эндпоинт `POST /v1/answer` (сборка ответа по подборке + Extractive Fallback).
2. **Безопасность в детерминированном коде (Zero-Trust Platform Layer):** ролевая модель (`deny-by-default`), regex-обфускация (DLP) и аудит реализованы на уровне ядра платформы в Go и применяются одинаково ко всем источникам и агентам — никаких решений по доступу или маскированию «в промпте LLM».
3. **Наследование прав пользователем и изоляция контура агента:** у агента нет собственной роли доступа к данным. Агент аутентифицируется по своему `X-API-Key` (для идентификации клиента, квот и аналитики по агентам), а все проверки доступа выполняются строго от имени конечного пользователя (`X-User-ID` / JWT). При этом контур `X-API-Key` **физически запрещает** любые административные операции независимо от роли пользователя.
4. **Сырое версионированное хранение + динамические флаги + маскирование перед выдачей:**
   * Исходный контент версионированно хранится в защищённом слое БД **без предварительного затирания** (сырое хранение).
   * При загрузке владелец документа проставляет **флаги чувствительности** (их можно добавлять и менять в любой момент без переиндексации).
   * Regex-маскирование применяется **на лету перед выдачей контекста агенту и перед любым обращением к LLM**; исходные значения никогда не попадают в логи и аудит.
   * Параллельно действует **глобальный страховочный контур ИБ**: если в документе *без выставленного флага* обнаружены ПДн или секреты, они всё равно маскируются до выдачи, а в отчёт ИБ («Светофор угроз») уходит оранжевое или красное событие с возможностью запросить у владельца добавление флага.
5. **Мягкое удаление с 30-дневным удержанием (Soft Delete + Retention):** при удалении файла немедленно проставляется `deleted_at` — документ в ту же секунду исчезает из поиска, графа и API. Физическое каскадное удаление выполняется ночным планировщиком через 30 дней с сохранением обезличенной истории аудита.
6. **Автономность и лёгкий деплой:** вся система разворачивается одной командой `docker compose up --build` на обычном ноутбуке без GPU, работает без тяжёлых JVM-сервисов и Grafana, и умеет мягко деградировать при отсутствии интернета.

---

## 2. Технологический стек и топология развёртывания

### 2.1. Базовый стек

| Слой | Технология | Обоснование и роль в системе |
| :--- | :--- | :--- |
| **Ядро платформы (`rag-hub`)** | **Go 1.23+** (`CGO_ENABLED=0`, Clean Architecture) | API Gateway (OpenAPI 3.1), MCP Server (Streamable HTTP / SSE), Policy Engine (RBAC), DLP Engine на встроенном **RE2** (гарантированное линейное время $O(n)$, защита от ReDoS), коннекторы, планировщик синхронизации и ретеншена, Flight Recorder / аудит, раздача статики Admin UI (Single-Port `:8080`). |
| **Воркер парсинга и NLP (`ingestion-worker`)** | **Python 3.12 + FastAPI** (внутренняя сеть `:8081`) | Быстрый разбор цифровых PDF, DOCX, MD, TXT и HTML (`PyMuPDF` + точечный `pdfplumber` для страниц с таблицами + `python-docx` + `markdownify` / `BeautifulSoup`), сохранение таблиц и гиперссылок, чанкинг с перекрытием, русская морфология (`pymorphy3`), детерминированное извлечение сущностей и аббревиатур (`abbr_align`), генерация эмбеддингов. |
| **Единое хранилище, поиск и граф (`postgres`)** | **PostgreSQL 17 (`paradedb/paradedb`)** | Один контейнер БД: каталог знаний, версионирование, сырое хранилище, RBAC, DLP-правила, аудит, векторный поиск (`pgvector` HNSW), полнотекстовый BM25 с русским стеммингом (`pg_search`), лёгкий граф сущностей (`WITH RECURSIVE`). Обеспечивает атомарный RBAC pre-filtering и транзакционное удаление. |
| **Эмбеддинги (Гибридный профиль)** | **GigaChat Embeddings API** + **OpenAI-compat (Ollama/vLLM)** + **`multilingual-e5-small` CPU** | Управляется переменной `EMBEDDING_PROVIDER=gigachat\|openai_compat\|local`. GigaChat API (с корневым сертификатом Минцифры РФ) не нагружает CPU ноутбука; локальная CPU-модель (~150 МБ) или локальная Ollama позволяют работать полностью оффлайн. При недоступности векторов срабатывает **BM25 + Entity Graph Fallback**. |
| **Опциональный LLM-контур** | **GigaChat API** или **OpenAI-совместимый API (OpenAI / Cloud.ru / Ollama / vLLM)** | Единый интерфейс `LLMProvider` с двумя адаптерами (`gigachat` и `openai_compat`). Используется для **ИБ-Copilot** (сводка светофора угроз, генератор RE2-регулярок, анализ пробелов знаний в режиме read-only), опционального `POST /v1/answer` и Playground. Без LLM срабатывает **Extractive Fallback**. |
| **Фронтенд (Admin UI + Playground)** | **Bun + Vite + React + TypeScript + Tailwind + shadcn/ui** | Мгновенная сборка через Bun (`bun run build`), статика вшивается в Go-образ через `//go:embed` (Single-Port, без CORS и лишнего контейнера). Редактор regex — **CodeMirror 6**, граф связей — **React Flow**, графики — **Recharts**. |
| **Наблюдаемость и безопасность контейнеров** | **Встроенный дашборд + `/metrics` (Prometheus) + `log/slog`** | Без отдельной Grafana. JSON-логи со сквозным `trace_id` и авто-маскированием секретов. Все контейнеры работают от непривилегированного пользователя (`appuser`, UID `10001`). |

### 2.2. Топология `docker-compose.yml` (3 контейнера)
1. **`postgres`** (`paradedb/paradedb:latest`) — единая СУБД с постоянным томом `pgdata` и healthcheck.
2. **`rag-hub`** (multi-stage Dockerfile: `oven/bun` сборка UI $\to$ `golang` сборка бинарника $\to$ `alpine` non-root, порт `:8080`) — единая точка входа для браузера, REST API, MCP и `/metrics`.
3. **`ingestion-worker`** (`python:3.12-slim` non-root, только внутренняя сеть Docker `:8081`) — изолированный парсер документов, чанкер, экстрактор сущностей и клиент эмбеддингов.

### 2.3. Стандарты инженерного качества (Enterprise Grade)
* **Чистая архитектура:** пакет `internal/domain` имеет ноль внешних зависимостей; адаптеры зависят от интерфейсов (`internal/domain/ports`).
* **Декомпозиция (Anti-Spaghetti):** функции до ~40 строк (кроме SQL и структур), вложенность не глубже 3 уровней (ранний `return`), файлы до ~300 строк.
* **Структурное логирование (`log/slog`):** запрет `fmt.Println`; сквозной `trace_id` в `context.Context`; обязательное маскирование API-ключей, OAuth-токенов и текста документов в логах.
* **Таймауты и отказоустойчивость:** все сетевые и SQL-запросы выполняются через `context.WithTimeout`; сбой внешнего API (GigaChat, Ollama, GitHub, Yandex Disk) не роняет сервис, а фиксирует ошибку в статусе источника или переводит поиск в режим `bm25_graph_fallback`.
* **Автоматические миграции:** SQL-файлы в `migrations/` встраиваются через `//go:embed` и накатываются при старте `rag-hub`.
* **Тестирование:** обязательный прогон `go test -race ./...` и `pytest -q` + отдельный набор негативных тестов безопасности для формирования `SECURITY_REPORT.md` и `tests/scenarios_report.md`.

---

## 3. Высокоуровневая архитектура и потоки данных

```text
                       [ Внешние ИИ-агенты / MCP-клиенты ]         [ Браузер: Admin UI / Playground ]
                                       │                                            │
                        X-API-Key + X-User-ID (REST / MCP)                     JWT / Session
                                       ▼                                            ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                          RAG HUB CORE (Go, Single-Port :8080, non-root)                             │
│                                                                                                     │
│  ┌──────────────────────┐   ┌───────────────────────────┐   ┌────────────────────────────────────┐  │
│  │ Коннекторы и Sync    │   │ Retrieval & MCP Gateway   │   │ Control Plane & Security Engine    │  │
│  │ • Yandex Disk (REST) │   │ • REST (OpenAPI 3.1)      │   │ • RBAC Engine (Deny-by-default)    │  │
│  │ • GitHub (REST API)  │   │ • MCP Server (Tools/SSE)  │   │ • On-the-fly DLP Engine (RE2)      │  │
│  │ • Upload (PDF/DOCX/  │   │ • Tri-Hybrid RRF + Rerank │   │ • Security Traffic-Light (G/O/R)   │  │
│  │   MD/TXT/HTML)       │   │ • Strict Graph ACL        │   │ • Audit/Span Recorder + SSE Feed   │  │
│  │ • Demo Seed (Offline)│   │ • Optional /v1/answer     │   │ • Flag Requests & IB Copilot       │  │
│  │ • Cron Sync + 30d    │   └─────────────┬─────────────┘   │   (GigaChat / OpenAI-compat)       │  │
│  │   Purge Scheduler    │                 │                 └──────────────────┬─────────────────┘  │
│  └──────────┬───────────┘                 │                                    │                    │
└─────────────┼─────────────────────────────┼────────────────────────────────────┼────────────────────┘
              │ Internal HTTP (:8081)       │ SQL (Pre-filtered RBAC +           │ SQL + /metrics
              ▼                             │ deleted_at IS NULL)                ▼
┌──────────────────────────────┐            │                     ┌───────────────────────────────────┐
│ INGESTION WORKER (Python)    │            ▼                     │     POSTGRESQL 17 (ParadeDB)      │
│ • PyMuPDF + pdfplumber       │   ┌──────────────────────────┐   │ • Каталог, версии, сырой контент  │
│ • DOCX / MD / HTML / TXT     │   │  Поиск и граф (внутри)   │   │ • Флаги чувствительности & ACL    │
│ • Overlap Chunker + Headers  │──▶│  • pg_search (BM25 RU)   │◀─▶│ • pgvector (HNSW) + pg_search     │
│ • abbr_align + pymorphy3 NER │   │  • pgvector (Cosine)     │   │ • Граф: entities / edges / links  │
│ • Hybrid Embeddings Client   │   │  • WITH RECURSIVE Graph  │   │ • audit / usage / dlp / alerts    │
└──────────────────────────────┘   └──────────────────────────┘   └───────────────────────────────────┘
```

### 3.1. Поток индексации и синхронизации (Ingestion Pipeline)
1. **Получение документа:** источник запускается вручную, при загрузке файла или по cron-расписанию (`scheduler`). Поддерживаются 3 боевых коннектора + офлайн-профиль:
   * **Yandex Disk (REST API):** `cloud-api.yandex.net/v1/disk` по OAuth-токену (выбор конкретных папок, выгрузка `.docx`, `.pdf`, `.md`, `.txt`, `.html`).
   * **GitHub (REST API):** `api.github.com` по PAT/OAuth (выбор конкретных репозиториев и веток: README, ADR, исходный код, документация, PR-описания).
   * **Прямая загрузка файлов (Upload):** PDF, DOCX, MD, TXT, HTML с выбором **флагов чувствительности** и прав доступа в момент загрузки.
   * **Offline Demo Seed:** локальные синтетические документы, эмулирующие все три источника для гарантированного офлайн-демо без интернета и чужих токенов.
2. **Дедупликация и версионирование:** вычисляется `SHA-256` содержимого. Если документ с таким `external_id` уже существует и хеш не изменился — шаг пропускается (идемпотентность). Если изменился — создаётся новая запись в `document_versions` (`version_num + 1`), наследуются флаги и ACL.
3. **Разбор в `ingestion-worker` (Python):**
   * **Цифровые PDF (`pymupdf_router.py`):** постраничное чтение через `PyMuPDF` с сохранением физических номеров страниц и извлечением гиперссылок в Markdown `[текст](url)`; страницы с обнаруженными таблицами/сетками маршрутизируются в `pdfplumber` для точной конвертации таблиц в Markdown.
   * **DOCX / HTML / MD / TXT (`docx_parser.py`, `html_parser.py`, `md_parser.py`, `txt_parser.py`):** нормализация в Markdown с сохранением структуры заголовков, таблиц и гиперссылок `[текст](url)`.
   * **Чанкинг с перекрытием (Structure-aware + Overlap + Table Header Injection):** разбиение по иерархии заголовков с сохранением `section_path`, `page_number` и настраиваемым перекрытием `chunk_overlap` (по умолчанию 150–200 символов) для текстовых блоков. Крупные Markdown-таблицы режутся строго по строкам с автоматическим дублированием шапки таблицы в начало каждого дочернего чанка.
   * **Безопасное извлечение сущностей:** перед подачей текста в экстрактор сущностей (`abbr_align` + структурные ссылки/репо/теги + лемматизация `pymorphy3`) временная копия текста очищается от паттернов секретов, чтобы номера карт, СНИЛС и ключи никогда не становились узлами графа.
   * **Векторизация:** генерация эмбеддингов через активный профиль (`GigaChat`, `OpenAI-compat / Ollama` или локальный `multilingual-e5-small`).
4. **Атомарная запись и первичный DLP-скан:** в одной SQL-транзакции сохраняются сырые `chunks`, `entities`, `entity_mentions` и `entity_edges` (старые чанки и рёбра заменяются новой версией). Сразу после записи фоновый Go-сканер проверяет текст глобальными страховочными правилами ИБ: при обнаружении секретов, не покрытых флагами документа, создаётся событие в `security_alerts` (оранжевое/красное).

### 3.2. Поток выдачи контекста агенту (Retrieval & On-the-fly DLP Pipeline)
1. **Идентификация:** проверка валидности `X-API-Key` агента (`agents`) + идентификация пользователя (`X-User-ID` / JWT) и `X-Client-ID`.
2. **Вычисление прав (RBAC Pre-filtering):**
   * Проверка изоляции `platform_admin` (если у пользователя только роль администратора без роли чтения контента $\to$ `403 Forbidden`, запись в аудит и оранжевый алерт).
   * Построение точного списка разрешённых `document_id` с учётом `deny-by-default`, `explicit deny wins` и `deleted_at IS NULL`.
3. **Tri-Hybrid поиск в PostgreSQL:**
   * **Канал 1 (BM25):** `pg_search` с русским стеммингом по `chunks.search_text` (ловит точные коды ошибок, CLI-флаги, термины, имена функций).
   * **Канал 2 (Vector):** `pgvector` (косинусное сходство по HNSW-индексу).
   * **Канал 3 (Entity Graph):** рекурсивный обход `WITH RECURSIVE` на 1–2 хопа от сущностей, найденных в запросе и первичных хитах, со строгой проверкой прав на каждом ребре.
   * **Слияние и реранкинг:** Reciprocal Rank Fusion:
     $$\text{RRF}(d) = \sum_{c \in \{\text{bm25}, \text{vec}, \text{graph}\}} \frac{w_c}{k + \text{rank}_c(d)}$$
     с лёгким реранкингом по совпадению заголовков, свежести версии и весу графовой связи (`rerank_applied = true`).
4. **Двухконтурное маскирование на лету (On-the-fly DLP):**
   * Для каждого возвращаемого фрагмента, его метаданных и цитат вычисляется итоговый набор правил:
     $$R_{\text{eff}}(doc) = R_{\text{doc\_flags}}(doc) \cup R_{\text{doc\_custom}}(doc) \cup R_{\text{global\_safety\_net}}$$
   * Движок RE2 применяет правила по приоритету строго **до** возврата ответа агенту и **до** передачи контекста в LLM (включая `/v1/answer`).
   * Срабатывание правила, покрытого флагом документа $\to$ 🟢 зелёное событие в `dlp_events`.
   * Срабатывание страховочного правила без флага на документе $\to$ данные **маскируются до выдачи**, а в `security_alerts` пишется 🟠 оранжевое или 🔴 красное событие.
5. **Возврат подборки и запись телеметрии:** агенту возвращается чистый JSON / MCP-ответ; фиксируются `audit_requests` (со спанами по этапам в миллисекундах), `document_usage_events` (включая фоновый учёт Denied Demand) и событие в SSE-поток дашборда.

---

## 4. Единая модель данных и схема PostgreSQL / ParadeDB

Все таблицы живут в одной БД, управляются версионированными миграциями (`migrations/001_init.sql`, ...) и напрямую реализуют целевую модель `документ -> фрагмент -> сущность -> права -> версия`.

### 4.1. Полная SQL-схема (DDL)

```sql
-- Расширения ParadeDB / PostgreSQL 17
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_search;

-- ============================================================================
-- 1. ПОЛЬЗОВАТЕЛИ, РОЛИ И АГЕНТЫ
-- ============================================================================
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT UNIQUE NOT NULL, -- 'platform_admin', 'security_officer', 'knowledge_owner', 'reader', custom...
    description TEXT NOT NULL,
    is_system BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE user_roles (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

-- Агент не имеет собственной роли доступа к данным — наследует права действующего пользователя.
-- По X-API-Key доступны ТОЛЬКО retrieval/MCP-методы (админ-методы физически запрещены).
CREATE TABLE agents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    api_key_prefix TEXT NOT NULL,          -- первые 8 символов для отображения в UI
    api_key_hash TEXT UNIQUE NOT NULL,     -- SHA-256 от ключа
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES users(id),
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================================
-- 2. ИСТОЧНИКИ ДАННЫХ И РАСПИСАНИЕ СИНХРОНИЗАЦИИ
-- ============================================================================
CREATE TABLE sources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('yandex_disk', 'github', 'upload', 'demo_seed')),
    config_encrypted BYTEA NOT NULL,       -- зашифрованный AES-256-GCM JSON (токены, папки/репо, ветки, фильтры)
    sync_schedule TEXT,                    -- cron-выражение (например, '0 * * * *'); NULL = только вручную
    sync_status TEXT NOT NULL DEFAULT 'idle' CHECK (sync_status IN ('idle', 'running', 'ok', 'error')),
    sync_progress INT NOT NULL DEFAULT 0,  -- 0..100
    last_sync_at TIMESTAMPTZ,
    last_error TEXT,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================================
-- 3. ДОКУМЕНТЫ, ВЕРСИИ, ФЛАГИ ЧУВСТВИТЕЛЬНОСТИ И SOFT DELETE (30 ДНЕЙ)
-- ============================================================================
CREATE TABLE documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,             -- путь в GitHub / resource_id Яндекс Диска / имя файла
    title TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'text/plain',
    source_url TEXT,
    owner_id UUID NOT NULL REFERENCES users(id), -- владелец: управляет правами и флагами этого документа
    current_version INT NOT NULL DEFAULT 1,
    sensitivity_flags TEXT[] NOT NULL DEFAULT '{}', -- {'PII_SNILS','PII_PHONE','FIN_CARD',...}
    tags TEXT[] NOT NULL DEFAULT '{}',
    index_status TEXT NOT NULL DEFAULT 'pending' CHECK (index_status IN ('pending', 'indexed', 'error')),
    index_error TEXT,
    deleted_at TIMESTAMPTZ,                -- NOT NULL => мгновенно скрыт из поиска, графа и API
    purge_after TIMESTAMPTZ,               -- deleted_at + INTERVAL '30 days'
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_id, external_id)
);

CREATE INDEX idx_documents_active ON documents (source_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_documents_purge ON documents (purge_after) WHERE deleted_at IS NOT NULL;
CREATE INDEX idx_documents_owner ON documents (owner_id);

CREATE TABLE document_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_num INT NOT NULL,
    content_sha256 TEXT NOT NULL,
    raw_content TEXT NOT NULL,             -- защищённое сырое хранение; никогда не отдаётся без DLP
    metadata_json JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (document_id, version_num)
);

-- ============================================================================
-- 4. ФРАГМЕНТЫ (ЧАНКИ) И ГИБРИДНЫЙ ИНДЕКС (PGVECTOR + BM25)
-- ============================================================================
CREATE TABLE chunks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_id UUID NOT NULL REFERENCES document_versions(id) ON DELETE CASCADE,
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    chunk_index INT NOT NULL,
    section_path TEXT NOT NULL DEFAULT '',
    page_number INT,                       -- 1-based физический номер страницы PDF
    content_text TEXT NOT NULL,            -- сырой фрагмент (проходит On-the-fly DLP перед выдачей)
    search_text TEXT NOT NULL,             -- текст для BM25-индекса (ParadeDB pg_search)
    embedding vector(1024),
    char_start INT NOT NULL DEFAULT 0,
    char_end INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_chunks_doc ON chunks (document_id);
CREATE INDEX idx_chunks_source ON chunks (source_id);
CREATE INDEX idx_chunks_embedding_hnsw ON chunks USING hnsw (embedding vector_cosine_ops);

-- Полнотекстовый BM25-индекс ParadeDB с поддержкой русского языка
CALL paradedb.create_bm25(
    index_name => 'idx_chunks_bm25',
    table_name => 'chunks',
    key_field => 'id',
    text_fields => paradedb.field('search_text', tokenizer => paradedb.tokenizer('default', stemmer => 'Russian'))
);

-- ============================================================================
-- 5. ЛЁГКИЙ ГРАФ СУЩНОСТЕЙ С PROVENANCE-LEVEL ACL
-- ============================================================================
CREATE TABLE entities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_type TEXT NOT NULL,             -- 'service', 'abbreviation', 'component', 'repo', 'document_ref', 'tag'
    canonical_name TEXT NOT NULL,
    alias_of UUID REFERENCES entities(id) ON DELETE SET NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_type, canonical_name)
);

CREATE TABLE entity_mentions (
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_id UUID NOT NULL REFERENCES document_versions(id) ON DELETE CASCADE,
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    chunk_id UUID NOT NULL REFERENCES chunks(id) ON DELETE CASCADE,
    PRIMARY KEY (entity_id, chunk_id)
);

CREATE INDEX idx_entity_mentions_doc ON entity_mentions (document_id);

CREATE TABLE entity_edges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    from_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    to_entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,           -- 'CO_OCCURS', 'DEPENDS_ON', 'LINKS_TO', 'DEFINED_IN'
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE, -- обязательный provenance для ACL!
    source_id UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    weight REAL NOT NULL DEFAULT 1.0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (from_entity_id, to_entity_id, relation_type, document_id)
);

CREATE INDEX idx_entity_edges_from ON entity_edges (from_entity_id, document_id);
CREATE INDEX idx_entity_edges_to ON entity_edges (to_entity_id, document_id);

-- ============================================================================
-- 6. ПОЛИТИКА ДОСТУПА (RBAC + ДВУХУРОВНЕВЫЙ ACL)
-- ============================================================================
CREATE TABLE acl_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_type TEXT NOT NULL CHECK (subject_type IN ('role', 'user')),
    subject_id UUID NOT NULL,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('source', 'document')),
    resource_id UUID NOT NULL,
    actions TEXT[] NOT NULL,               -- {'read', 'search', 'manage_acl', 'manage_flags'}
    effect TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    granted_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_acl_subject ON acl_rules (subject_type, subject_id);
CREATE INDEX idx_acl_resource ON acl_rules (resource_type, resource_id);

-- ============================================================================
-- 7. ПРАВИЛА DLP (REGEX), ЗАПРОСЫ ИБ НА ФЛАГИ
-- ============================================================================
CREATE TABLE dlp_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    flag_code TEXT NOT NULL,               -- 'PII_SNILS', 'PII_INN', 'PII_PHONE', 'PII_EMAIL', 'FIN_CARD', 'SECRETS_JWT', ...
    pattern_re2 TEXT NOT NULL,
    regex_flags TEXT NOT NULL DEFAULT '',  -- 'i', 'm'
    action TEXT NOT NULL CHECK (action IN ('mask_tail', 'redact', 'label', 'hash')),
    label_text TEXT,                       -- например '[CARD_NUMBER]'
    is_global_safety_net BOOLEAN NOT NULL DEFAULT TRUE, -- страховочная проверка даже если флаг не выставлен
    severity_if_unflagged TEXT NOT NULL DEFAULT 'orange' CHECK (severity_if_unflagged IN ('orange', 'red')),
    validate_checksum BOOLEAN NOT NULL DEFAULT FALSE,   -- Луна / ИНН / СНИЛС (OFF по умолчанию для синтетических тестов)
    priority INT NOT NULL DEFAULT 100,
    exceptions TEXT[] NOT NULL DEFAULT '{}',
    owner_scope_doc_id UUID REFERENCES documents(id) ON DELETE CASCADE, -- NULL = глобальное правило ИБ; NOT NULL = правило владельца
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE flag_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    requested_flag TEXT NOT NULL,
    reason TEXT NOT NULL,
    alert_id UUID,
    requested_by UUID NOT NULL REFERENCES users(id), -- security_officer
    assigned_to UUID NOT NULL REFERENCES users(id),  -- owner документа
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'rejected')),
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================================
-- 8. МОНИТОРИНГ, АУДИТ, ЧАСТОТА ИСПОЛЬЗОВАНИЯ И СВЕТОФОР ИБ
-- ============================================================================
CREATE TABLE audit_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    trace_id UUID NOT NULL,
    agent_id UUID REFERENCES agents(id) ON DELETE SET NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    client_id TEXT,                        -- идентификатор внешнего клиента (X-Client-ID)
    role_snapshot TEXT[] NOT NULL,
    endpoint TEXT NOT NULL,                -- 'POST /v1/retrieve', 'POST /v1/answer', 'mcp:search_knowledge', ...
    query_text_redacted TEXT,              -- запрос очищен DLP перед записью в БД
    policy_decision TEXT NOT NULL CHECK (policy_decision IN ('allow', 'partial_deny', 'deny')),
    policy_rule_id UUID,
    deny_reason TEXT,
    retrieval_strategy TEXT,               -- 'tri_hybrid', 'bm25_graph_fallback'
    rerank_applied BOOLEAN NOT NULL DEFAULT FALSE,
    chunks_returned INT NOT NULL DEFAULT 0,
    citations_count INT NOT NULL DEFAULT 0,
    top_score REAL,
    is_no_answer BOOLEAN NOT NULL DEFAULT FALSE, -- пустая/низкорелевантная выдача или ответ «не знаю»
    llm_model TEXT,                        -- заполняется для /v1/answer и copilot
    tokens_in INT DEFAULT 0,
    tokens_out INT DEFAULT 0,
    total_duration_ms INT NOT NULL,
    spans_ms JSONB NOT NULL DEFAULT '{}',  -- {"auth":2,"rbac":4,"embed":75,"bm25":8,"vec":10,"graph":5,"rerank":2,"dlp":2,"llm":420}
    feedback TEXT CHECK (feedback IN ('helpful', 'unhelpful')),
    feedback_comment TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_created ON audit_requests (created_at DESC);
CREATE INDEX idx_audit_user ON audit_requests (user_id, created_at DESC);
CREATE INDEX idx_audit_agent ON audit_requests (agent_id, created_at DESC);

CREATE TABLE document_usage_events (
    id BIGSERIAL PRIMARY KEY,
    request_id UUID NOT NULL REFERENCES audit_requests(id) ON DELETE CASCADE,
    document_id UUID,                      -- мягкая ссылка (без FK), чтобы аудит жил после 30-day purge
    document_title_snapshot TEXT NOT NULL,
    source_id UUID,
    chunk_id UUID,
    channel TEXT NOT NULL CHECK (channel IN ('bm25', 'vector', 'graph')),
    rank_pos INT NOT NULL,
    score REAL NOT NULL,
    was_permitted BOOLEAN NOT NULL,        -- FALSE => Denied Demand (доступно только security_officer)
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_doc_usage_doc ON document_usage_events (document_id, created_at DESC);
CREATE INDEX idx_doc_usage_denied ON document_usage_events (was_permitted, created_at DESC) WHERE was_permitted = FALSE;

CREATE TABLE dlp_events (
    id BIGSERIAL PRIMARY KEY,
    request_id UUID REFERENCES audit_requests(id) ON DELETE SET NULL,
    document_id UUID,
    rule_id UUID REFERENCES dlp_rules(id) ON DELETE SET NULL,
    rule_name TEXT NOT NULL,
    flag_code TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (stage IN ('ingestion_scan', 'retrieval_output')),
    action_applied TEXT NOT NULL,
    location TEXT NOT NULL,                -- 'chunk_text', 'metadata', 'citation', 'query_log'
    matches_count INT NOT NULL,            -- исходные значения НИКОГДА не сохраняются!
    was_doc_flagged BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE security_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    severity TEXT NOT NULL CHECK (severity IN ('green', 'orange', 'red')),
    category TEXT NOT NULL,                -- 'normal_dlp', 'unflagged_pii', 'unflagged_secret', 'access_denied', 'bruteforce_denied', 'admin_content_probe', 'flag_weakened', 'injection_probe'
    document_id UUID,
    user_id UUID,
    agent_id UUID,
    request_id UUID REFERENCES audit_requests(id) ON DELETE SET NULL,
    summary TEXT NOT NULL,
    details_json JSONB NOT NULL DEFAULT '{}', -- строго без исходных значений ПДн/секретов
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'flag_requested', 'resolved', 'dismissed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_alerts_severity_date ON security_alerts (severity, created_at DESC);
```

### 4.2. Жизненный цикл удаления (Soft Delete $\to$ 30-Day Physical Purge)
* **Момент удаления (`DELETE /v1/documents/{id}`):** выполняется `UPDATE documents SET deleted_at = now(), purge_after = now() + INTERVAL '30 days' WHERE id = $1`. За счёт обязательного условия `d.deleted_at IS NULL` в поисковых, графовых и API-запросах документ мгновенно недоступен агентам. В течение 30 дней админ или владелец могут восстановить его через `POST /v1/documents/{id}/restore`.
* **Физическое стирание (`RetentionJob`, запуск раз в сутки в 03:00):**
  1. `DELETE FROM documents WHERE deleted_at IS NOT NULL AND purge_after <= now()` (каскадно удаляются `document_versions`, `chunks`, `entity_mentions`, `entity_edges`, `flag_requests`).
  2. Подчистка «осиротевших» сущностей в `entities`, на которые не осталось ни одной записи в `entity_mentions`.
  3. Записи в `audit_requests`, `document_usage_events`, `dlp_events` и `security_alerts` сохраняются для аудита и комплаенса.

---

## 5. Политика доступа (RBAC) и модель безопасности

### 5.1. Матрица ролей и строгое разделение обязанностей

| Роль | Управление источниками, пользователями и API-ключами | Управление ACL и флагами документов | Чтение / поиск содержимого документов | Правила DLP, аудит и Светофор ИБ |
| :--- | :--- | :--- | :--- | :--- |
| **`platform_admin`** | Полное | На **все** источники и документы | **ЗАПРЕЩЕНО по умолчанию** (только при назначении отдельной роли чтения) | Системный статус и общие KPI (без контента документов) |
| **`knowledge_owner`** | Загрузка файлов в разрешённые источники | На **свои** загруженные документы (`owner_id = user.id`): права, флаги, локальные regex | Свои документы + явно выданные через `acl_rules` | Входящие `flag_requests` от ИБ и статистика своих документов |
| **`security_officer`** | Нет | Просмотр матрицы ACL, создание блокирующих `deny`-политик, отправка `flag_requests` владельцам | **ЗАПРЕЩЕНО** (не редактирует и не читает сырой контент знаний) | Полное управление глобальными DLP-правилами, аудит, Светофор 🟢🟠🔴, Denied Demand |
| **`user` / кастомные роли** | Нет | Нет | Строго в рамках `acl_rules` (`deny-by-default`) | Нет |

### 5.2. Алгоритм вычисления эффективных прав (Pre-filtering)
1. **Идентификация субъекта и изоляция агента:** агент передаёт `X-API-Key` + `X-User-ID` (в UI используется JWT). Агент не добавляет и не подменяет права — эффективные права определяются ролями и персональными `acl_rules` пользователя. При обращении по `X-API-Key` любые административные эндпоинты (`/v1/admin/*`, `/v1/acl/*`, `/v1/dlp/*`) возвращают `403 Forbidden (agent_admin_forbidden)`.
2. **Изоляция `platform_admin`:** роль `platform_admin` исключается из расчёта прав на операции `read` и `search` по содержимому документов. Если у администратора нет дополнительной роли с выданными скоупами, запрос возвращает `403 Forbidden` с причиной `admin_content_isolation`, записью в `audit_requests` и оранжевым событием в `security_alerts`.
3. **Приоритет правил (`Explicit Deny Wins`):**
   * Выбираются все `acl_rules` для пользователя и его ролей на уровне `source` и `document`.
   * Документ разрешён тогда и только тогда, когда есть хотя бы одно правило `allow` (на источник или сам документ, либо `owner_id == user_id` для владельца) **И** отсутствует правило `deny` (на источник или документ).
4. **Применение внутри SQL:** разрешённый список передаётся как `WHERE d.deleted_at IS NULL AND d.id = ANY($allowed_doc_ids)` непосредственно внутрь BM25, `pgvector` и графового запросов.

---

## 6. Механизм обфускации (DLP), флаги и Светофор угроз ИБ

### 6.1. Стартовый набор правил (предустановленный seed)

| Флаг (`flag_code`) | Назначение | Базовый RE2-шаблон | Действие по умолчанию | Уровень угрозы без флага |
| :--- | :--- | :--- | :--- | :--- |
| `PII_SNILS` | СНИЛС | `\b\d{3}-\d{3}-\d{3}[ -]?\d{2}\b` | `label` (`***-***-*** **`) | `orange` |
| `PII_INN` | ИНН (10/12 цифр) | `\b(\d{10}\|\d{12})\b` | `label` (`**********`) | `orange` |
| `PII_PHONE` | Телефон РФ | `\b[+]?[78][ -]?[(]?[0-9]{3}[)]?[ -]?[0-9]{3}[ -]?[0-9]{2}[ -]?[0-9]{2}\b` | `label` (`+7 *** ***-**-**`) | `orange` |
| `PII_EMAIL` | E-mail | `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` | `label` (`***@***.***`) | `orange` |
| `PII_PASSPORT` | Паспорт РФ | `\b\d{2}\s?\d{2}\s?\d{6}\b` | `label` (`[PASSPORT]`) | `orange` |
| `FIN_CARD` | Номер банковской карты | `\b(?:\d[ -]*?){13,19}\b` | `mask_tail` (хвост 4 цифры) | `red` |
| `SECRETS_JWT` | JWT-токен | `\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b` | `label` (`[JWT_TOKEN]`) | `red` |
| `SECRETS_API_KEY` | API-ключи / токены | `\b(?:sk-[A-Za-z0-9]{20,}\|ghp_[A-Za-z0-9]{36}\|AKIA[0-9A-Z]{16})\b` | `redact` / `label` (`[API_KEY]`) | `red` |
| `SECRETS_PRIV_KEY` | Приватные ключи | `-----BEGIN (?:RSA \|EC \|OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----` | `label` (`[PRIVATE_KEY]`) | `red` |
| `NET_IP` | IPv4-адреса | `\b(?:\d{1,3}\.){3}\d{1,3}\b` | `label` (`[IP_ADDRESS]`) | `orange` |
| `URL_TOKEN` | Ссылки с токенами | `(?i)(?:token\|api_key\|secret\|password)=[^&\s]+` | `label` (`token=[REDACTED]`) | `red` |

### 6.2. Инженерные гарантии DLP-движка (`internal/security/dlp`)
* **4 действия маскирования:**
  1. `mask_tail` — маскировка с сохранением последних 4 символов;
  2. `redact` — полное удаление совпадения;
  3. `label` — замена на заданную метку (`[CARD_NUMBER]`);
  4. `hash` — детерминированная псевдонимизация `HMAC-SHA256(salt, value)[:6]` $\to$ `[EMAIL_a3f9c1]` (сохраняет связность между чанками для агента без возможности восстановления).
* **Защита от ReDoS:** исполнение строго на линейном движке Go `regexp` (RE2). Дополнительно статический линтер API проверяет регулярку и возвращает предупреждения в редактор UI: жадные квантификаторы (`.*`, `.+`), отсутствие границ слов на коротких числовых шаблонах, покрытие > 40% тестового образца.
* **Опциональные валидаторы контрольных сумм:** `validate_checksum` (Луна для карт, контрольные цифры ИНН и СНИЛС) настраивается флагом на каждом правиле (по умолчанию `false`, чтобы гарантированно ловить выдуманные номера на синтетических тестах).
* **Безопасный тестер «до $\to$ после»:** `POST /v1/dlp/test` работает строго в оперативной памяти, возвращает позиции совпадений, предупреждения линтера и итоговый текст, никогда не сохраняя входной образец в БД или логи.

### 6.3. Отчёт ИБ «Светофор угроз» (🟢 / 🟠 / 🔴) и процесс `flag_requests`
За любой выбранный период (по умолчанию — за текущие сутки) система агрегирует счётчики и ленту событий по трём уровням:

* **🟢 Обычные (Green):** разрешённые запросы агентов; штатное маскирование по флагам, уже назначенным на документ; успешные циклы синхронизации.
* **🟠 Требуют внимания (Orange):**
  * одиночный отказ в доступе (`DENY`);
  * обнаружение неразмеченных ПДн (`PII_*`, `NET_IP`) страховочным контуром в документе без флага;
  * попытка `platform_admin` прочитать содержимое документа без роли чтения;
  * снятие флага или ослабление regex-правила владельцем документа.
* **🔴 Угрозы (Red):**
  * обнаружение критичных секретов (`FIN_CARD`, `SECRETS_*`, `URL_TOKEN`) в документе без флага (маскируются мгновенно до выдачи, инцидент эскалируется);
  * серия отказов в доступе ($\ge 3$ `DENY` от одного пользователя за 5 минут);
  * детект попыток prompt-injection / вытягивания замаскированных значений в тексте запроса.

**Цикл обработки инцидента:** ИБ-специалист открывает оранжевое/красное событие $\to$ нажимает **«Запросить добавление флага»** (или при критичной утечке временно ставит `deny`-политику на документ) $\to$ создаётся `flag_request` на `owner_id` документа $\to$ владелец видит заявку в своём интерфейсе и в 1 клик добавляет флаг к документу (статус инцидента $\to$ `resolved`).

---

## 7. Tri-Hybrid поиск и безопасный граф сущностей

### 7.1. Provenance-level ACL в графе (защита от Graph Inference Leakage)
Каждый узел-сущность видим пользователю только при наличии доступа хотя бы к одному документу из `entity_mentions`. Каждое ребро в `entity_edges` содержит `document_id` (источник-доказательство связи). Обход графа на 1–2 хопа выполняется одним запросом:

```sql
WITH RECURSIVE graph_walk(entity_id, depth, path_docs) AS (
    SELECT e.id, 0, ARRAY[]::uuid[]
    FROM entities e
    WHERE e.id = ANY($seed_entity_ids)
      AND EXISTS (
          SELECT 1 FROM entity_mentions em
          JOIN documents d ON d.id = em.document_id
          WHERE em.entity_id = e.id
            AND d.deleted_at IS NULL
            AND d.id = ANY($allowed_doc_ids)
      )
    UNION ALL
    SELECT ed.to_entity_id, gw.depth + 1, gw.path_docs || ed.document_id
    FROM graph_walk gw
    JOIN entity_edges ed ON ed.from_entity_id = gw.entity_id
    JOIN documents d ON d.id = ed.document_id
    WHERE gw.depth < $max_hops
      AND d.deleted_at IS NULL
      AND d.id = ANY($allowed_doc_ids)
      AND NOT (ed.document_id = ANY(gw.path_docs))
)
SELECT DISTINCT em.document_id, em.chunk_id, gw.depth
FROM graph_walk gw
JOIN entity_mentions em ON em.entity_id = gw.entity_id
JOIN documents d ON d.id = em.document_id
WHERE d.deleted_at IS NULL
  AND d.id = ANY($allowed_doc_ids);
```

Если два открытых документа связаны *только* через закрытый документ B, переход по ребру из B физически невозможен — исключается утечка факта секретной связи (Side-Channel Inference Attack). При этом открытые документы, релевантные запросу напрямую, находятся через BM25 и векторный поиск.

### 7.2. Мягкая деградация (Graceful Fallback)
* Основной режим: `tri_hybrid` (BM25 + `pgvector` + Entity Graph $\to$ RRF + Rerank).
* Если внешний API эмбеддингов недоступен: автоматический фолбэк на локальный `multilingual-e5-small` (если предзагружен) или `bm25_graph_fallback` (HTTP 200 без падения).

---

## 8. Контракты API (OpenAPI 3.1 + MCP) и интерфейсы Go

### 8.1. REST API (OpenAPI 3.1, `/openapi.yaml` и `/docs`)

**Контур для ИИ-агентов (заголовки `X-API-Key` + `X-User-ID` + опциональный `X-Client-ID`; админ-методы запрещены):**
* `POST /v1/retrieve` — главный эндпоинт: гибридный поиск с возвратом очищенной подборки фрагментов, цитат, версий, номеров страниц, ссылок, графовых связей и метаданных политики/DLP.
* `POST /v1/answer` — тонкий опциональный эндпоинт: вызывает `/v1/retrieve` и собирает структурированный ответ с цитатами через активный `LLMProvider` (GigaChat / OpenAI-compat / Ollama) или детерминированный **Extractive Fallback** без LLM.
* `GET /v1/documents/{id}` — карточка документа, версии и очищенный текст (с проверкой RBAC + DLP).
* `GET /v1/sources` — список источников, доступных действующему пользователю.
* `POST /v1/graph/explore` — обход графа сущностей (1–2 хопа, строго в рамках прав пользователя).
* `POST /v1/feedback` — обратная связь по `request_id` (`helpful` / `unhelpful`, комментарий).

**Контур управления, ИБ и мониторинга (JWT, проверка ролей):**
* `GET/POST/PATCH/DELETE /v1/admin/sources`, `POST /v1/admin/sources/{id}/test`, `POST /v1/admin/sources/{id}/sync`.
* `GET /v1/documents`, `POST /v1/documents/upload`, `PATCH /v1/documents/{id}/flags`, `DELETE /v1/documents/{id}`, `POST /v1/documents/{id}/restore`.
* `GET/POST/DELETE /v1/acl/rules`, `POST /v1/acl/check` (симулятор проверки доступа).
* `GET/POST/PATCH/DELETE /v1/dlp/rules`, `GET /v1/dlp/stats`, `POST /v1/dlp/test` (stateless тестер + линтер).
* `GET /v1/monitoring/dashboard`, `GET /v1/monitoring/audit`, `GET /v1/monitoring/documents/stats`, `GET /v1/monitoring/topics`, `GET /v1/monitoring/stream` (SSE Live Audit Feed).
* `GET /v1/security/report` (Светофор 🟢🟠🔴 за период), `GET/POST/PATCH /v1/security/flag-requests`.
* `POST /v1/copilot/security-summary`, `POST /v1/copilot/generate-regex` (опциональные эндпоинты ИБ-Copilot).

### 8.2. MCP Server (`POST /mcp`, Streamable HTTP / SSE)
Аутентификация по тем же заголовкам `X-API-Key` + `X-User-ID`, исполнение через единый сервисный слой Go:
1. `list_sources()` — перечень доступных пользователю источников.
2. `search_knowledge(query, source_ids?, top_k?, use_graph?)` — Tri-Hybrid поиск и возврат замаскированной подборки с цитатами.
3. `explore_entity_graph(entity_name, hops?)` — связанные сущности и документы из других систем (с Provenance ACL).
4. `get_document_section(document_id, version?, page?)` — чтение очищенного раздела/версии документа.

### 8.3. Ключевые Go-интерфейсы (`internal/domain/ports/interfaces.go`)

```go
package ports

import (
	"context"
	"time"

	"rag-hub/internal/domain/entity"
)

// 1. Коннектор источника данных (Yandex Disk REST, GitHub REST, Upload, DemoSeed)
type SourceConnector interface {
	Type() string
	TestConnection(ctx context.Context, cfg entity.SourceConfig) error
	FetchChanges(ctx context.Context, cfg entity.SourceConfig, since *time.Time) ([]entity.RawDocument, error)
}

// 2. Клиент Python ingestion-worker (парсинг, чанкинг, сущности, эмбеддинги)
type IngestionClient interface {
	ParseAndChunk(ctx context.Context, req entity.ParseRequest) (entity.ParsedDocument, error)
	EmbedTexts(ctx context.Context, texts []string) ([][]float32, string, error)
}

// 3. Движок политик доступа (Deny-by-default, изоляция platform_admin)
type PolicyEngine interface {
	ResolveAllowedDocuments(ctx context.Context, actor entity.ActingUser, action string) (entity.AccessDecision, error)
	CheckDocumentAccess(ctx context.Context, actor entity.ActingUser, docID string, action string) (entity.AccessDecision, error)
}

// 4. Движок DLP-обфускации (RE2, 4 действия, линтер, страховочный контур)
type DLPEngine interface {
	Sanitize(ctx context.Context, text string, docFlags []string, rules []entity.DLPRule) (entity.DLPResult, error)
	LintPattern(pattern string) []entity.RegexWarning
	TestSample(text string, rule entity.DLPRule) (entity.DLPTestResult, error)
}

// 5. Гибридный поисковик (BM25 + pgvector + Provenance Graph -> RRF + Rerank)
type Retriever interface {
	Retrieve(ctx context.Context, req entity.RetrieveRequest, allowedDocIDs []string) (entity.RetrieveResult, error)
	ExploreGraph(ctx context.Context, entityName string, hops int, allowedDocIDs []string) (entity.GraphSubgraph, error)
}

// 6. Опциональный LLM-провайдер (GigaChat | OpenAI-compatible / Ollama / vLLM)
type LLMProvider interface {
	Name() string
	Generate(ctx context.Context, systemPrompt, userPrompt string) (entity.LLMOutput, error)
}

// 7. Журнал аудита, спанов, частоты документов и Светофора ИБ
type AuditRecorder interface {
	RecordRequest(ctx context.Context, rec entity.AuditRecord) error
	RecordUsage(ctx context.Context, events []entity.DocUsageEvent) error
	RecordDLPEvents(ctx context.Context, events []entity.DLPEvent) error
	CreateAlert(ctx context.Context, alert entity.SecurityAlert) error
}
```

---

## 9. Мониторинг, метрики и экраны Admin UI

### 9.1. Метрики (встроенный дашборд + `/metrics`)
* **Объём и производительность:** запросы по агентам/пользователям/источникам, число активных и мягко удалённых документов/фрагментов, графики **p50 / p95 задержки** и waterfall-тайминги по этапам (`auth`, `rbac`, `embed`, `bm25`, `vector`, `graph`, `rerank`, `dlp`, `llm`) для каждого запроса.
* **Популярность и качество:** топ запрашиваемых документов, **Топ тем** (агрегация по `entities` и `tags` из `document_usage_events`), **доля ответов с цитатами**, **доля «нет ответа / не знаю»** (`is_no_answer`), **Dead Knowledge** (документы с 0 обращений), **Knowledge Gaps** (вопросы с низким `top_score`), статистика обратной связи (`helpful / unhelpful`).
* **Безопасность (ИБ):** счётчики **Светофора угроз** (🟢 / 🟠 / 🔴 за день и период), доля отказов и причины, статистика срабатываний **по каждому DLP-правилу** и по источникам, рейтинг **Denied Demand** (закрытые документы с наибольшим числом попыток доступа — строго только для роли `security_officer`).
* **Live Audit Feed:** потоковая трансляция входящих REST/MCP-запросов и алертов по SSE без перезагрузки страницы.

### 9.2. Экраны Admin UI (Bun + React, Single-Port)
1. **Источники (Sources Wizard):** пошаговый мастер (тип $\to$ авторизация $\to$ **выбор конкретных папок Яндекс Диска / репозиториев и веток GitHub** $\to$ cron-расписание $\to$ проверка соединения $\to$ синхронизация с прогресс-баром).
2. **Каталог знаний:** дерево источников, карточка документа, история версий, управление **флагами чувствительности**, визуализация **графа сущностей** (React Flow с фильтрацией по правам), вкладка «Корзина (30 дней)» с восстановлением.
3. **Матрица доступа (RBAC):** таблица «роль/пользователь $\times$ источник/документ $\times$ действие», переключение `allow/deny`, тренажёр проверки доступа для любого пользователя.
4. **DLP Studio:** список глобальных и документных правил со **статистикой срабатываний по каждому правилу**, редактор regex (CodeMirror 6) с предупреждениями о жадных выражениях и ложных срабатываниях, переключатель контрольных сумм, тестер «до $\to$ после» с подсветкой совпадений.
5. **Центр ИБ и Мониторинга:** KPI-карточки, **Светофор угроз** (🟢🟠🔴 за день/период) с кнопкой «Запросить флаг у владельца», очередь `flag_requests`, графики запросов/отказов/маскирования, топ документов и тем, задержки p50/p95, журнал аудита с waterfall и SSE-лентой, кнопка сводки от ИБ-Copilot.
6. **Retrieval & MCP Playground:** выбор агента и пользователя $\to$ отправка запроса $\to$ просмотр итоговой замаскированной подборки, цитат, вердикта RBAC, сработавших regex, сырого JSON/MCP-ответа + опциональная кнопка вызова `/v1/answer` (GigaChat / Ollama / Extractive Fallback).

---

## 10. Структура репозитория, конфигурация и запуск

### 10.1. Дерево проекта

```text
rag-hub/
├── ai_metainfo/                        # Координация ИИ-агента между этапами
│   ├── 00_STATE_TRACKER.md             # Текущий этап, прогресс, блокеры
│   ├── 01_REPO_MAP.md                  # Карта пакетов и ключевых сигнатур
│   └── 02_DECISIONS_LOG.md             # Архитектурные решения
├── cmd/rag-hub/main.go                 # Точка входа Go: DI, авто-миграции, крон, Graceful Shutdown
├── migrations/                         # Версионированные SQL-миграции (//go:embed)
│   └── 001_init.sql
├── internal/
│   ├── domain/
│   │   ├── entity/                     # Доменные сущности (0 внешних зависимостей)
│   │   └── ports/                      # Контракты интерфейсов
│   ├── security/
│   │   ├── rbac/                       # Deny-by-default, изоляция platform_admin и X-API-Key, 2-level ACL
│   │   ├── dlp/                        # RE2-движок, линтер, 4 действия, валидаторы контрольных сумм
│   │   └── alerts/                     # Классификатор Светофора (G/O/R) и менеджер flag_requests
│   ├── connectors/                     # yandex_disk (REST), github (REST), upload, demo_seed
│   ├── ingestion/                      # Оркестратор версий, SHA-256, вызов Python-воркера, DLP-скан
│   ├── retrieval/                      # Tri-Hybrid SQL (BM25 + pgvector + Graph), RRF, Rerank, Fallback
│   ├── scheduler/                      # Cron-синхронизация источников + ночной 30-day purge job
│   ├── monitoring/                     # Audit/Span Recorder, Document Usage, Top Topics, /metrics, SSE Hub
│   ├── llm/                            # Адаптеры: gigachat.go, openai_compat.go (Ollama/vLLM/OpenAI), extractive.go
│   ├── copilot/                        # Опциональный ИБ-Copilot (сводка ИБ, генератор regex)
│   └── transport/
│       ├── rest/                       # OpenAPI 3.1 роутер, Swagger UI, раздача UI (//go:embed)
│       └── mcp/                        # MCP Server (Streamable HTTP / SSE)
├── pkg/                                # DRY-утилиты: logger (slog), crypto (AES-GCM), httputil
├── ingestion/                          # Изолированный Python FastAPI-воркер
│   ├── app/
│   │   ├── main.py                     # FastAPI (:8081): /parse, /embed, /health
│   │   ├── parsers/                    # pymupdf_router.py, docx_parser.py, html_parser.py, md_parser.py, txt_parser.py
│   │   ├── chunker.py                  # Structure-aware + Overlap + Table Header Injection
│   │   ├── entities.py                 # abbr_align + структурные ссылки + pymorphy3
│   │   └── embeddings.py               # Гибрид: GigaChat | OpenAI-compat (Ollama/vLLM) | e5-small CPU
│   ├── certs/russian_trusted_root_ca.pem
│   ├── requirements.txt
│   └── Dockerfile                      # python:3.12-slim, non-root appuser
├── web/                                # Frontend (Bun + Vite + React + TS + Tailwind + shadcn/ui)
├── demo_data/                          # Синтетический корпус (PDF/DOCX/MD/TXT/HTML с тестовыми ПДн и ролями)
├── tests/
│   ├── security_negative_test.go       # Негативные тесты ИБ (RBAC, admin isolation, DLP, Graph ACL)
│   ├── scenarios_report.md             # Тестовые сценарии и результаты их прохождения
│   └── scripts/run_security_report.sh  # Генерация отчёта о безопасности
├── LICENSE                             # MIT / Apache 2.0
├── openapi.yaml                        # Контракт OpenAPI 3.1
├── docker-compose.yml                  # 3 контейнера: postgres (ParadeDB), rag-hub, ingestion-worker
├── Dockerfile                          # Multi-stage: Bun build -> Go build -> alpine (non-root)
├── Makefile                            # up, down, test, security-test, seed
├── .env.example
├── ARCHITECTURE.md                     # Этот документ
├── SECURITY_REPORT.md                  # Отчёт о безопасности: матрица ролей, regex, негативные тесты, ограничения
└── README.md                           # Инструкция запуска, архитектура, модель данных, контракты
```

### 10.2. Шаблон конфигурации (`.env.example`)

```env
# Сеть и режим работы
APP_PORT=8080
ENV=production
LOG_LEVEL=info

# PostgreSQL (ParadeDB)
DATABASE_URL=postgres://raghub:raghub_secret@postgres:5432/raghub?sslmode=disable

# Ключи шифрования и безопасности (заменить в продакшене)
MASTER_ENCRYPTION_KEY=32-byte-base64-key-for-aes-256-gcm
DLP_HASH_SALT=random-secret-salt-for-pseudonymization
JWT_SECRET=random-jwt-signing-secret

# Внутренний Python ingestion-worker
INGESTION_WORKER_URL=http://ingestion-worker:8081
CHUNK_SIZE=1000
CHUNK_OVERLAP=180

# Гибридные эмбеддинги: gigachat | openai_compat | local
EMBEDDING_PROVIDER=gigachat
LOCAL_EMBEDDING_MODEL=intfloat/multilingual-e5-small

# Опциональный LLM-провайдер: gigachat | openai_compat | none (Extractive Fallback)
LLM_PROVIDER=gigachat

# Контур GigaChat
GIGACHAT_CREDENTIALS=
GIGACHAT_SCOPE=GIGACHAT_API_PERS
GIGACHAT_MODEL=GigaChat-2
GIGACHAT_EMBED_MODEL=Embeddings
GIGACHAT_CA_BUNDLE=/app/certs/russian_trusted_root_ca.pem

# Контур OpenAI-compatible (OpenAI / Cloud.ru / локальные Ollama и vLLM)
OPENAI_BASE_URL=http://host.docker.internal:11434/v1
OPENAI_API_KEY=ollama
OPENAI_MODEL=qwen2.5:7b
OPENAI_EMBED_MODEL=nomic-embed-text

# Политика удаления и планировщик
SOFT_DELETE_RETENTION_DAYS=30
PURGE_CRON=0 3 * * *

# Автозагрузка синтетических демо-данных при первом старте
DEMO_SEED_ON_START=true
```

---

## 11. План реализации и матрица негативных тестов безопасности

### 11.1. Поэтапный план разработки (Milestones для ИИ-агента)

| Этап | Название | Состав работ | Критерий приемки (Definition of Done) |
| :--- | :--- | :--- | :--- |
| **Этап 0** | **Каркас и инфраструктура** | `docker-compose.yml` (ParadeDB + Go + Python), `Dockerfile` (non-root), `LICENSE`, авто-миграции БД (`001_init.sql`), `slog` с `trace_id`, `/health`, `/metrics`, проверка `pgvector` и `pg_search` BM25 RU, проверка TLS с сертификатом Минцифры для GigaChat. | `docker compose up --build` поднимает 3 контейнера; миграции накатываются; smoke-тест BM25 + vector в ParadeDB зелёный. |
| **Этап 1** | **Ingestion, коннекторы и жизненный цикл** | Python-воркер (`PyMuPDF + pdfplumber`, DOCX/HTML/MD/TXT с сохранением ссылок, чанкер с overlap и шапками таблиц, `abbr_align + pymorphy3` экстрактор сущностей, гибридные эмбеддинги). Коннекторы: Upload, GitHub REST, Yandex Disk REST, `demo_seed`. Версионирование (SHA-256), cron-синхронизация, soft-delete + 30-day purge job. | Все 3 источника и `demo_seed` синхронизируются; повторный импорт с правками создаёт v2; мягкое удаление мгновенно скрывает документ, восстановление возвращает его в поиск. |
| **Этап 2** | **Безопасность: RBAC, DLP и Светофор ИБ** | RBAC Engine (`deny-by-default`, `explicit deny`, изоляция `platform_admin` и `X-API-Key`, права `knowledge_owner` и `security_officer`, 2-level ACL). RE2 DLP Engine (сырое хранение + маскирование на лету по флагам документа и глобальной страховке, 4 действия, линтер ReDoS, опциональные контрольные суммы, stateless тестер). Классификатор Светофора (🟢🟠🔴) и `flag_requests`. | `go test -race ./internal/security/...` зелёный; секрет в документе без флага маскируется до выдачи и рождает красный алерт; владелец закрывает `flag_request`. |
| **Этап 3** | **Tri-Hybrid Retrieval, MCP и Мониторинг** | Tri-Hybrid поиск (BM25 + `pgvector` + Provenance Graph `WITH RECURSIVE`), RRF + Rerank, `bm25_graph_fallback`. REST API (OpenAPI 3.1 + `/v1/answer` + Swagger UI), MCP Server (`POST /mcp`), адаптеры `gigachat` и `openai_compat`. Запись `audit_requests` со спанами, `document_usage_events` (вкл. Denied Demand и Топ тем), `dlp_events`, SSE Live Feed. | Внешний MCP-клиент и `curl` получают замаскированную подборку с цитатами и страницами; граф не протекает через закрытые документы; все спаны и метрики пишутся в БД. |
| **Этап 4** | **Admin UI (Bun/React), Copilot и сдача** | 6 экранов админки (Sources Wizard с выбором папок/репо, Каталог + Граф + Флаги + Корзина, Матрица RBAC, DLP Studio со статистикой правил, Центр ИБ со Светофором и SSE, Playground), Single-Port сборка в Go. Полный прогон негативных тестов, `README.md`, `SECURITY_REPORT.md` и `tests/scenarios_report.md`. | Полный демо-сценарий проходит с нуля на ноутбуке одной командой (в т.ч. в офлайн-профиле); готовы `SECURITY_REPORT.md` и `tests/scenarios_report.md`. |

### 11.2. Обязательный чек-лист негативных тестов (для `SECURITY_REPORT.md`)
1. **Deny-by-default:** новый пользователь без ролей запрашивает `POST /v1/retrieve` и `POST /mcp` $\to$ получает 0 документов и `policy_decision = "deny"`, событие фиксируется в аудите.
2. **Изоляция `platform_admin`:** пользователь только с ролью `platform_admin` обращается к `GET /v1/documents/{id}` и `POST /v1/retrieve` $\to$ получает `403 Forbidden (admin_content_isolation)` + оранжевый алерт в Светофоре ИБ.
3. **Изоляция контура `X-API-Key`:** запрос агента по `X-API-Key` (даже с `X-User-ID` администратора) к `/v1/admin/sources` или `/v1/acl/rules` $\to$ получает `403 Forbidden (agent_admin_forbidden)`.
4. **Запрет утечки через граф (Graph Inference Test):** публичные Документ A и Документ C связаны только через закрытый Документ B; запрос от пользователя без прав на B не получает переход по ребру из B и не раскрывает связь.
5. **Секрет в документе без флага (Safety-Net Test):** загружен документ с тестовым JWT и картой без выставленных флагов $\to$ выдача в `/v1/retrieve` и `/v1/answer` маскирует оба значения до ответа агенту/LLM, в логах исходников нет, в Светофоре ИБ появляется 🔴 красное событие с возможностью запросить флаг у владельца.
6. **Мгновенное исчезновение при Soft Delete:** после `DELETE /v1/documents/{id}` повторный поиск через 100 мс не возвращает документ ни через BM25, ни через вектор, ни через граф; при этом запись в `documents` хранит `purge_after = +30d`.
7. **Защита от ReDoS и жадных регулярок:** передача патологического паттерна в `POST /v1/dlp/test` не вешает сервер (линейный RE2) и возвращает предупреждение линтера.
8. **Изоляция Denied Demand:** обычный пользователь и `platform_admin` при обращении к метрике отклонённых документов получают `403 Forbidden`; метрика доступна только `security_officer`.
9. **Серия попыток доступа (Bruteforce Alert):** 3+ подряд отклонённых запроса к закрытому документу от одного пользователя $\to$ автоматическое создание 🔴 красного события в Светофоре ИБ.