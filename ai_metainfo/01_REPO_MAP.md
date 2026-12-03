# Карта репозитория и сигнатур (Repo Map — RAG Hub)

> Правило: при добавлении или изменении любого исходного файла, миграции или конфигурации сразу обновляй соответствующую строку карты.

## Инфраструктура и конфигурация
* `.gitignore`, `.dockerignore` → Исключения Git и Docker-сборки → —
* `.env.example` → Шаблон переменных окружения (Go, ParadeDB, GigaChat, OpenAI-compat, local) → —
* `Makefile` → Цели `up`, `down`, `build`, `test`, `test-go`, `test-py`, `test-db`, `security-test`, `seed` → —
* `docker-compose.yml` → 3 сервиса (`postgres` PG17 на `127.0.0.1:55432`, `rag-hub` `:8080`, `ingestion-worker` `:8081`) → —
* `Dockerfile` → Multi-stage сборка (`oven/bun:1-alpine` → `golang:1.27-alpine` `CGO_ENABLED=0` → `alpine:3.20` non-root `10001`) → —
* `certs/russian_trusted_root_ca.pem` → Корневой сертификат НУЦ Минцифры РФ для GigaChat TLS → —
* `go.mod`, `go.sum` → Go 1.27 модуль (`rag-hub`), зависимости `google/uuid`, `jackc/pgx/v5` → —
* `embed.go` → Встраивание фронтенда (`//go:embed all:web/dist`) → `WebDistFS()`
* `web/dist/index.html` → Заглушка SPA до сборки UI на Этапе 4 → —

## Документация и координация
* `ARCHITECTURE.md` → Архитектурная спецификация (`§1`–`§11`) → —
* `AGENT_RULES.md` → Операционный регламент и Test-Gate (`§1`–`§7`) → —
* `Кейс №1.docx` → Исходное задание хакатона → ТЗ проекта
* `ai_metainfo/00_STATE_TRACKER.md` → Статус, чек-лист и результаты Test-Gate → —
* `ai_metainfo/01_REPO_MAP.md` → Карта файлов и сигнатур → —
* `ai_metainfo/02_DECISIONS_LOG.md` → Архитектурные решения `Д-01..Д-15` → —

## Ядро Go (`cmd/`, `pkg/`, `internal/`, `migrations/`)
* `cmd/rag-hub/main.go` → Точка входа, `-healthcheck`, авто-миграции, `/health`, `/metrics`, SPA `/` → `main()`, `runServer()`
* `pkg/logger/logger.go` → JSON `slog` с авто-маскированием секретов и `trace_id` → `New()`, `WithTraceID()`, `TraceIDFromContext()`, `FromContext()`, `TraceMiddleware()`
* `pkg/crypto/crypto.go` → AES-256-GCM, SHA-256, HMAC-SHA256, генератор API-ключей → `SHA256Hex()`, `HMACSHA256Short()`, `ParseAESKey()`, `EncryptAESGCM()`, `DecryptAESGCM()`, `GenerateAPIKey()`, `ConstantTimeEqual()`
* `pkg/httputil/client.go` → HTTP-клиент с таймаутами, ретраями и custom CA → `ClientConfig`, `NewTLSConfig()`, `NewClient()`, `DoWithRetry()`
* `internal/domain/entity/auth.go` → Модели пользователей, ролей, сессий, агентов и решений RBAC → `User`, `Role`, `AuthType`, `ActingUser`, `Agent`, `Session`, `AccessDecision`
* `internal/domain/entity/source.go` → Модели источников, инвентаризации, browse и sync_jobs → `SourceType`, `Source`, `SourceConfig`, `ConnectionInfo`, `BrowseRequest`, `RemoteResource`, `RemoteFileMeta`, `InventoryResult`, `SyncJob`
* `internal/domain/entity/document.go` → Модели документов, версий, чанков, парсинга и эмбеддингов → `Document`, `PageSpan`, `DocumentVersion`, `Chunk`, `ParseRequest`, `ExtractedEntity`, `ExtractedEdge`, `ParsedDocument`, `EmbedPurpose`, `EmbedResult`, `QueryAnalysis`, `WorkerHealth`
* `internal/domain/entity/security.go` → Модели ACL, DLP, линтера, PromptGuard, алертов и заявок → `ACLRule`, `DLPAction`, `DLPScope`, `DLPRule`, `DLPMatch`, `DLPResult`, `RegexWarning`, `DLPTestResult`, `InjectionMatch`, `SecurityAlert`, `FlagRequest`
* `internal/domain/entity/retrieval.go` → Модели поиска, графа, LLM, аудита и ретеншена → `RetrieveRequest`, `RetrieveHit`, `GraphNode`, `GraphEdge`, `GraphExploreRequest`, `GraphSubgraph`, `RetrieveResult`, `GenerateOptions`, `LLMOutput`, `AuditRecord`, `DocUsageEvent`, `DLPEvent`, `PurgeResult`
* `internal/domain/ports/ports_ingestion.go` → Порты источников и Python-воркера → `SourceConnector`, `IngestionClient`
* `internal/domain/ports/ports_security.go` → Порты политик, DLP, токенов и шифрования → `PolicyEngine`, `DLPEngine`, `TokenService`, `SecretCipher`
* `internal/domain/ports/ports_retrieval.go` → Порты поиска, LLM и Copilot → `Retriever`, `LLMProvider`, `CopilotService`
* `internal/domain/ports/ports_storage.go` → Репозиторные порты → `UserRepository`, `RoleRepository`, `AgentRepository`, `SourceRepository`, `DocumentRepository`, `ACLRepository`, `DLPRepository`, `AlertRepository`
* `internal/domain/ports/ports_infra.go` → Порты аудита, мониторинга, планировщиков и SSE → `AuditRecorder`, `MonitoringRepository`, `SyncScheduler`, `RetentionJob`, `EventStreamHub`
* `migrations/embed.go` → Встраивание SQL-миграций → `Files`
* `migrations/001_users_sources_agents.sql` → Расширения + `users`, `sessions`, `roles`, `user_roles`, `agents`, `sources`, `sync_jobs` → DDL
* `migrations/002_docs_chunks_graph.sql` → `documents`, `document_versions`, `chunks` (`USING paradedb` + partial HNSW), `entities`, `entity_mentions`, `entity_edges` → DDL
* `migrations/003_rbac_dlp_audit.sql` → `acl_rules`, `dlp_rules`, `audit_requests`, `document_usage_events`, `dlp_events`, `security_alerts`, `flag_requests`, `config_audit_logs` → DDL
* `migrations/004_seed_defaults.sql` → Идемпотентный seed 4 ролей и 11 исправленных RE2 DLP-правил → Seed
* `internal/storage/postgres/migrator.go` → Транзакционный раннер миграций → `RunMigrations()`
* `internal/monitoring/metrics.go` → Счётчики и Prometheus `/metrics` endpoint → `Metrics`, `NewMetrics()`, `Handler()`

## Воркер парсинга (`ingestion/`)
* `ingestion/Dockerfile` → `python:3.12-slim`, non-root `appuser` (`10001`), сертификат Минцифры → —
* `ingestion/requirements.txt` → Базовые зависимости Stage 0 (`fastapi`, `uvicorn`, `pydantic`, `python-multipart`, `httpx`, `pytest`) → —
* `ingestion/app/main.py` → FastAPI-приложение (`GET /health`) → `health()`
* `ingestion/tests/test_health.py` → Stage 0 тест `/health` → `test_health_endpoint()`
