# Карта репозитория и сигнатур (Repo Map — RAG Hub)

> Правило: при добавлении или изменении любого исходного файла, миграции или конфигурации сразу обновляй соответствующую строку карты.

## Инфраструктура и конфигурация
* `.gitignore`, `.dockerignore`, `.env.example`, `Makefile`, `docker-compose.yml`, `Dockerfile`, `embed.go`, `openapi.yaml`, `go.mod`, `go.sum`, `certs/russian_trusted_root_ca.pem`, `web/dist/index.html` → Каркас, оффлайн-профиль (`PRELOAD_LOCAL_MODEL=true`), LLM/DI env, встроенные `web/dist`, `openapi.yaml` (`OpenAPIYAML()`) и `demo_data/`

## Ядро Go (`cmd/`, `pkg/`, `internal/`, `migrations/`)
* `cmd/rag-hub/main.go` → Точка входа, `-healthcheck`, авто-миграции, `/health`, `/metrics`, полный Stage 2+3 DI (REST, MCP `/mcp`, `SyncManager`, `RetentionRunner`, `DeniedDemandWorker`, `DEMO_SEED_ON_START`), SPA `/` → `main()`, `runServer()`, `registerAppRoutes()`
* `pkg/logger/logger.go`, `pkg/crypto/{crypto.go,cipher.go}`, `pkg/httputil/client.go` → Инфраструктурные утилиты (`slog`, AES-256-GCM `AESCipher`/HMAC/API-key, TLS/HTTP retry)
* `internal/domain/entity/*.go`, `internal/domain/ports/*.go` → Доменные модели и порты (0 внешних зависимостей)
* `migrations/embed.go`, `migrations/001..005_*.sql` → Версионированные SQL-миграции и seed; `005` исправляет совместимость `SECRETS_PRIV_KEY` с Go RE2
* `internal/storage/postgres/migrator.go`, `migrator_test.go`, `repos_integration_test.go`, `monitoring_unit_test.go` → Раннер миграций, unit и live ParadeDB/Postgres интеграционные тесты → `RunMigrations()`
* `internal/storage/postgres/source_repo.go` → Репозиторий источников (с сохранением `config_encrypted` при PATCH) и `sync_jobs` → `SourceRepo`, `NewSourceRepo()`
* `internal/storage/postgres/doc_repo.go`, `doc_repo_queries.go`, `doc_repo_save.go` → Документы/версии, SoftDelete/Restore/PurgeExpired (с сохранением alias-сущностей), `GetChunksByDocument`, `GetGraphByDocument`, `ListEntities`, `SaveParsedVersionTx()` → `DocumentRepo`
* `internal/storage/postgres/user_repo.go`, `agent_repo.go`, `acl_repo.go`, `dlp_repo.go` → Пользователи/сессии, агенты `X-API-Key`, 2-уровневый RBAC, правила RE2 DLP
* `internal/storage/postgres/alert_repo.go`, `alert_flag_repo.go` → Светофор ИБ, дедупликация алертов, `CountRecentDenials`, заявки `flag_requests` → `AlertRepo`
* `internal/storage/postgres/audit_repo.go`, `monitoring_repo.go` → Аудит запросов/usage/`dlp_events`/`UpdateLLMTelemetry`, `GetDeniedDemand`, агрегации KPI дашборда, тем, `dead-knowledge`, `knowledge-gaps` → `AuditRepo`, `MonitoringRepo`
* `internal/connectors/{github.go,yandex_disk.go,demo_seed.go}` → Коннекторы GitHub REST, Yandex Disk REST, локальный `demo_seed` и `Registry`
* `internal/ingestion/{client.go,orchestrator.go}` → HTTP-клиент к Python `:8081` и оркестратор индексации (SHA-256, `v1→v2`, `bm25_only` fallback, safety-net)
* `internal/scheduler/{sync_scheduler.go,retention_job.go}` → Планировщик синхронизации `SyncManager` и 30-дневной физической очистки `RetentionRunner`
* `internal/retrieval/{types.go,pg_store.go,pg_graph_store.go,ranker.go,dlp_guard.go,denied_demand.go,engine.go,service.go}` → Tri-Hybrid поиск (`BM25` + `pgvector` HNSW `iterative_scan` + Provenance Graph `WITH RECURSIVE`), RRF+rerank, `bm25_graph_fallback`, output DLP, bounded async Denied Demand → `Engine`, `Service`, `DeniedDemandWorker`
* `internal/llm/{gigachat.go,openai_compat.go,extractive.go,factory.go}` → Адаптеры LLM (`gigachat`, `openai_compat`, `extractive`) и `FallbackProvider` → `NewProvider()`, `BuildExtractiveAnswer()`
* `internal/security/dlp/{engine.go,validators.go,linter.go,prompt_guard.go}` → Single-pass RE2 DLP, чексуммы, линтер, `PromptGuard`
* `internal/security/rbac/policy.go` → RBAC PolicyEngine (`User ∩ AgentScope`, `explicit deny`, admin isolation)
* `internal/security/auth/{jwt.go,password.go,agent_auth.go}` → HS256 JWT (с live-проверкой ролей/активности), PBKDF2-SHA256, `X-API-Key` Allowlist и `AgentAuthenticator`
* `internal/security/alerts/classifier.go` → Классификатор Светофора ИБ (G/O/R), `ScanIngestedDocument`, `flag_requests`
* `internal/transport/rest/{middleware.go,response.go,router.go}` → JWT/`X-API-Key` Allowlist middleware, `RequireRoles`, JSON-хелперы, роутер Stage 2+3 (без Stage 4)
* `internal/transport/rest/{handlers_auth.go,handlers_agents.go,handlers_acl.go,handlers_dlp.go,handlers_security.go}` → Stage 2 REST-хендлеры Auth, Users/Roles, Agents, ACL, DLP, Security/Alerts/DeniedDemand
* `internal/transport/rest/{handlers_retrieval.go,handlers_sources.go,handlers_documents.go,handlers_monitoring.go,handlers_docs.go}` → Stage 3 REST-хендлеры Retrieve/Answer/Graph/Feedback, Sources/DemoSeed, Documents/Upload/Trash/Restore/Entities, Monitoring/SSE `/v1/monitoring/stream`, `/openapi.yaml`, `/docs`
* `internal/transport/mcp/{handler.go,session.go,tools.go,mcp_test.go}` → Streamable HTTP MCP сервер (`POST /mcp`, `Origin` validation, `Mcp-Session-Id` + stateless) и 4 инструмента (`list_sources`, `search_knowledge`, `explore_entity_graph`, `get_document_section`)
* `internal/monitoring/{metrics.go,sse.go}` → Prometheus `/metrics` и thread-safe SSE hub `EventStreamHub`

## Тесты, воркер парсинга (`ingestion/`) и Демо-данные (`demo_data/`)
* `tests/e2e/{harness_test.go,bootstrap_test.go,tier1_core_test.go,tier2_boundary_test.go,tier3_workflows_test.go,tier4_security_test.go}` → Opaque-box E2E-набор (268 кейсов Tiers 1–4, включая 9 негативных сценариев ИБ §11.2)
* `ingestion/Dockerfile`, `ingestion/requirements.txt`, `ingestion/app/{schemas.py,chunker.py,entities.py,embeddings.py,main.py}`, `ingestion/app/parsers/*.py`, `ingestion/tests/*.py` → Python 3.12 non-root воркер парсинга, чанкинга, NER и локальных/удалённых эмбеддингов
* `demo_data/engineering/*.md`, `demo_data/wiki/*.html`, `demo_data/wiki/*.txt` → Синтетический корпус с ролями, связями графа и тестовыми ПДн
