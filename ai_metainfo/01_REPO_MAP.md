# Карта репозитория и сигнатур (Repo Map — RAG Hub)

> Правило: при добавлении или изменении любого исходного файла, миграции или конфигурации сразу обновляй соответствующую строку карты.

## Инфраструктура и конфигурация
* `.gitignore`, `.dockerignore`, `.env.example`, `Makefile`, `docker-compose.yml`, `Dockerfile`, `embed.go`, `go.mod`, `go.sum`, `certs/russian_trusted_root_ca.pem`, `web/dist/index.html` → Каркас Этапа 0

## Ядро Go (`cmd/`, `pkg/`, `internal/`, `migrations/`)
* `cmd/rag-hub/main.go` → Точка входа, `-healthcheck`, авто-миграции, `/health`, `/metrics`, SPA `/` → `main()`, `runServer()`
* `pkg/logger/logger.go`, `pkg/crypto/crypto.go`, `pkg/httputil/client.go` → Инфраструктурные утилиты (`slog`, AES-GCM/HMAC/API-key, TLS/HTTP retry)
* `internal/domain/entity/*.go`, `internal/domain/ports/*.go` → Доменные модели и порты (0 внешних зависимостей)
* `migrations/embed.go`, `migrations/001..004_*.sql` → Версионированные SQL-миграции и seed
* `internal/storage/postgres/migrator.go` → Раннер миграций → `RunMigrations()`
* `internal/storage/postgres/source_repo.go` → Репозиторий источников и `sync_jobs` → `SourceRepo`, `NewSourceRepo()`
* `internal/storage/postgres/doc_repo.go` → Чтение документов/версий, SoftDelete, Restore, PurgeExpired → `DocumentRepo`, `NewDocumentRepo()`
* `internal/storage/postgres/doc_repo_save.go` → Транзакционное сохранение версий, чанков и графа → `SaveParsedVersionTx()`
* `internal/connectors/github.go` → GitHub REST коннектор (`TestConnection`, `Browse`, `ListFiles` tree SHA, `OpenFile`) → `GitHubConnector`
* `internal/connectors/yandex_disk.go` → Yandex Disk REST коннектор (`TestConnection`, `Browse`, `ListFiles`, `OpenFile`) → `YandexDiskConnector`
* `internal/connectors/demo_seed.go` → Локальный оффлайн-коннектор + реестр коннекторов → `DemoSeedConnector`, `Registry`
* `internal/ingestion/client.go` → Multipart HTTP-клиент к Python `:8081` → `Client` (`Health`, `ParseAndChunk`, `EmbedTexts`, `AnalyzeQuery`)
* `internal/ingestion/orchestrator.go` → SHA-256 дедупликация, версионирование `v1→v2`, `bm25_only` fallback, safety-net hook → `Orchestrator`, `IngestDocument()`
* `internal/scheduler/sync_scheduler.go` → Планировщик синхронизации источников (`sync_jobs`, `SoftDeleteMissing`) → `SyncManager`
* `internal/scheduler/retention_job.go` → 30-day physical purge runner → `RetentionRunner`, `RunPurge()`
* `internal/security/dlp/engine.go`, `validators.go`, `linter.go`, `prompt_guard.go`, `engine_test.go` → Single-pass RE2 DLP, валидаторы Luhn/INN/SNILS, статический линтер, `PromptGuard` → `Engine`, `Sanitize()`, `TestSample()`
* `internal/security/rbac/policy.go`, `policy_test.go` → RBAC PolicyEngine (`User ∩ AgentScope`, `explicit deny`, admin isolation) → `Engine`, `ResolveAllowedDocuments()`, `CheckDocumentAccess()`
* `internal/security/auth/jwt.go`, `jwt_test.go` → HS256 JWT + проверка отзыва сессии (`jti`) → `JWTService`, `Issue()`, `Verify()`
* `internal/monitoring/metrics.go` → Prometheus `/metrics` → `Metrics`, `NewMetrics()`, `Handler()`

## Воркер парсинга и NLP (`ingestion/`) и Демо-данные (`demo_data/`)
* `ingestion/Dockerfile`, `ingestion/requirements.txt` → Python 3.12 non-root, `PyMuPDF`, `pdfplumber`, `python-docx`, `fastembed`, `pymorphy3[fast]`
* `ingestion/app/schemas.py` → Pydantic v2 схемы (`/parse`, `/embed`, `/analyze-query`)
* `ingestion/app/parsers/__init__.py`, `pymupdf_router.py`, `docx_parser.py`, `html_parser.py`, `md_parser.py`, `txt_parser.py` → Парсеры документов в Markdown
* `ingestion/app/chunker.py` → Structure-aware чанкер (overlap, Table Header Injection, token-budget, protected spans, `pages[]`) → `chunk_pages()`
* `ingestion/app/entities.py` → `abbr_align`, `pymorphy3` лемматизация, чистка секретов до NER → `extract_entities_and_edges()`, `analyze_query()`, `abbr_align()`
* `ingestion/app/embeddings.py` → Гибридные эмбеддинги (`fastembed` ONNX / `gigachat` / `openai_compat`) → `embed_texts()`, `current_provider_info()`
* `ingestion/app/main.py` → FastAPI роутер (`/health`, `/parse`, `/embed`, `/analyze-query`)
* `ingestion/tests/test_health.py`, `test_parsers_and_chunker.py`, `test_entities_embeddings_api.py` → Unit-тесты Python-воркера
* `demo_data/engineering/*.md`, `demo_data/wiki/*.html`, `demo_data/wiki/*.txt` → Синтетический корпус с ролями, связями графа и тестовыми ПДн
