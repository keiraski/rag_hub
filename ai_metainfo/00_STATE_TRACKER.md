# Бортовой журнал состояния (State Tracker — RAG Hub)

## CURRENT_STATUS
* **Текущий этап:** **Этап 0 завершён (в части кода, Docker-образов и локальных unit-тестов)**; живой runtime-прогон контейнеров и live ParadeDB smoke test отложены по команде пользователя («давай без запуска пока»).
* **Следующий шаг:** **Этап 1 — Шаг 1.1** (`ingestion/` парсеры PDF/DOCX/HTML/MD/TXT и `chunker.py`) либо запуск `make up && make test-db` по готовности пользователя.
* **Блокеры:** Существующий локальный `.env` содержит строки не-dotenv формата (`🧠 ...`), поэтому при работе с Compose нужно использовать `--env-file .env.example` (или привести `.env` к формату `KEY=VALUE`).

## STEP_CHECKLIST
### Шаг 0.0 (Синхронизация контрактов и инициализация)
- [x] Проведён аудит `ARCHITECTURE.md` и `AGENT_RULES.md` + сверка с `Кейс №1.docx`.
- [x] Зафиксированы архитектурные решения `Д-01..Д-14`.
- [x] Обновлены `ARCHITECTURE.md` и `AGENT_RULES.md`.
- [x] Созданы `ai_metainfo/00_STATE_TRACKER.md`, `01_REPO_MAP.md`, `02_DECISIONS_LOG.md`.

### Этап 0 (Каркас, ParadeDB PG17, `pkg/` и Миграции)
- [x] Шаг 0.1: `docker-compose.yml`, `Dockerfile` (`Go 1.27+`, `CGO_ENABLED=0`), `ingestion/Dockerfile`, `Makefile`, `.env.example`, `certs/russian_trusted_root_ca.pem`, `go.mod`, `embed.go`, `web/dist/index.html`, `/health`. Образы `rag_hub-rag-hub` и `rag_hub-ingestion-worker` собраны, `paradedb/paradedb:latest-pg17` скачан; контейнеры остановлены по запросу пользователя.
- [x] Шаг 0.2: `pkg/logger`, `pkg/crypto`, `pkg/httputil`, `internal/domain/entity`, `internal/domain/ports` + unit-тесты ($\ge 88\%$ покрытия).
- [x] Шаг 0.3: `migrations/001..004_*.sql` (`//go:embed`), `migrator.go`, `metrics.go` (`/metrics`), `cmd/rag-hub/main.go`.
- [ ] Live runtime check: `make test-db` (`TestParadeDBMigrationsBM25AndVectorSmoke` пока skipped без запущенного контейнера БД).

## STRATEGY_&_DECISIONS
* **Д-01..Д-14:** См. [`ai_metainfo/02_DECISIONS_LOG.md`](./02_DECISIONS_LOG.md).
* **Д-15 (Порт и `env_file` в `docker-compose.yml`):** На хосте занят `5432`, поэтому внешний порт `postgres` привязан к `127.0.0.1:${POSTGRES_PORT:-55432}:5432` (внутри Docker сети остаётся `5432`). В `env_file` указан опциональный `.env.local` вместо `.env`, чтобы не блокироваться на пользовательском `.env`.

## INTERNAL_CONTEXT
* **Окружение Debian 13 (`trixie`):** `go1.27.3`, `Python 3.13.5`, `bun 1.4.4`, `docker 26.1.5+dfsg1`, `gcc`/`clang`.
* **Статус тестов Этапа 0:**
  * `CGO_ENABLED=0 go build ./...` — PASS.
  * `CGO_ENABLED=1 go vet ./...` — PASS.
  * `CGO_ENABLED=1 go test -race -count=1 -cover ./...` — PASS (`pkg/crypto` 89.3%, `pkg/httputil` 91.2%, `pkg/logger` 88.7%, `internal/monitoring` 100.0%, `internal/storage/postgres` unit-тест порядка миграций PASS / live DB smoke test `SKIP`).
  * `docker compose --env-file .env.example build` — все 3 образа собраны/скачаны; стек остановлен командой `down` по просьбе пользователя.
