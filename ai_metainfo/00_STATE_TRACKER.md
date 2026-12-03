# Бортовой журнал состояния (State Tracker — RAG Hub)

## CURRENT_STATUS
* **Текущий этап:** **Этап 1 (Ingestion, коннекторы и жизненный цикл)** — реализован весь кодовый контур (Python-воркер парсинга/чанкинга/NER/эмбеддингов, Go `IngestionClient` multipart, `Orchestrator`, коннекторы GitHub/YandexDisk/DemoSeed, `SourceRepo`/`DocumentRepo`, `SyncManager` и `RetentionRunner`, синтетический `demo_data/`).
* **Следующий шаг:** Прогон `pytest -q` в `ingestion/` + живой интеграционный прогон на ParadeDB (`make up && make test-db`), затем переход к **Этапу 2** (`Auth/RBAC`, `RE2 DLP`, `Светофор ИБ`).
* **Блокеры:** На хосте не установлен `pytest` вне Docker (`py_compile` на всех Python-файлах прошёл; контейнеры не запускаются по запросу пользователя).

## STEP_CHECKLIST
### Этап 0 (Каркас, ParadeDB PG17, `pkg/` и Миграции)
- [x] Шаги 0.1–0.3 реализованы, Docker-образы собраны, Go unit-тесты (`pkg/*` >= 88.7%, `metrics` 100%) пройдены.

### Этап 1 (Ingestion, коннекторы и жизненный цикл)
- [x] Шаг 1.1: Python-парсеры (`pymupdf_router.py` + `pdfplumber`, `docx_parser.py`, `html_parser.py`, `md_parser.py`, `txt_parser.py`) и `chunker.py` (overlap, Table Header Injection, token-budget, protected spans, `pages[]`).
- [x] Шаг 1.2: `entities.py` (`abbr_align` + `pymorphy3[fast]` + secret-scrubbing), `embeddings.py` (`fastembed` ONNX + `gigachat` + `openai_compat` с префиксами `query:`/`passage:`), `main.py` (`/parse` multipart, `/embed`, `/analyze-query`, `/health`), тесты в `ingestion/tests/`.
- [x] Шаг 1.3: Go `IngestionClient`, `Orchestrator` (SHA-256, v1→v2, `bm25_only` fallback, `soft_deleted` защита), коннекторы (`github.go`, `yandex_disk.go`, `demo_seed.go`, `Registry`) + `demo_data/`.
- [x] Шаг 1.4: `SourceRepo`, `DocumentRepo` (`doc_repo.go` + `doc_repo_save.go`), `SyncManager` (`sync_jobs`, `SoftDeleteMissing`), `RetentionRunner` (`PurgeExpired`) + unit-тесты.
- [ ] Прогон `pytest -q` (в `ingestion/.venv` или Docker) и live Postgres тест `SourceRepo`/`DocumentRepo`.

## STRATEGY_&_DECISIONS
* **Д-01..Д-15:** См. [`ai_metainfo/02_DECISIONS_LOG.md`](./02_DECISIONS_LOG.md) и `00_STATE_TRACKER`.
* **Д-16:** `doc_repo.go` разделён на `doc_repo.go` (CRUD/SoftDelete/Purge) и `doc_repo_save.go` (`SaveParsedVersionTx` + граф) для соблюдения лимита $\le 300$ строк/файл.

## INTERNAL_CONTEXT
* `CGO_ENABLED=0 go build ./...`, `CGO_ENABLED=1 go vet ./...`, `CGO_ENABLED=1 go test -race -count=1 -cover ./...` — PASS (`connectors` 72.5%, `ingestion` 71.3%, `scheduler` 40.6%, `monitoring` 100%, `pkg/*` >= 88.7%).
* `python3 -m py_compile` на всех файлах `ingestion/` — PASS (`PY_SYNTAX_OK`); `pytest` отложен до поднятия `ingestion/.venv` или Docker.
