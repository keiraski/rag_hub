# Бортовой журнал состояния (State Tracker — RAG Hub)

## CURRENT_STATUS
* **Текущий этап:** **Этап 3 (Tri-Hybrid Retrieval, MCP, полный REST API, LLM/Extractive и Мониторинг) — реализован и проверен на live ParadeDB PG17 и Docker (`PRELOAD_LOCAL_MODEL=true`, оффлайн-эмбеддинги)**.
* **Следующий шаг:** Ожидаем подтверждения автора для приёмки **Этапа 3**, архивации в `02_DECISIONS_LOG.md` и перехода к **Этапу 4 (Admin UI + Demo Chat на Bun/React, ИБ-Copilot, Playground, `SECURITY_REPORT.md` и `tests/scenarios_report.md`)**.
* **Блокеры:** Нет. Стек `rag_hub_my` (`raghub-core`, `raghub-ingestion-worker`, `raghub-postgres`) запущен и `healthy` на `:8080` / `:55432`.

## STEP_CHECKLIST
### Этап 0–2 (Инфраструктура, Ingestion/Коннекторы, Безопасность)
- [x] Этапы 0, 1 и 2 реализованы и подтверждены на live ParadeDB PG17 и Docker.

### Этап 3 (Tri-Hybrid Retrieval, LLM, MCP, полный REST API и Мониторинг)
- [x] M1 (`internal/retrieval/`): Tri-Hybrid поиск (`USING paradedb` BM25 RU + `pgvector` HNSW `hnsw.iterative_scan` + Provenance Graph `WITH RECURSIVE` с `path_entities UUID[]` и per-edge ACL), RRF + Go Rerank, graceful `bm25_graph_fallback`, on-the-fly RE2 DLP, `PromptGuard`, sync `audit_requests` + bounded async `DeniedDemandWorker` (85.3% coverage).
- [x] M2 (`internal/llm/`): адаптеры `gigachat` (OAuth2 + `GIGACHAT_CA_BUNDLE`), `openai_compat`, детерминированный `extractive` fallback и `FallbackProvider` (87.4% coverage).
- [x] M3 (`internal/monitoring/sse.go`, `pkg/crypto/cipher.go`, `internal/storage/postgres/`): `EventStreamHub` (100% coverage), `AESCipher` (`ports.SecretCipher`, 91.5% coverage), `MonitoringRepo`, `DocumentRepo` (`GetChunksByDocument`, `GetGraphByDocument`, `ListEntities`), `SourceRepo.Update` с сохранением `config_encrypted`, `AuditRepo.UpdateFeedback` / `UpdateLLMTelemetry`.
- [x] M4 (`internal/transport/rest/`, `openapi.yaml`, `embed.go`): `handlers_retrieval.go`, `handlers_sources.go`, `handlers_documents.go`, `handlers_monitoring.go`, `handlers_docs.go` (`/openapi.yaml`, `/docs`, 405 на не-GET/HEAD), `router.go` без Stage 4 маршрутов (`/v1/copilot/*`, `/v1/playground/simulate` → `404`).
- [x] M5 (`internal/transport/mcp/`, `cmd/rag-hub/main.go`, `docker-compose.yml`): Streamable HTTP MCP (`POST /mcp`, `GET/DELETE/PUT /mcp` → `405`, `Origin` check, `Mcp-Session-Id` + stateless `curl`, 4 инструмента с RBAC/DLP/Audit), полный DI-wiring, `SyncManager` + `RetentionRunner` + `DEMO_SEED_ON_START`.
- [x] M6 (Test-Gate & Live Verification): `make test-go`, `make test-py` (5 passed), `make test-db` + `internal/retrieval` integration (`-tags=integration`, PASS), и полный live Opaque-Box E2E-прогон `tests/e2e/` (Tiers 1–4, 268 тестов с `-race`, включая 9 негативных сценариев ИБ §11.2, PASS за 26.1s).

## STRATEGY_&_DECISIONS
* **Д-01..Д-22:** См. [`ai_metainfo/02_DECISIONS_LOG.md`](./02_DECISIONS_LOG.md) и предыдущую запись трекера.
* **Д-23:** В `internal/storage/postgres/doc_repo_save.go` и `doc_repo.go` очистка сиротских записей `entities` переведена на проверку `COALESCE` через `alias_of`: alias-строки (`alias_of IS NOT NULL`) сохраняются, пока есть `entity_mentions` на канонической сущности. В `internal/retrieval/pg_graph_store.go` триграммный фолбэк в `FindSeedEntities` ужесточён до `similarity(e.canonical_name, t.term) >= 0.55` (вместо `%` с порогом 0.3), чтобы исключить ложные совпадения по общим суффиксам у soft-deleted сущностей.
* **Д-24:** По замерам на реальных 384-мерных эмбеддингах `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2` порог `MinVectorSimilarity` в `internal/retrieval/types.go` установлен в `0.51` (шум/нерелевантные запросы ниже, семантический перефраз проходит). В `internal/retrieval/ranker.go` добавлен учёт лексического покрытия тела чанка и понижение веса (`*0.20`) для одиночных случайных совпадений (`<=25%` токенов на запросах от 4 слов без сильного векторного подтверждения `<0.65`), что фиксирует knowledge gaps.
* **Д-25:** В `internal/security/auth/jwt.go` `JWTService.Verify` при наличии `GetByID` на хранилище сессий (`UserRepo`) перечитывает актуальные роли и `is_active` пользователя из БД, обеспечивая мгновенный эффект смены ролей и изоляции админа без перевыпуска токена.
* **Д-26:** `cmd/rag-hub/main.go` при `DEMO_SEED_ON_START=true` проверяет наличие активного пользователя в `users` перед созданием `demo_seed`-источника (`documents.owner_id NOT NULL`), избегая создания бесхозного источника на пустой БД до бутстрапа первого администратора.

## INTERNAL_CONTEXT
* `CGO_ENABLED=0 go build ./...` & `CGO_ENABLED=1 go vet ./...` & `CGO_ENABLED=1 go test -race ./...` — PASS (`retrieval` 85.3%, `alerts` 83.1%, `auth` 89.0%, `dlp` 87.6%, `rbac` 91.3%, `pkg/crypto` 91.5%, `pkg/httputil` 91.2%, `pkg/logger` 88.7%, `llm` 87.4%, `monitoring` 100.0%).
* `make test-py` — 5 passed.
* Live PG17 integration (`-tags=integration ./internal/storage/postgres/... ./internal/retrieval/...`) — PASS.
* Live Docker E2E (`CGO_ENABLED=1 go test -tags=e2e -race -count=1 ./tests/e2e/...`) — PASS (268/268 кейсов Tiers 1–4, 26.1s).
* Контейнеры `raghub-core`, `raghub-ingestion-worker`, `raghub-postgres` — `healthy`.
* Git commit не выполнялся по прямому указанию пользователя.
