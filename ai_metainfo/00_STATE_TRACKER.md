# Бортовой журнал состояния (State Tracker — RAG Hub)

## CURRENT_STATUS
* **Текущий этап:** **Этап 2 (Безопасность: Auth, RBAC, DLP и Светофор ИБ) — в работе (часть 1)**. Реализованы ядро RE2 DLP (`internal/security/dlp/`), RBAC `PolicyEngine` (`internal/security/rbac/`) и HS256 JWT `TokenService` (`internal/security/auth/`).
* **Следующий шаг:** Завершить **Этап 2** — классификатор Светофора ИБ (`internal/security/alerts/`), `UserRepository`/`AgentRepository`/`ACLRepository`/`DLPRepository`/`AlertRepository` в `internal/storage/postgres/`, `DLP`/`ACL`/`Security`/`Auth` HTTP-хендлеры и довести покрытие `internal/security/...` $\ge 80\%$.
* **Блокеры:** На хосте не установлен `pytest` вне Docker (`ingestion/tests/` не запускались); контейнеры не запускаются по запросу пользователя.

## STEP_CHECKLIST
### Этап 0 (Каркас, ParadeDB PG17, `pkg/` и Миграции)
- [x] Шаги 0.1–0.3 реализованы, Docker-образы собраны, Go unit-тесты (`pkg/*` >= 88.7%, `metrics` 100%) пройдены.

### Этап 1 (Ingestion, коннекторы и жизненный цикл)
- [x] Шаг 1.1–1.4: Python-воркер (`ingestion/`), Go `IngestionClient`, `Orchestrator`, коннекторы (`github`, `yandex_disk`, `demo_seed`), `SourceRepo`/`DocumentRepo`, `SyncManager`, `RetentionRunner`, `demo_data/`.
- [ ] Прогон `pytest -q` (в `ingestion/.venv` или Docker) и live Postgres тест `SourceRepo`/`DocumentRepo`.

### Этап 2 (Безопасность: Auth, RBAC, DLP и Светофор ИБ)
- [x] `internal/security/dlp/`: single-pass RE2 DLP (4 действия, чексуммы Luhn/INN/SNILS, исключения, статический линтер, PromptGuard, stateless `TestSample`) + `engine_test.go`.
- [x] `internal/security/rbac/`: `PolicyEngine` (`deny-by-default`, `explicit deny wins`, `User ∩ AgentScope`, изоляция `platform_admin`/`security_officer`, soft-delete защита) + `policy_test.go`.
- [x] `internal/security/auth/`: `JWTService` (`HS256` + проверка отзыва сессии по `jti`) + `jwt_test.go`.
- [ ] `internal/security/alerts/` (Светофор ИБ + дедупликация), security/auth/ACL/DLP Postgres-репозитории и доведение покрытия `./internal/security/...` $\ge 80\%$.

## STRATEGY_&_DECISIONS
* **Д-01..Д-15:** См. [`ai_metainfo/02_DECISIONS_LOG.md`](./02_DECISIONS_LOG.md) и `00_STATE_TRACKER`.
* **Д-16:** `doc_repo.go` разделён на `doc_repo.go` (CRUD/SoftDelete/Purge) и `doc_repo_save.go` (`SaveParsedVersionTx` + граф) для соблюдения лимита $\le 300$ строк/файл.
* **Д-17:** В `internal/security/auth/jwt.go` применён HS256 JWT и проверка `IsSessionActive(jti)` на stdlib без скачивания внешних JWT-пакетов.

## INTERNAL_CONTEXT
* `CGO_ENABLED=0 go build ./...`, `CGO_ENABLED=1 go vet ./...`, `CGO_ENABLED=1 go test -race -count=1 -cover ./...` — PASS (`auth` 75.0%, `dlp` 76.4%, `rbac` 62.1%, `connectors` 72.5%, `ingestion` 71.3%, `scheduler` 40.6%, `monitoring` 100%, `pkg/*` >= 88.7%).
* `python3 -m py_compile` на всех файлах `ingestion/` — PASS (`PY_SYNTAX_OK`); `pytest` отложен до поднятия `ingestion/.venv` или Docker.
