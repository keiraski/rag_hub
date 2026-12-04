.PHONY: up down build logs test test-go test-py test-db security-test seed

GO_BIN ?= go

up:
	docker compose up --build -d

down:
	docker compose down

build:
	docker compose build

logs:
	docker compose logs -f

test: test-go test-py

test-go:
	CGO_ENABLED=1 $(GO_BIN) vet ./...
	CGO_ENABLED=1 $(GO_BIN) test -race ./...

test-py:
	@if [ -d ingestion/.venv ]; then \
		cd ingestion && .venv/bin/pytest -q; \
	elif command -v pytest >/dev/null 2>&1; then \
		cd ingestion && pytest -q; \
	else \
		docker compose run --rm --no-deps -v "$(CURDIR)/ingestion:/work" -w /work -e PYTHONPATH=/work ingestion-worker pytest -q -o cache_dir=/tmp/pytest_cache; \
	fi

test-db:
	CGO_ENABLED=1 RAGHUB_TEST_DATABASE_URL=$${RAGHUB_TEST_DATABASE_URL:-postgres://raghub:raghub_secret@127.0.0.1:55432/raghub?sslmode=disable} $(GO_BIN) test -race -tags=integration ./internal/storage/postgres/...

security-test:
	CGO_ENABLED=1 $(GO_BIN) test -race -v ./tests/...

seed:
	curl -fsS -X POST http://localhost:$${APP_PORT:-8080}/v1/admin/demo-seed
