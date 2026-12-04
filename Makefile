# RAG Hub — команды для Linux/macOS. Запуск: make help
SHELL := /bin/bash
COMPOSE ?= docker compose

.PHONY: help setup env demo mcp-check up down restart logs ps rebuild reset test dev dev-backend dev-frontend

help:            ## показать команды
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

setup:           ## первичная настройка: .env, ключ Claude API, сборка и запуск
	@bash scripts/setup.sh

env:             ## создать .env из .env.example (если его нет)
	@test -f .env || (cp .env.example .env && sed -i "s/^HUB_SECRET=.*/HUB_SECRET=$$(openssl rand -hex 24)/" .env && echo ".env создан — впишите ANTHROPIC_API_KEY")

up: env          ## собрать и запустить (web :3000, api :8000)
	@chmod -R a+rX demo_data 2>/dev/null || true  # том монтируется в api (UID 10001) — нужно право чтения
	$(COMPOSE) up -d --build
	@echo "Web: http://localhost:$${WEB_PORT:-3000}   API: http://localhost:8000/docs"

demo:            ## сквозное демо на запущенном стенде: GitHub, PDF/DOCX, семантический поиск, MCP
	python3 scripts/demo.py

mcp-check:       ## внешний сервис подключается по MCP (официальный SDK в чистом контейнере) и проверяет сервер
	docker run --rm --network host --env-file .env -v "$(CURDIR)/scripts:/s:ro" python:3.12-slim \
	  sh -c "pip install -q --root-user-action=ignore mcp anthropic httpx && python /s/mcp_external_client.py --url http://localhost:$${WEB_PORT:-3000} --llm"

down:            ## остановить
	$(COMPOSE) down

restart:         ## перезапустить api (например, после правки .env)
	$(COMPOSE) up -d --force-recreate api

logs:            ## логи api
	$(COMPOSE) logs -f api

ps:              ## статус контейнеров
	$(COMPOSE) ps

rebuild:         ## пересобрать без кеша
	$(COMPOSE) build --no-cache && $(COMPOSE) up -d

reset:           ## удалить данные (БД) и поднять заново с демо-данными
	$(COMPOSE) down -v && $(COMPOSE) up -d --build

test:            ## тесты бэкенда (локальный venv, SQLite)
	@bash scripts/dev.sh test

dev:             ## режим разработки без Docker: API (SQLite) + Vite
	@bash scripts/dev.sh all

dev-backend:     ## только API без Docker (SQLite, :8000)
	@bash scripts/dev.sh backend

dev-frontend:    ## только Vite dev-server (:5173)
	@bash scripts/dev.sh frontend
