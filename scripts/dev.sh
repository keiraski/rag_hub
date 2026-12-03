#!/usr/bin/env bash
# Запуск без Docker: API на SQLite (:8000) и Vite (:5173). Нужны python3.11+ и node 18+.
#   scripts/dev.sh all | backend | frontend | test
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mode="${1:-all}"

venv() {
  cd "$ROOT/backend"
  if [[ ! -d .venv ]]; then
    python3 -m venv .venv
    .venv/bin/pip install -q --upgrade pip
  fi
  .venv/bin/pip install -q -r requirements.txt
}

backend() {
  venv
  cd "$ROOT/backend"
  export DATABASE_URL="${DATABASE_URL:-sqlite:///./data/raghub.db}"
  export DEMO_DATA_DIR="$ROOT/demo_data"
  # GIGACHAT_CA_BUNDLE из .env указывает на путь внутри контейнера — локально подставляем свой
  if [[ -f "$ROOT/certs/russian_trusted_root_ca.pem" ]]; then
    export GIGACHAT_CA_BUNDLE="$ROOT/certs/russian_trusted_root_ca.pem"
  else
    export GIGACHAT_CA_BUNDLE=""
  fi
  exec .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
}

frontend() {
  cd "$ROOT/frontend"
  [[ -d node_modules ]] || npm install --no-audit --no-fund
  exec npm run dev
}

case "$mode" in
  backend) backend ;;
  frontend) frontend ;;
  test)
    venv
    cd "$ROOT/backend" && .venv/bin/python -m pytest -q tests
    ;;
  all)
    (backend) &
    trap 'kill 0' EXIT
    frontend
    ;;
  *) echo "usage: $0 all|backend|frontend|test"; exit 1 ;;
esac
