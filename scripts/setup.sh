#!/usr/bin/env bash
# Первичная настройка RAG Hub на Linux: проверка Docker, .env, сертификат GigaChat, запуск.
set -euo pipefail
cd "$(dirname "$0")/.."

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || die "Docker не установлен. Ubuntu/Debian: https://docs.docker.com/engine/install/ubuntu/"
docker compose version >/dev/null 2>&1 || die "Нужен плагин docker compose v2 (пакет docker-compose-plugin)."
docker info >/dev/null 2>&1 || die "Нет доступа к Docker daemon. Добавьте пользователя в группу: sudo usermod -aG docker \$USER и перелогиньтесь."

if [[ ! -f .env ]]; then
  say "Создаю .env из .env.example"
  cp .env.example .env
  secret=$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
  sed -i "s/^HUB_SECRET=.*/HUB_SECRET=${secret}/" .env
  master=$(openssl rand -base64 32 2>/dev/null || head -c 32 /dev/urandom | base64)
  sed -i "s|^MASTER_ENCRYPTION_KEY=.*|MASTER_ENCRYPTION_KEY=${master}|" .env
fi

# Ключ GigaChat спрашиваем только если GigaChat реально выбран и ключа нет.
# Выбранный вручную провайдер (anthropic, none, local) скрипт никогда не перезаписывает.
llm=$(grep -E '^LLM_PROVIDER=' .env | tail -1 | cut -d= -f2- | tr -d '"[:space:]')
emb=$(grep -E '^EMBEDDINGS_PROVIDER=' .env | tail -1 | cut -d= -f2- | tr -d '"[:space:]')
if { [[ "$llm" == "gigachat" ]] || [[ "$emb" == "gigachat" ]]; } && ! grep -qE '^GIGACHAT_AUTH_KEY=.+' .env; then
  read -r -p "Ключ авторизации GigaChat (Enter — пропустить): " key || true
  if [[ -n "${key:-}" ]]; then
    sed -i "s|^GIGACHAT_AUTH_KEY=.*|GIGACHAT_AUTH_KEY=${key}|" .env
  else
    [[ "$llm" == "gigachat" ]] && sed -i "s/^LLM_PROVIDER=.*/LLM_PROVIDER=none/" .env && llm=none
    [[ "$emb" == "gigachat" ]] && sed -i "s/^EMBEDDINGS_PROVIDER=.*/EMBEDDINGS_PROVIDER=local/" .env && emb=local
    say "GigaChat пропущен: LLM_PROVIDER=${llm}, EMBEDDINGS_PROVIDER=${emb}. Для Claude: LLM_PROVIDER=anthropic + ANTHROPIC_API_KEY в .env"
  fi
fi
if [[ "$llm" == "anthropic" ]] && ! grep -qE '^ANTHROPIC_API_KEY=.+' .env; then
  read -r -p "Ключ Anthropic (console.anthropic.com, Enter — пропустить): " akey || true
  [[ -n "${akey:-}" ]] && sed -i "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${akey}|" .env
fi

mkdir -p certs
if [[ ! -f certs/russian_trusted_root_ca.pem ]]; then
  bash scripts/get-gigachat-cert.sh || say "Сертификат не скачан — остаётся GIGACHAT_VERIFY_SSL=false"
fi

say "Сборка и запуск контейнеров"
docker compose up -d --build

say "Жду готовности API…"
for _ in $(seq 1 60); do
  if curl -fsS http://localhost:8000/health >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -fsS http://localhost:8000/health && echo

admin_pw=$(grep -E '^BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
demo_pw=$(grep -E '^DEMO_PASSWORD=' .env | cut -d= -f2-)
cat <<EOF

  Web-интерфейс:  http://localhost:${WEB_PORT:-3000}
  Swagger (API):  http://localhost:8000/docs
  Вход: admin / ${admin_pw:-admin123} (администратор платформы)
        secops, ivan.petrov, maria.ivanova, guest, owner / ${demo_pw:-demo123}
  Ключ агента для REST/MCP: rh_demo_assistant (+ X-On-Behalf-Of: <пользователь>)

EOF
