#!/usr/bin/env bash
# Первичная настройка RAG Hub на Linux/macOS: проверка Docker, .env, ключ Claude API, запуск.
set -euo pipefail
cd "$(dirname "$0")/.."

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }
# sed -i, совместимый с GNU (Linux) и BSD (macOS)
sedi() { if sed --version >/dev/null 2>&1; then sed -i "$@"; else sed -i '' "$@"; fi; }

command -v docker >/dev/null || die "Docker не установлен. Ubuntu/Debian: https://docs.docker.com/engine/install/ubuntu/"
docker compose version >/dev/null 2>&1 || die "Нужен плагин docker compose v2 (пакет docker-compose-plugin)."
docker info >/dev/null 2>&1 || die "Нет доступа к Docker daemon. Добавьте пользователя в группу: sudo usermod -aG docker \$USER и перелогиньтесь."

if [[ ! -f .env ]]; then
  say "Создаю .env из .env.example"
  cp .env.example .env
  secret=$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
  sedi "s/^HUB_SECRET=.*/HUB_SECRET=${secret}/" .env
  master=$(openssl rand -base64 32 2>/dev/null || head -c 32 /dev/urandom | base64)
  sedi "s|^MASTER_ENCRYPTION_KEY=.*|MASTER_ENCRYPTION_KEY=${master}|" .env
fi

# Ключ Claude API спрашиваем, только если выбран anthropic и ключа нет; выбор провайдера не перезаписываем.
llm=$(grep -E '^LLM_PROVIDER=' .env | tail -1 | cut -d= -f2- | tr -d '"[:space:]')
if [[ "$llm" == "anthropic" ]] && ! grep -qE '^ANTHROPIC_API_KEY=.+' .env; then
  read -r -p "Ключ Claude API (console.anthropic.com → API Keys, Enter — пропустить): " akey || true
  if [[ -n "${akey:-}" ]]; then
    sedi "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${akey}|" .env
  else
    say "Ключ не задан: ответы будут строиться из фрагментов без LLM. Добавьте ANTHROPIC_API_KEY в .env и выполните make restart"
  fi
fi

# demo_data монтируется в контейнер api (UID 10001): при umask 077 он не сможет читать файлы
chmod -R a+rX demo_data 2>/dev/null || true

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
cat <<EOT

  Web-интерфейс:  http://localhost:${WEB_PORT:-3000}
  Swagger (API):  http://localhost:8000/docs     MCP: http://localhost:8000/mcp
  Вход: admin / ${admin_pw:-admin123} (администратор платформы)
        secops, ivan.petrov, maria.ivanova, guest, owner / ${demo_pw:-demo123}
  Ключи агентов для REST/MCP:
    rh_demo_support   — агент со своей ролью employee (права задаёт администратор на токене)
    rh_demo_assistant — агент без роли, действует от имени пользователя (X-User-ID)

EOT
