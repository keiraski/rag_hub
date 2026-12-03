# RAG Hub — слой знаний для ИИ-агентов

Кейс 1 хакатона 03.12.2026. Единый RAG Hub между источниками знаний (Wiki/Notion, GitHub, файлы) и любыми
ИИ-агентами: единый REST-контракт (OpenAPI 3.1), ролевая политика доступа (deny-by-default), маскирование
чувствительных данных по regex на двух рубежах и мониторинг использования знаний. LLM — **GigaChat**.

- Архитектура, модель данных, роли, маскирование, поток запроса: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Демо-данные (синтетические): [demo_data/](demo_data/README.md)
- Отчёт о безопасности (матрица ролей, regex-правила, негативные тесты, ограничения): [docs/SECURITY.md](docs/SECURITY.md)

## Быстрый старт на Linux (Docker Engine + compose v2)

```bash
git clone https://github.com/keiraski/rag_hub.git && cd rag_hub
make setup      # создаст .env, спросит ключ GigaChat, скачает сертификат НУЦ Минцифры, соберёт и запустит
```

Или вручную: `cp .env.example .env`, вписать `GIGACHAT_AUTH_KEY`, затем `make up` (`docker compose up -d --build`).
Остальные команды: `make help` (`logs`, `down`, `reset` — пересоздать БД с демо-данными, `test`, `dev`).

- **Web-интерфейс: http://localhost:3000** — ключ администратора = `BOOTSTRAP_ADMIN_KEY` из `.env` (кнопка «Ключи»)
- API и Swagger: http://localhost:8000/docs, схема: http://localhost:8000/openapi.json
- Prometheus-метрики: http://localhost:8000/metrics

Без Docker (python3.11+, node 18+): `make dev` — API на SQLite (:8000) + Vite (:5173).

## Веб-интерфейс

| Раздел | Что показывает |
|---|---|
| Чат-ассистент | вопрос от имени выбранного пользователя (агент ∩ пользователь), ответ с цитатами и score, «скрыто политикой», подсветка замаскированных значений, режим «Поиск» с BM25/cos, обратная связь |
| Источники | список и статус синка, загрузка файлов; мастер подключения: тип → авторизация → область → расписание → проверка соединения → синхронизация с прогрессом |
| Каталог знаний | дерево источников, документы, карточка: версии, сущности, фрагменты (админу без права read содержимое скрыто) |
| Политика доступа | редактируемая матрица «роль × источник × действие» с потолком классификации, проверка доступа для агента/пользователя, принципалы, роли, выпуск ключей |
| Маскирование | список правил с вкл/выкл и статистикой, regex-редактор с ошибкой и позицией, тестер «до → после» с подсветкой и предупреждениями, прогон всех правил |
| Мониторинг | KPI объёма/безопасности/качества, динамика по дням, разрезы по агентам/пользователям/источникам, правила, отказы, топ документов, вопросы без ответа |
| Журнал аудита | все события с фильтрами, сквозной просмотр по request_id |

Без ключа GigaChat (или при `LLM_PROVIDER=none`, `EMBEDDINGS_PROVIDER=hash`) всё работает офлайн:
эмбеддинги локальные, ответ строится экстрактивно из найденных фрагментов.

> TLS GigaChat: для демо `GIGACHAT_VERIFY_SSL=false`. Для честной проверки положите `russian_trusted_root_ca.pem`
> в `./certs/` и укажите `GIGACHAT_CA_BUNDLE=/app/certs/russian_trusted_root_ca.pem`.

## Локальный запуск без Docker (SQLite)

```bash
cd backend
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt   # Linux/macOS: .venv/bin/pip
DATABASE_URL=sqlite:///./data/raghub.db .venv/Scripts/uvicorn app.main:app --reload
.venv/Scripts/python -m pytest -q tests
```

## Демо-принципалы и ключи (только для локального демо)

| Принципал | Тип | Роли | Ключ |
|---|---|---|---|
| admin | user | platform_admin (без доступа к содержимому) | `BOOTSTRAP_ADMIN_KEY` из `.env` |
| secops | user | security_officer | `rh_demo_secops` |
| owner | user | knowledge_owner | `rh_demo_owner` |
| assistant-bot | agent | agent, assistant_agent (все источники до confidential) | `rh_demo_assistant` |
| ivan.petrov | user | user, employee (wiki + загрузки до internal) | через агента: `X-On-Behalf-Of` |
| maria.ivanova | user | user, engineer (все источники до confidential) | через агента |
| guest | user | — (deny-by-default) | через агента |

## Контракт для агентов

```bash
# RAG-ответ с цитатами от имени пользователя
curl -s localhost:8000/api/v1/answer -H 'X-API-Key: rh_demo_assistant' -H 'X-On-Behalf-Of: ivan.petrov' \
  -H 'Content-Type: application/json' -d '{"question":"За сколько дней подавать заявку на отпуск?"}'

# Гибридный поиск (BM25 + вектор, RRF, rerank)
curl -s localhost:8000/api/v1/search -H 'X-API-Key: rh_demo_assistant' -H 'X-On-Behalf-Of: maria.ivanova' \
  -H 'Content-Type: application/json' -d '{"query":"архитектура платёжного сервиса","top_k":5}'
```

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/api/v1/me` | эффективные права вызывающего |
| GET | `/api/v1/sources` | доступные источники |
| POST | `/api/v1/search` | поиск: фрагменты, score, ссылки, `hidden_by_policy` |
| GET | `/api/v1/documents/{id}` | документ (замаскированный), 403 при отсутствии прав |
| POST | `/api/v1/answer` | ответ с цитатами (GigaChat) |
| POST | `/api/v1/feedback` | «полезно / не полезно» |
| * | `/api/v1/admin/...` | источники и синк, загрузка файлов, каталог, роли/гранты/ключи, матрица и проверка доступа, правила маскирования и тестер, аудит, метрики |

## MCP-сервер

RAG Hub — MCP-сервер (транспорт Streamable HTTP) по адресу `http://<host>:8000/mcp` (через веб — `:3000/mcp`).
Аутентификация: `X-API-Key: <ключ агента>` или `Authorization: Bearer <ключ>`; `X-On-Behalf-Of: <пользователь>`
сужает права до пересечения агент ∩ пользователь. Политика, маскирование и аудит — те же, что у REST.

Инструменты: `ask_knowledge` (ответ с цитатами), `search_knowledge` (гибридный поиск), `get_document`,
`list_sources`, `whoami`, `submit_feedback`.

```bash
# Claude Code
claude mcp add --transport http rag-hub http://localhost:8000/mcp \
  --header "X-API-Key: rh_demo_assistant" --header "X-On-Behalf-Of: ivan.petrov"
```

Claude Desktop / Cursor и другие клиенты без HTTP-транспорта — через прокси `mcp-remote`:

```json
{
  "mcpServers": {
    "rag-hub": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://localhost:8000/mcp",
               "--header", "X-API-Key:rh_demo_assistant", "--header", "X-On-Behalf-Of:maria.ivanova"]
    }
  }
}
```

Проверка вручную:

```bash
curl -s localhost:8000/mcp -H 'X-API-Key: rh_demo_assistant' -H 'X-On-Behalf-Of: ivan.petrov' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask_knowledge","arguments":{"question":"Как оформить отпуск?"}}}'
```

## Что проверяют тесты (`backend/tests`, 38 тестов)

- маскирование: все пресеты, проверка Луна, приоритеты и пересечения, исключения, действия, тестер (ошибки regex, жадные выражения, ReDoS);
- политика: deny-by-default, потолок классификации, агент ∩ пользователь, администратор без доступа к содержимому;
- сквозные: синхронизация, ответ с цитатами, сотрудник не видит confidential/secret, 403 на прямое чтение,
  401/403 без ключа и для неизвестного пользователя, **нет исходных значений ни в индексе, ни в журнале аудита**,
  жизненный цикл правила маскирования, загрузка и версии (MD, DOCX с таблицей), метрики и обратная связь.

## Статус MVP

- [x] Архитектура, модель данных, docker compose (PostgreSQL + pgvector)
- [x] Коннекторы: файлы (каталог + загрузка PDF/DOCX/MD/TXT/HTML), GitHub (файлы + issues), Notion
- [x] Конвейер: нормализация, чанкинг с перекрытием, маскирование при индексации, эмбеддинги, версии, дедупликация
- [x] Гибридный поиск BM25 + вектор, RRF, rerank, фильтр прав до ранжирования
- [x] GigaChat: OAuth-токен с кешем, chat/completions, embeddings
- [x] Ролевая политика, маскирование (2 рубежа), аудит, метрики, админ-API
- [x] Web-интерфейс: чат с переключением пользователя, мастер источников, каталог, матрица ролей, тестер regex, дашборд, аудит
- [x] Запуск на Linux: `make setup`, docker compose (db + api + web), режим без Docker
- [x] MCP-сервер (`/mcp`, Streamable HTTP) и [отчёт о безопасности](docs/SECURITY.md)
