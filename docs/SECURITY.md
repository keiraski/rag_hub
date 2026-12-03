# RAG Hub — отчёт о безопасности

Версия 0.2 · хакатон 03.12.2026. Все данные в демо — синтетические.

Политика доступа, DLP-маскирование, «Светофор угроз» и аудит реализованы **в ядре платформы** и одинаково
применяются к REST (`/api/v1/*`), MCP (`/mcp`) и веб-консоли: все каналы вызывают одни и те же функции
(`backend/app/api/agent.py`). Агент не имеет собственных прав и не может обойти политику или DLP.

## 1. Модель угроз

| Угроза | Мера | Где в коде |
|---|---|---|
| Агент видит лишнее | у агента нет роли: проверки — от имени пользователя (`X-User-ID`); без пользователя — ничего | `api/deps.py`, `policy.on_behalf` |
| Доступ к закрытым документам | deny-by-default, ACL на источник и документ, **explicit deny wins**, права владельца, проверка в момент запроса | `policy/engine.py`, `policy/service.py` |
| Закрытый фрагмент попадает в выдачу или LLM | список разрешённых `document_id` передаётся внутрь всех каналов поиска (pre-filtering), а не постфильтром | `retrieval/hybrid.py` |
| Администратор читает знания | ACL на `platform_admin`/`security_officer` игнорируется; без отдельной роли — `403 admin_content_isolation` + 🟠 | `policy/engine.py`, `api/agent.py` |
| Утечка факта связи через граф (Graph Inference) | provenance ACL: переход по ребру только если документ-доказательство разрешён | `retrieval/graph.py` |
| ПДн/секреты в выдаче, ответе LLM, заголовках, сущностях | DLP на лету: правила флагов ∪ правила владельца ∪ глобальная страховка; вопрос маскируется до поиска и LLM | `masking/service.py` |
| Неразмеченные чувствительные данные | страховочный контур маскирует всегда и рождает 🟠 (ПДн) / 🔴 (секреты); заявка владельцу на флаг | `alerts.py`, `api/secops.py` |
| Секреты в индексе и графе | поиск, эмбеддинги и извлечение сущностей работают по очищенной копии `search_text` | `ingestion/pipeline.py` |
| Исходные значения в журналах | `dlp_events`, инциденты и аудит хранят только правило, флаг, место и число совпадений | `masking/engine.py: Hit`, `alerts.py` |
| Подбор доступа, prompt-injection | ≥3 отказов за 5 минут → 🔴; детектор инъекций/вытягивания масок → 🔴 | `alerts.py` |
| Кража токенов источников из БД | конфигурация и токены — AES-256-GCM (`MASTER_ENCRYPTION_KEY`), наружу не отдаются | `crypto.py`, `models.Source` |
| Ключи агентов, пароли, сессии | ключи — HMAC-SHA256, пароли — PBKDF2-SHA256 (200k), сессия подписана HMAC и включает хеш пароля | `security.py` |
| Документ удалён, но остался в поиске | `deleted_at` мгновенно исключает документ из всех каналов; физическое удаление через 30 дней | `pipeline.soft_delete`, `lifecycle.py` |
| Критичная утечка в документе | ИБ блокирует документ — он исчезает из выдачи для всех | `api/secops.py` |
| ReDoS в пользовательских regex | модуль `regex` с таймаутом 0,5 с, линтер жадных и вложенных квантификаторов | `masking/engine.py` |
| Path traversal в файловом источнике | путь каталога — только внутри `DEMO_DATA_DIR` | `connectors/files.py` |
| Повышение привилегий в контейнере | api — UID 10001, web — nginx-unprivileged, `no-new-privileges`, Postgres только на 127.0.0.1 | `Dockerfile`, `docker-compose.yml` |

## 2. Роли и разделение обязанностей

| Роль | Источники, пользователи, ключи | ACL и флаги | Содержимое документов | DLP, аудит, Светофор |
|---|---|---|---|---|
| `platform_admin` | полное | на все документы | **запрещено по умолчанию** (только через отдельную роль) | KPI без содержимого |
| `knowledge_owner` | загрузка файлов | свои документы: права, флаги, локальные regex | свои + по ACL | входящие заявки ИБ |
| `security_officer` | нет | заявки владельцам, блокировка документа | **запрещено** | полное: DLP-правила, аудит, Светофор, Denied Demand |
| `user` / роли доступа | нет | нет | строго по `acl_rules` | нет |

Демо-ACL: `employee` — allow на «Wiki компании» и «Загруженные файлы»; `engineer` — allow на все источники и
**deny** на документ «Процедура ротации мастер-ключей» (импорт из YAML-шапки `acl_deny: engineer`). Владелец всех
демо-документов — `owner`. Учётки: `ivan.petrov` (user + employee), `maria.ivanova` (user + engineer),
`guest` (без прав), `secops`, `owner`, `admin`; агент `assistant-bot` — без ролей.

## 3. DLP-правила (стартовый набор) и флаги

| Приоритет | Правило | Флаг | Без флага | Действие → результат |
|---|---|---|---|---|
| 100 | private_key | `SECRETS_PRIV_KEY` | 🔴 | `[PRIVATE_KEY]` |
| 95 | jwt | `SECRETS_JWT` | 🔴 | `[JWT]` |
| 90 | api_key | `SECRETS_API_KEY` | 🔴 | `[API_KEY]` |
| 85 | url_token | `URL_TOKEN` | 🔴 | `[TOKEN]` (только значение) |
| 84 | password | `SECRETS_PASSWORD` | 🔴 | `[PASSWORD]` (только значение) |
| 80 | card_number | `FIN_CARD` | 🔴 | маска хвоста `**** **** **** 1111` (+ проверка Луна) |
| 70 | email | `PII_EMAIL` | 🟠 | `***@***.***` |
| 60 | phone_ru | `PII_PHONE` | 🟠 | `+7 *** ***-**-**` |
| 55 | snils | `PII_SNILS` | 🟠 | `***-***-*** **` |
| 52 | passport_ru | `PII_PASSPORT` | 🟠 | `[PASSPORT]` (только номер, после слова «паспорт») |
| 50 | inn | `PII_INN` | 🟠 | `**********` |
| 40 | ipv4 | `NET_IP` | 🟠 | `[IP]` |

Все пресеты — глобальная страховка (`is_global_safety_net`): маскируют всегда. Флаг на документе означает
«владелец знает о данных» — срабатывание даёт 🟢 вместо 🟠/🔴. Правила владельца (`owner_doc_id`) действуют только
на его документ; удаление правила или снятие флага владельцем — 🟠 `flag_weakened`. Изменения правил применяются к
выдаче сразу, без переиндексации. Отличие от ТЗ в телефоне: `\b` перед `+` не срабатывает, используется
lookbehind `(?<![\w+])`.

## 4. Негативные тесты и результаты

Прогон: `make test` (или `cd backend && pytest -q tests`) — **57 из 57 пройдено** (03.12.2026, SQLite,
офлайн-эмбеддинги, без LLM). Совместимость MCP ранее проверена официальным клиентом MCP Python SDK 2.3.0.

| # | Сценарий (по чек-листу спецификации) | Ожидание | Тест | Итог |
|---|---|---|---|---|
| 1 | Deny-by-default: пользователь без прав через REST и MCP | 0 документов, `policy.decision = deny`, событие в аудите | `test_api::test_deny_by_default`, `test_mcp::test_policy_enforced_over_mcp` | ✅ |
| 2 | Изоляция `platform_admin`: `/retrieve`, `/documents/{id}`, MCP | 403 `admin_content_isolation` + 🟠; с отдельной ролью — доступ | `test_api::test_admin_content_isolation`, `test_mcp::test_admin_key_cannot_read_via_mcp`, `test_policy::test_admin_isolation` | ✅ |
| 3 | Graph Inference: A и C открыты, связаны только через закрытый B | связь из B не раскрывается ни в графе, ни в выдаче | `test_security::test_graph_inference_leakage` | ✅ |
| 4 | Секрет в документе без флага (Safety-Net) | маскируется до выдачи, 🔴 в Светофоре, в журналах исходников нет | `test_security::test_traffic_light_safety_net`, `test_api::test_raw_stored_but_never_leaks` | ✅ |
| 5 | Мягкое удаление | мгновенно исчезает из поиска и API, `purge_after = +30 дней`, восстановление, очистка, аудит сохранён | `test_security::test_soft_delete_restore_and_purge` | ✅ |
| 6 | ReDoS и жадные регулярки | сервер не зависает, предупреждения линтера | `test_masking::test_tester_reports_errors_and_warnings` | ✅ |
| 7 | Denied Demand только для ИБ | пользователь и `platform_admin` — 403 | `test_security::test_denied_demand_only_security` | ✅ |
| 8 | Explicit deny wins | deny на документ сильнее allow на источник; владелец читает | `test_api::test_explicit_deny_wins_over_source_allow`, `test_policy::test_explicit_deny_wins` | ✅ |
| 9 | Агент шире пользователя / без пользователя | права = права пользователя; без пользователя — пусто | `test_policy::test_agent_takes_user_rights`, `test_auth::test_agent_without_user_has_no_rights` | ✅ |
| 10 | Цикл заявки на флаг | ИБ → владелец (1 клик) → инцидент закрыт; ИБ не может применить сам | `test_security::test_flag_request_cycle` | ✅ |
| 11 | Ослабление защиты владельцем; чужой документ | 🟠 `flag_weakened`; чужой — 403 | `test_security::test_owner_weakening_flag_is_orange` | ✅ |
| 12 | Серия отказов и prompt-injection | 🔴 `bruteforce_denied`, 🔴 `injection_probe` | `test_security::test_bruteforce_and_injection` | ✅ |
| 13 | ACL: ИБ меняет матрицу, ACL на изолированную роль, владелец/чужой меняет права документа | 403 / 400 / 201 / 403 | `test_security::test_acl_matrix_and_owner_rules` | ✅ |
| 14 | Блокировка документа ИБ | исчезает из выдачи; админ не может блокировать | `test_security::test_block_document` | ✅ |
| 15 | Токены источников в БД | в `config_encrypted` нет открытого текста, API не отдаёт секрет | `test_security::test_source_config_encrypted` | ✅ |
| 16 | ПДн в выдаче и запросе; новое правило без переиндексации | исходных значений нет; правило действует сразу (вкл. имена сущностей) | `test_api::test_masking_on_the_fly`, `test_api::test_masking_rule_lifecycle` | ✅ |
| 17 | Сессии консоли: неверный пароль, подделка срока, смена пароля | 401, сессия аннулирована | `test_auth::test_login_personas`, `test_auth::test_bad_session_tokens`, `test_auth::test_user_management_by_admin` | ✅ |
| 18 | Недоступность эмбеддингов | `bm25_graph_fallback`, HTTP 200 | `test_security::test_bm25_graph_fallback` | ✅ |
| 19 | MCP: без ключа, неизвестный метод/инструмент, аудит вызовов | 401 / JSON-RPC ошибка / события с `client_id=mcp` | `test_mcp::*` | ✅ |

## 5. Известные ограничения

1. **Сырой текст хранится в БД** (по спецификации): защита — права на уровне БД и сети, том `pgdata`;
   шифрование таблиц на уровне СУБД/диска — задача эксплуатации.
2. **Идентичность пользователя** передаётся агентом в `X-User-ID` и доверяется по ключу агента; OIDC/JWT
   пользователя от внешнего IdP не проверяется. Компрометация ключа агента = доступ в пределах прав любого
   пользователя, от имени которого он может представиться.
3. **DLP только по regex**: ФИО, адреса и ПДн в свободной форме не находятся (нужен NER); правило ИНН даёт ложные
   срабатывания на любые 10/12 цифр.
4. **В облачные LLM** — GigaChat (эмбеддинги и демо-ответ) или Claude (`LLM_PROVIDER=anthropic`, только демо-ответ) —
   уходит очищенный DLP текст, но всё, что не покрыто правилами (ФИО, адреса), уходит как есть; для закрытого
   контура — `LLM_PROVIDER=none` и эмбеддинги `local`.
5. **Сессии консоли без хранения**: точечный отзыв — сменой пароля или блокировкой; токен в localStorage; нет
   SSO и rate limiting (в т. ч. на вход).
6. **Демо-учётки и ключи** (`rh_demo_*`, `demo123`, `admin123`) — только для демо; в продакшене `SEED_DEMO=false`,
   случайные `BOOTSTRAP_ADMIN_*`, `HUB_SECRET`, `MASTER_ENCRYPTION_KEY` (`make setup` генерирует их).
7. **CORS по умолчанию `*`**; для продакшена — список доменов консоли.
8. **Разбор DOCX/PDF** выполняется в процессе API (лимит 20 МБ); изоляция парсеров в отдельный контейнер — следующий
   шаг (в спецификации — `ingestion-worker`).
9. **ACL страниц Notion/репозиториев** не импортируются; права документов задаются в RAG Hub (или YAML-шапкой).
10. **PostgreSQL-специфичные части** (FTS, HNSW) проверяются при запуске в Docker; автотесты — на SQLite.
