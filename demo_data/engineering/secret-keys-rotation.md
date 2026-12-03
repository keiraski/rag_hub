---
title: Процедура ротации мастер-ключей
flags: SECRETS_PRIV_KEY
acl_deny: engineer
labels: security, keys
---
# Процедура ротации мастер-ключей

Документ с ограниченным доступом: роль engineer явно запрещена (explicit deny), читает только владелец документа.

## Порядок ротации

1. Ротация мастер-ключей шифрования выполняется раз в 90 дней по заявке ИБ.
2. Новый ключ генерируется в HSM, старый остаётся в режиме только расшифровки 30 дней.
3. Резервная копия приватного ключа хранится в сейфе ИБ:

-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDdemoDEMOdemoDEMO
c3ludGhldGljLWtleS1mb3ItZGVtby1vbmx5LW5vdC1hLXJlYWwta2V5
-----END PRIVATE KEY-----

4. После ротации ИБ проверяет журнал использования ключей и закрывает заявку.
