---
title: Процедура ротации мастер-ключей
classification: secret
labels: security, keys
---
# Процедура ротации мастер-ключей

Документ уровня «secret»: доступен только владельцам знаний и группе ИБ.

## Порядок ротации

1. Ротация мастер-ключей шифрования выполняется раз в 90 дней по заявке ИБ.
2. Новый ключ генерируется в HSM, старый остаётся в режиме только расшифровки 30 дней.
3. Резервная копия приватного ключа хранится в сейфе ИБ:

-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDdemoDEMOdemoDEMO
c3ludGhldGljLWtleS1mb3ItZGVtby1vbmx5LW5vdC1hLXJlYWwta2V5
-----END PRIVATE KEY-----

4. После ротации ИБ проверяет журнал использования ключей и закрывает заявку.
