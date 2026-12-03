-- Seed system roles idempotently
INSERT INTO roles (name, description, is_system) VALUES
    ('platform_admin', 'Управление источниками, пользователями, агентами и общими KPI без доступа к контенту', TRUE),
    ('security_officer', 'Управление DLP, матрицей блокировок, Светофором угроз и Denied Demand без доступа к контенту', TRUE),
    ('knowledge_owner', 'Загрузка документов, управление флагами, правами и локальными правилами своих документов', TRUE),
    ('reader', 'Базовый пользователь с доступом строго по выданным acl_rules (deny-by-default)', TRUE)
ON CONFLICT (name) DO NOTHING;

-- Seed 11 default RE2 DLP rules idempotently (with fixed patterns from ARCHITECTURE.md §6.1)
INSERT INTO dlp_rules (name, flag_code, pattern_re2, regex_flags, scope, action, label_text, is_global_safety_net, severity_if_unflagged, validate_checksum, priority, exceptions)
SELECT v.name, v.flag_code, v.pattern_re2, v.regex_flags, v.scope, v.action, v.label_text, v.is_global, v.severity, FALSE, v.priority, v.exceptions
FROM (VALUES
    ('СНИЛС РФ', 'PII_SNILS', '\b\d{3}[- ]\d{3}[- ]\d{3}[ -]?\d{2}\b', '', 'both', 'label', '***-***-*** **', TRUE, 'orange', 20, ARRAY[]::TEXT[]),
    ('Паспорт РФ', 'PII_PASSPORT', '\b\d{2}[ ]\d{2}[ ]?(?:№[ ]?)?\d{6}\b|\b\d{4}[ ]\d{6}\b', '', 'both', 'label', '[PASSPORT]', TRUE, 'orange', 30, ARRAY[]::TEXT[]),
    ('ИНН (10/12 цифр)', 'PII_INN', '\b(?:\d{10}|\d{12})\b', '', 'output', 'label', '**********', TRUE, 'orange', 90, ARRAY[]::TEXT[]),
    ('Телефон РФ', 'PII_PHONE', '(?:^|[^\w+])(\+?[78][ -]?(?:\([0-9]{3}\)|[0-9]{3})[ -]?[0-9]{3}[ -]?[0-9]{2}[ -]?[0-9]{2})\b', '', 'both', 'label', '+7 *** ***-**-**', TRUE, 'orange', 40, ARRAY[]::TEXT[]),
    ('E-mail', 'PII_EMAIL', '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:[A-Za-z]{2,}|xn--[A-Za-z0-9-]{2,})\b', '', 'both', 'label', '***@***.***', TRUE, 'orange', 50, ARRAY['git@github.com']::TEXT[]),
    ('Банковская карта', 'FIN_CARD', '\b(?:\d[ -]?){12,18}\d\b', '', 'both', 'mask_tail', '[CARD_TAIL]', TRUE, 'red', 15, ARRAY[]::TEXT[]),
    ('JWT-токен', 'SECRETS_JWT', '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b', '', 'both', 'label', '[JWT_TOKEN]', TRUE, 'red', 10, ARRAY[]::TEXT[]),
    ('API-ключ / токен', 'SECRETS_API_KEY', '\b(?:sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}|gh[pou]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16})\b', '', 'both', 'label', '[API_KEY]', TRUE, 'red', 10, ARRAY[]::TEXT[]),
    ('Приватный ключ PEM', 'SECRETS_PRIV_KEY', '-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{0,8192}?(?:-----END [A-Z ]+PRIVATE KEY-----|$)', '', 'both', 'label', '[PRIVATE_KEY]', TRUE, 'red', 5, ARRAY[]::TEXT[]),
    ('IPv4-адрес', 'NET_IP', '\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b', '', 'output', 'label', '[IP_ADDRESS]', TRUE, 'orange', 80, ARRAY['127.0.0.1','0.0.0.0']::TEXT[]),
    ('URL с токеном/паролем', 'URL_TOKEN', '\b(?:token|api_key|secret|password|access_token)=[^&\s)"''<>]+', 'i', 'both', 'label', '[URL_SECRET_REDACTED]', TRUE, 'red', 12, ARRAY[]::TEXT[])
) AS v(name, flag_code, pattern_re2, regex_flags, scope, action, label_text, is_global, severity, priority, exceptions)
WHERE NOT EXISTS (
    SELECT 1 FROM dlp_rules r WHERE r.name = v.name AND r.owner_scope_doc_id IS NULL
);
