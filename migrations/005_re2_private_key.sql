-- Go RE2 rejects repeat counts above 1000. Keep the private-key guard linear
-- while allowing keys larger than 8192 bytes and preserving end-of-chunk protection.
UPDATE dlp_rules
SET pattern_re2 = '-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]+PRIVATE KEY-----|$)',
    updated_at = now()
WHERE flag_code = 'SECRETS_PRIV_KEY'
  AND owner_scope_doc_id IS NULL;
