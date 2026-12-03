-- ============================================================================
-- 5. ACCESS CONTROL (RBAC + 2-LEVEL ACL)
-- ============================================================================
CREATE TABLE IF NOT EXISTS acl_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_type TEXT NOT NULL CHECK (subject_type IN ('role', 'user')),
    subject_id UUID NOT NULL,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('source', 'document')),
    resource_id UUID NOT NULL,
    actions TEXT[] NOT NULL,
    effect TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    granted_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (subject_type, subject_id, resource_type, resource_id, effect)
);

CREATE INDEX IF NOT EXISTS idx_acl_subject ON acl_rules (subject_type, subject_id);
CREATE INDEX IF NOT EXISTS idx_acl_resource ON acl_rules (resource_type, resource_id);

-- ============================================================================
-- 6. DLP RULES (RE2), AUDIT, USAGE TELEMETRY AND SECURITY ALERTS
-- ============================================================================
CREATE TABLE IF NOT EXISTS dlp_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    flag_code TEXT NOT NULL,
    pattern_re2 TEXT NOT NULL,
    regex_flags TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT 'both' CHECK (scope IN ('ingestion', 'output', 'both')),
    action TEXT NOT NULL CHECK (action IN ('mask_tail', 'redact', 'label', 'hash')),
    label_text TEXT,
    is_global_safety_net BOOLEAN NOT NULL DEFAULT TRUE,
    severity_if_unflagged TEXT NOT NULL DEFAULT 'orange' CHECK (severity_if_unflagged IN ('orange', 'red')),
    validate_checksum BOOLEAN NOT NULL DEFAULT FALSE,
    priority INT NOT NULL DEFAULT 100,
    exceptions TEXT[] NOT NULL DEFAULT '{}',
    owner_scope_doc_id UUID REFERENCES documents(id) ON DELETE CASCADE,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (owner_scope_doc_id IS NULL OR is_global_safety_net = FALSE),
    CHECK (action <> 'label' OR (label_text IS NOT NULL AND label_text <> ''))
);

CREATE TABLE IF NOT EXISTS audit_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    trace_id UUID NOT NULL,
    agent_id UUID REFERENCES agents(id) ON DELETE SET NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    document_id UUID,
    client_id TEXT,
    role_snapshot TEXT[] NOT NULL,
    endpoint TEXT NOT NULL,
    query_text_redacted TEXT,
    policy_decision TEXT NOT NULL CHECK (policy_decision IN ('allow', 'partial_deny', 'deny')),
    policy_rule_id UUID,
    deny_reason TEXT,
    retrieval_strategy TEXT,
    rerank_applied BOOLEAN NOT NULL DEFAULT FALSE,
    chunks_returned INT NOT NULL DEFAULT 0,
    citations_count INT NOT NULL DEFAULT 0,
    top_score REAL,
    is_no_answer BOOLEAN NOT NULL DEFAULT FALSE,
    llm_model TEXT,
    tokens_in INT DEFAULT 0,
    tokens_out INT DEFAULT 0,
    total_duration_ms INT NOT NULL,
    spans_ms JSONB NOT NULL DEFAULT '{}',
    feedback TEXT CHECK (feedback IN ('helpful', 'unhelpful')),
    feedback_comment TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_requests (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_requests (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_requests (agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_doc_deny ON audit_requests (user_id, document_id, created_at DESC) WHERE policy_decision = 'deny';

CREATE TABLE IF NOT EXISTS document_usage_events (
    id BIGSERIAL PRIMARY KEY,
    request_id UUID NOT NULL REFERENCES audit_requests(id) ON DELETE CASCADE,
    document_id UUID,
    document_title_snapshot TEXT NOT NULL,
    source_id UUID,
    chunk_id UUID,
    channel TEXT CHECK (channel IN ('bm25', 'vector', 'graph', 'direct_get')),
    rank_pos INT,
    score REAL,
    was_permitted BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_doc_usage_doc ON document_usage_events (document_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_doc_usage_denied ON document_usage_events (was_permitted, created_at DESC) WHERE was_permitted = FALSE;

CREATE TABLE IF NOT EXISTS dlp_events (
    id BIGSERIAL PRIMARY KEY,
    request_id UUID REFERENCES audit_requests(id) ON DELETE SET NULL,
    document_id UUID,
    rule_id UUID REFERENCES dlp_rules(id) ON DELETE SET NULL,
    rule_name TEXT NOT NULL,
    flag_code TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (stage IN ('ingestion_scan', 'retrieval_output', 'query_log')),
    action_applied TEXT NOT NULL,
    location TEXT NOT NULL,
    matches_count INT NOT NULL,
    was_doc_flagged BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_dlp_events_rule ON dlp_events (rule_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dlp_events_doc ON dlp_events (document_id, created_at DESC);

CREATE TABLE IF NOT EXISTS security_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    severity TEXT NOT NULL CHECK (severity IN ('green', 'orange', 'red')),
    category TEXT NOT NULL,
    flag_code TEXT,
    document_id UUID,
    user_id UUID,
    agent_id UUID,
    request_id UUID REFERENCES audit_requests(id) ON DELETE SET NULL,
    summary TEXT NOT NULL,
    details_json JSONB NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'flag_requested', 'resolved', 'dismissed')),
    resolved_by UUID REFERENCES users(id),
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity_date ON security_alerts (severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_user_cat ON security_alerts (user_id, category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts (status, created_at DESC);

CREATE TABLE IF NOT EXISTS flag_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    requested_flag TEXT NOT NULL,
    reason TEXT NOT NULL,
    alert_id UUID REFERENCES security_alerts(id) ON DELETE SET NULL,
    requested_by UUID NOT NULL REFERENCES users(id),
    assigned_to UUID NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'rejected')),
    resolved_by UUID REFERENCES users(id),
    resolution_comment TEXT,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS config_audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id UUID,
    diff_json JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
