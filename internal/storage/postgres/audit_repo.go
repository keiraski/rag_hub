package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

var _ ports.AuditRecorder = (*AuditRepo)(nil)

// DeniedDemandItem aliases entity.DeniedDemandItem for backward compatibility with Stage 2 handlers.
type DeniedDemandItem = entity.DeniedDemandItem

// AuditRepo persists audit logs, usage telemetry, DLP events, config diffs, and alerts.
type AuditRepo struct {
	pool   *pgxpool.Pool
	alerts *AlertRepo
}

// NewAuditRepo constructs an AuditRepo backed by AlertRepo for alert deduplication.
func NewAuditRepo(pool *pgxpool.Pool, alerts *AlertRepo) *AuditRepo {
	if alerts == nil {
		alerts = NewAlertRepo(pool)
	}
	return &AuditRepo{pool: pool, alerts: alerts}
}

func (r *AuditRepo) RecordRequest(ctx context.Context, rec entity.AuditRecord) error {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	traceID := rec.TraceID
	if _, err := uuid.Parse(traceID); err != nil {
		traceID = uuid.NewString()
	}
	spansBytes, err := json.Marshal(nonNilIntMap(rec.SpansMS))
	if err != nil {
		return fmt.Errorf("postgres.AuditRepo.RecordRequest marshal spans: %w", err)
	}
	_, err = r.pool.Exec(ctx, `
		INSERT INTO audit_requests (
			id, trace_id, agent_id, user_id, document_id, client_id, role_snapshot,
			endpoint, query_text_redacted, policy_decision, policy_rule_id, deny_reason,
			retrieval_strategy, rerank_applied, chunks_returned, citations_count, top_score,
			is_no_answer, llm_model, tokens_in, tokens_out, total_duration_ms, spans_ms
		) VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, $6, $7::text[],
			$8, $9, $10, $11::uuid, $12,
			$13, $14, $15, $16, $17,
			$18, $19, $20, $21, $22, $23::jsonb
		)`,
		rec.ID, traceID, nullableUUID(rec.AgentID), nullableUUID(rec.UserID), nullableUUID(rec.DocumentID),
		nullableText(rec.ClientID), nonNilSlice(rec.RoleSnapshot), rec.Endpoint, nullableText(rec.QueryTextRedacted),
		rec.PolicyDecision, nullableUUID(rec.PolicyRuleID), nullableText(rec.DenyReason),
		nullableText(rec.RetrievalStrategy), rec.RerankApplied, rec.ChunksReturned, rec.CitationsCount,
		rec.TopScore, rec.IsNoAnswer, nullableText(rec.LLMModel), rec.TokensIn, rec.TokensOut,
		rec.TotalDurationMS, string(spansBytes))
	if err != nil {
		return fmt.Errorf("postgres.AuditRepo.RecordRequest: %w", err)
	}
	return nil
}

func (r *AuditRepo) RecordUsage(ctx context.Context, events []entity.DocUsageEvent) error {
	for _, ev := range events {
		if _, err := r.pool.Exec(ctx, `
			INSERT INTO document_usage_events (
				request_id, document_id, document_title_snapshot, source_id, chunk_id,
				channel, rank_pos, score, was_permitted
			) VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5::uuid, $6, $7, $8, $9)`,
			ev.RequestID, nullableUUID(ev.DocumentID), ev.DocumentTitleSnapshot,
			nullableUUID(ev.SourceID), nullableUUID(ev.ChunkID), nullableText(ev.Channel),
			ev.RankPos, ev.Score, ev.WasPermitted); err != nil {
			return fmt.Errorf("postgres.AuditRepo.RecordUsage: %w", err)
		}
	}
	return nil
}

func (r *AuditRepo) RecordDLPEvents(ctx context.Context, events []entity.DLPEvent) error {
	for _, ev := range events {
		if _, err := r.pool.Exec(ctx, `
			INSERT INTO dlp_events (
				request_id, document_id, rule_id, rule_name, flag_code,
				stage, action_applied, location, matches_count, was_doc_flagged
			) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10)`,
			nullableUUID(ev.RequestID), nullableUUID(ev.DocumentID), nullableUUID(ev.RuleID),
			ev.RuleName, ev.FlagCode, ev.Stage, ev.ActionApplied, ev.Location,
			ev.MatchesCount, ev.WasDocFlagged); err != nil {
			return fmt.Errorf("postgres.AuditRepo.RecordDLPEvents: %w", err)
		}
	}
	return nil
}

func (r *AuditRepo) CreateOrDeduplicateAlert(ctx context.Context, alert entity.SecurityAlert) error {
	return r.alerts.CreateOrDeduplicateAlert(ctx, alert)
}

func (r *AuditRepo) UpdateFeedback(ctx context.Context, requestID, feedback, commentRedacted string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE audit_requests SET feedback = $2, feedback_comment = $3 WHERE id = $1::uuid`,
		requestID, feedback, nullableText(commentRedacted))
	if err != nil {
		return fmt.Errorf("postgres.AuditRepo.UpdateFeedback: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.AuditRepo.UpdateFeedback: %w", pgx.ErrNoRows)
	}
	return nil
}

// UpdateLLMTelemetry persists LLM model, token counts, and llm span timing on an audit request.
func (r *AuditRepo) UpdateLLMTelemetry(ctx context.Context, requestID, model string, tokensIn, tokensOut, llmMS int) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE audit_requests
		SET llm_model = $2,
		    tokens_in = $3,
		    tokens_out = $4,
		    total_duration_ms = total_duration_ms + $5,
		    spans_ms = COALESCE(spans_ms, '{}'::jsonb) || jsonb_build_object('llm', $5::int)
		WHERE id = $1::uuid`,
		requestID, nullableText(model), tokensIn, tokensOut, llmMS)
	if err != nil {
		return fmt.Errorf("postgres.AuditRepo.UpdateLLMTelemetry: %w", err)
	}
	return nil
}

// RecordConfigAudit logs administrative ACL/DLP/flag/user configuration changes without secret values.
func (r *AuditRepo) RecordConfigAudit(ctx context.Context, actorUserID, action, targetType, targetID string, diff any) error {
	diffBytes, err := json.Marshal(diff)
	if err != nil {
		diffBytes = []byte("{}")
	}
	_, err = r.pool.Exec(ctx, `
		INSERT INTO config_audit_logs (actor_user_id, action, target_type, target_id, diff_json)
		VALUES ($1::uuid, $2, $3, $4::uuid, $5::jsonb)`,
		nullableUUID(actorUserID), action, targetType, nullableUUID(targetID), string(diffBytes))
	if err != nil {
		return fmt.Errorf("postgres.AuditRepo.RecordConfigAudit: %w", err)
	}
	return nil
}

// GetDeniedDemand aggregates top blocked documents for security_officer visibility only.
func (r *AuditRepo) GetDeniedDemand(ctx context.Context, hours, limit int) ([]DeniedDemandItem, error) {
	if hours <= 0 {
		hours = 24
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := r.pool.Query(ctx, `
		SELECT COALESCE(due.document_id::text, ''), due.document_title_snapshot,
		       COUNT(*) AS denied_count, COUNT(DISTINCT ar.user_id) AS unique_users
		FROM document_usage_events due
		JOIN audit_requests ar ON ar.id = due.request_id
		WHERE due.was_permitted = FALSE
		  AND due.created_at >= now() - ($1 * INTERVAL '1 hour')
		GROUP BY due.document_id, due.document_title_snapshot
		ORDER BY denied_count DESC, MAX(due.created_at) DESC
		LIMIT $2`, hours, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres.AuditRepo.GetDeniedDemand: %w", err)
	}
	defer rows.Close()

	var out []DeniedDemandItem
	for rows.Next() {
		var item DeniedDemandItem
		if err := rows.Scan(&item.DocumentID, &item.Title, &item.DeniedCount, &item.UniqueUsers); err != nil {
			return nil, fmt.Errorf("postgres.AuditRepo.GetDeniedDemand scan: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func nonNilIntMap(m map[string]int) map[string]int {
	if m == nil {
		return map[string]int{}
	}
	return m
}
