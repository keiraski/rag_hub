package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

var _ ports.MonitoringRepository = (*MonitoringRepo)(nil)

// MonitoringRepo serves dashboard KPIs, audit trails, knowledge analytics, and Denied Demand.
type MonitoringRepo struct {
	pool  *pgxpool.Pool
	audit *AuditRepo
}

// NewMonitoringRepo constructs a MonitoringRepo backed by a pgxpool and AuditRepo.
func NewMonitoringRepo(pool *pgxpool.Pool, audit *AuditRepo) *MonitoringRepo {
	if audit == nil {
		audit = NewAuditRepo(pool, nil)
	}
	return &MonitoringRepo{pool: pool, audit: audit}
}

// GetDashboardSummary aggregates audit, latency percentiles, corpus, DLP, and alert KPIs.
func (r *MonitoringRepo) GetDashboardSummary(ctx context.Context, hours int) (entity.DashboardSummary, error) {
	if hours <= 0 {
		hours = 24
	}
	sum := entity.DashboardSummary{
		PeriodHours:        hours,
		RequestsByAgent:    []entity.AgentRequestStat{},
		RequestsByEndpoint: []entity.EndpointRequestStat{},
	}

	if err := r.queryAuditSummary(ctx, hours, &sum); err != nil {
		return entity.DashboardSummary{}, err
	}
	if err := r.queryCorpusSummary(ctx, &sum); err != nil {
		return entity.DashboardSummary{}, err
	}
	if err := r.querySecuritySummary(ctx, hours, &sum); err != nil {
		return entity.DashboardSummary{}, err
	}
	byAgent, err := r.queryRequestsByAgent(ctx, hours)
	if err != nil {
		return entity.DashboardSummary{}, err
	}
	sum.RequestsByAgent = byAgent

	byEndpoint, err := r.queryRequestsByEndpoint(ctx, hours)
	if err != nil {
		return entity.DashboardSummary{}, err
	}
	sum.RequestsByEndpoint = byEndpoint
	return sum, nil
}

func (r *MonitoringRepo) queryAuditSummary(ctx context.Context, hours int, sum *entity.DashboardSummary) error {
	err := r.pool.QueryRow(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE policy_decision = 'allow'),
			COUNT(*) FILTER (WHERE policy_decision = 'partial_deny'),
			COUNT(*) FILTER (WHERE policy_decision = 'deny'),
			COUNT(*) FILTER (WHERE COALESCE(retrieval_strategy, '') = 'bm25_graph_fallback' OR COALESCE(llm_model, '') = 'extractive'),
			COUNT(*) FILTER (WHERE is_no_answer = TRUE),
			COALESCE(AVG(CASE WHEN citations_count > 0 THEN 1.0 ELSE 0.0 END), 0)::float8,
			COALESCE(AVG(CASE WHEN is_no_answer THEN 1.0 ELSE 0.0 END), 0)::float8,
			COUNT(*) FILTER (WHERE feedback = 'helpful'),
			COUNT(*) FILTER (WHERE feedback = 'unhelpful'),
			COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY total_duration_ms), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_duration_ms), 0)::float8
		FROM audit_requests
		WHERE created_at >= now() - ($1 * INTERVAL '1 hour')`, hours).Scan(
		&sum.TotalRequests, &sum.AllowedRequests, &sum.PartialDenyRequests, &sum.DeniedRequests,
		&sum.FallbackRequests, &sum.NoAnswerCount, &sum.CitationsRate, &sum.NoAnswerRate,
		&sum.HelpfulCount, &sum.UnhelpfulCount, &sum.P50LatencyMS, &sum.P95LatencyMS,
	)
	if err != nil {
		return fmt.Errorf("postgres.MonitoringRepo.queryAuditSummary: %w", err)
	}
	return nil
}

func (r *MonitoringRepo) queryCorpusSummary(ctx context.Context, sum *entity.DashboardSummary) error {
	err := r.pool.QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM documents WHERE deleted_at IS NULL),
			(SELECT COUNT(*) FROM documents WHERE deleted_at IS NOT NULL),
			(SELECT COUNT(*) FROM chunks c JOIN documents d ON d.id = c.document_id WHERE d.deleted_at IS NULL),
			(SELECT COUNT(*) FROM sources WHERE deleted_at IS NULL)`).Scan(
		&sum.ActiveDocuments, &sum.DeletedDocuments, &sum.TotalChunks, &sum.ActiveSources,
	)
	if err != nil {
		return fmt.Errorf("postgres.MonitoringRepo.queryCorpusSummary: %w", err)
	}
	return nil
}

func (r *MonitoringRepo) querySecuritySummary(ctx context.Context, hours int, sum *entity.DashboardSummary) error {
	err := r.pool.QueryRow(ctx, `
		SELECT
			COALESCE((SELECT SUM(matches_count) FROM dlp_events WHERE created_at >= now() - ($1 * INTERVAL '1 hour')), 0)::bigint,
			COALESCE((SELECT SUM(matches_count) FROM dlp_events WHERE was_doc_flagged = FALSE AND created_at >= now() - ($1 * INTERVAL '1 hour')), 0)::bigint,
			(SELECT COUNT(*) FROM security_alerts WHERE status IN ('open', 'flag_requested')),
			(SELECT COUNT(*) FROM security_alerts WHERE severity = 'orange' AND created_at >= now() - ($1 * INTERVAL '1 hour')),
			(SELECT COUNT(*) FROM security_alerts WHERE severity = 'red' AND created_at >= now() - ($1 * INTERVAL '1 hour'))`, hours).Scan(
		&sum.DLPTotalMatches, &sum.DLPUnflaggedMatches, &sum.OpenAlerts, &sum.OrangeAlerts, &sum.RedAlerts,
	)
	if err != nil {
		return fmt.Errorf("postgres.MonitoringRepo.querySecuritySummary: %w", err)
	}
	return nil
}

func (r *MonitoringRepo) queryRequestsByAgent(ctx context.Context, hours int) ([]entity.AgentRequestStat, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT COALESCE(a.name, 'direct_jwt') AS agent_name, COUNT(*) AS cnt
		FROM audit_requests ar
		LEFT JOIN agents a ON a.id = ar.agent_id
		WHERE ar.created_at >= now() - ($1 * INTERVAL '1 hour')
		GROUP BY COALESCE(a.name, 'direct_jwt')
		ORDER BY cnt DESC, agent_name ASC
		LIMIT 20`, hours)
	if err != nil {
		return nil, fmt.Errorf("postgres.MonitoringRepo.queryRequestsByAgent: %w", err)
	}
	defer rows.Close()

	out := []entity.AgentRequestStat{}
	for rows.Next() {
		var s entity.AgentRequestStat
		if err := rows.Scan(&s.AgentName, &s.Count); err != nil {
			return nil, fmt.Errorf("postgres.MonitoringRepo.queryRequestsByAgent scan: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *MonitoringRepo) queryRequestsByEndpoint(ctx context.Context, hours int) ([]entity.EndpointRequestStat, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT endpoint, COUNT(*) AS cnt
		FROM audit_requests
		WHERE created_at >= now() - ($1 * INTERVAL '1 hour')
		GROUP BY endpoint
		ORDER BY cnt DESC, endpoint ASC
		LIMIT 20`, hours)
	if err != nil {
		return nil, fmt.Errorf("postgres.MonitoringRepo.queryRequestsByEndpoint: %w", err)
	}
	defer rows.Close()

	out := []entity.EndpointRequestStat{}
	for rows.Next() {
		var s entity.EndpointRequestStat
		if err := rows.Scan(&s.Endpoint, &s.Count); err != nil {
			return nil, fmt.Errorf("postgres.MonitoringRepo.queryRequestsByEndpoint scan: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

const auditRecordSelectCols = `
	SELECT id::text, trace_id::text, COALESCE(agent_id::text, ''), COALESCE(user_id::text, ''),
	       COALESCE(document_id::text, ''), COALESCE(client_id, ''), role_snapshot, endpoint,
	       COALESCE(query_text_redacted, ''), policy_decision, COALESCE(policy_rule_id::text, ''),
	       COALESCE(deny_reason, ''), COALESCE(retrieval_strategy, ''), rerank_applied,
	       chunks_returned, citations_count, top_score, is_no_answer, COALESCE(llm_model, ''),
	       COALESCE(tokens_in, 0), COALESCE(tokens_out, 0), total_duration_ms, spans_ms,
	       COALESCE(feedback, ''), COALESCE(feedback_comment, ''), created_at
	FROM audit_requests`

// ListAuditRecords returns paginated sanitized audit records ordered newest-first.
func (r *MonitoringRepo) ListAuditRecords(ctx context.Context, limit, offset int) ([]entity.AuditRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := r.pool.Query(ctx, auditRecordSelectCols+` ORDER BY created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("postgres.MonitoringRepo.ListAuditRecords: %w", err)
	}
	defer rows.Close()

	out := []entity.AuditRecord{}
	for rows.Next() {
		rec, err := scanAuditRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("postgres.MonitoringRepo.ListAuditRecords scan: %w", err)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetAuditDetail returns an audit record with ONLY permitted document usage events (was_permitted = TRUE) and DLP counts.
func (r *MonitoringRepo) GetAuditDetail(ctx context.Context, id string) (entity.AuditDetail, error) {
	detail := entity.AuditDetail{
		UsageEvents: []entity.DocUsageEvent{},
		DLPEvents:   []entity.DLPEvent{},
	}

	rec, err := scanAuditRecord(r.pool.QueryRow(ctx, auditRecordSelectCols+` WHERE id = $1::uuid`, id))
	if err != nil {
		return entity.AuditDetail{}, fmt.Errorf("postgres.MonitoringRepo.GetAuditDetail record: %w", err)
	}
	detail.Record = rec

	// Zero-Trust isolation: never expose was_permitted = FALSE rows (Denied Demand) outside security_officer endpoint.
	usageRows, err := r.pool.Query(ctx, `
		SELECT request_id::text, COALESCE(document_id::text, ''), document_title_snapshot,
		       COALESCE(source_id::text, ''), COALESCE(chunk_id::text, ''),
		       COALESCE(channel, ''), rank_pos, score, was_permitted
		FROM document_usage_events
		WHERE request_id = $1::uuid AND was_permitted = TRUE
		ORDER BY COALESCE(rank_pos, 999999) ASC, id ASC`, id)
	if err != nil {
		return entity.AuditDetail{}, fmt.Errorf("postgres.MonitoringRepo.GetAuditDetail usage: %w", err)
	}
	defer usageRows.Close()

	for usageRows.Next() {
		var ev entity.DocUsageEvent
		if err := usageRows.Scan(
			&ev.RequestID, &ev.DocumentID, &ev.DocumentTitleSnapshot,
			&ev.SourceID, &ev.ChunkID, &ev.Channel,
			&ev.RankPos, &ev.Score, &ev.WasPermitted,
		); err != nil {
			return entity.AuditDetail{}, fmt.Errorf("postgres.MonitoringRepo.GetAuditDetail usage scan: %w", err)
		}
		detail.UsageEvents = append(detail.UsageEvents, ev)
	}
	if err := usageRows.Err(); err != nil {
		return entity.AuditDetail{}, fmt.Errorf("postgres.MonitoringRepo.GetAuditDetail usage err: %w", err)
	}

	dlpRows, err := r.pool.Query(ctx, `
		SELECT COALESCE(request_id::text, ''), COALESCE(document_id::text, ''),
		       COALESCE(rule_id::text, ''), rule_name, flag_code,
		       stage, action_applied, location, matches_count, was_doc_flagged
		FROM dlp_events
		WHERE request_id = $1::uuid
		ORDER BY id ASC`, id)
	if err != nil {
		return entity.AuditDetail{}, fmt.Errorf("postgres.MonitoringRepo.GetAuditDetail dlp: %w", err)
	}
	defer dlpRows.Close()

	for dlpRows.Next() {
		var ev entity.DLPEvent
		if err := dlpRows.Scan(
			&ev.RequestID, &ev.DocumentID, &ev.RuleID,
			&ev.RuleName, &ev.FlagCode, &ev.Stage,
			&ev.ActionApplied, &ev.Location, &ev.MatchesCount, &ev.WasDocFlagged,
		); err != nil {
			return entity.AuditDetail{}, fmt.Errorf("postgres.MonitoringRepo.GetAuditDetail dlp scan: %w", err)
		}
		detail.DLPEvents = append(detail.DLPEvents, ev)
	}
	if err := dlpRows.Err(); err != nil {
		return entity.AuditDetail{}, fmt.Errorf("postgres.MonitoringRepo.GetAuditDetail dlp err: %w", err)
	}
	return detail, nil
}

// GetDocumentStats aggregates permitted usage frequency and scores for active documents.
func (r *MonitoringRepo) GetDocumentStats(ctx context.Context, hours, limit int) ([]entity.DocumentStatItem, error) {
	if hours <= 0 {
		hours = 24
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.pool.Query(ctx, `
		SELECT d.id::text, d.title, d.source_id::text, s.name,
		       COUNT(*) AS hit_count,
		       COUNT(DISTINCT due.request_id) AS request_count,
		       COALESCE(AVG(due.score), 0)::float8 AS avg_score,
		       MAX(due.created_at) AS last_used_at
		FROM document_usage_events due
		JOIN documents d ON d.id = due.document_id
		JOIN sources s ON s.id = d.source_id
		WHERE due.was_permitted = TRUE
		  AND d.deleted_at IS NULL
		  AND s.deleted_at IS NULL
		  AND due.created_at >= now() - ($1 * INTERVAL '1 hour')
		GROUP BY d.id, d.title, d.source_id, s.name
		ORDER BY hit_count DESC, last_used_at DESC
		LIMIT $2`, hours, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres.MonitoringRepo.GetDocumentStats: %w", err)
	}
	defer rows.Close()

	out := []entity.DocumentStatItem{}
	for rows.Next() {
		var item entity.DocumentStatItem
		if err := rows.Scan(
			&item.DocumentID, &item.Title, &item.SourceID, &item.SourceName,
			&item.HitCount, &item.RequestCount, &item.AvgScore, &item.LastUsedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.MonitoringRepo.GetDocumentStats scan: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetTopics aggregates popular retrieved entities and tags strictly from permitted active document usage.
func (r *MonitoringRepo) GetTopics(ctx context.Context, hours, limit int) ([]entity.TopicStatItem, error) {
	if hours <= 0 {
		hours = 24
	}
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := r.pool.Query(ctx, `
		WITH permitted_docs AS (
			SELECT due.document_id, due.request_id
			FROM document_usage_events due
			JOIN documents d ON d.id = due.document_id
			WHERE due.was_permitted = TRUE
			  AND d.deleted_at IS NULL
			  AND due.created_at >= now() - ($1 * INTERVAL '1 hour')
		),
		entity_topics AS (
			SELECT e.canonical_name AS topic,
			       'entity'::text AS kind,
			       COUNT(DISTINCT pd.request_id) AS request_count,
			       COUNT(*) AS hits
			FROM permitted_docs pd
			JOIN (SELECT DISTINCT entity_id, document_id FROM entity_mentions) em ON em.document_id = pd.document_id
			JOIN entities e ON e.id = em.entity_id
			GROUP BY e.canonical_name
		),
		tag_topics AS (
			SELECT tag AS topic,
			       'tag'::text AS kind,
			       COUNT(DISTINCT pd.request_id) AS request_count,
			       COUNT(*) AS hits
			FROM permitted_docs pd
			JOIN documents d ON d.id = pd.document_id
			CROSS JOIN LATERAL UNNEST(d.tags) AS tag
			WHERE tag <> ''
			GROUP BY tag
		)
		SELECT topic, kind, request_count, hits
		FROM (
			SELECT * FROM entity_topics
			UNION ALL
			SELECT * FROM tag_topics
		) combined
		ORDER BY request_count DESC, hits DESC, topic ASC
		LIMIT $2`, hours, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres.MonitoringRepo.GetTopics: %w", err)
	}
	defer rows.Close()

	out := []entity.TopicStatItem{}
	for rows.Next() {
		var item entity.TopicStatItem
		if err := rows.Scan(&item.Topic, &item.Kind, &item.RequestCount, &item.Hits); err != nil {
			return nil, fmt.Errorf("postgres.MonitoringRepo.GetTopics scan: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetDeadKnowledge lists active documents with zero permitted hits over the lookback period.
func (r *MonitoringRepo) GetDeadKnowledge(ctx context.Context, days, limit int) ([]entity.DeadKnowledgeItem, error) {
	if days <= 0 {
		days = 30
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.pool.Query(ctx, `
		SELECT d.id::text, d.title, d.source_id::text, s.name, d.index_status, d.created_at, d.updated_at
		FROM documents d
		JOIN sources s ON s.id = d.source_id
		WHERE d.deleted_at IS NULL
		  AND s.deleted_at IS NULL
		  AND NOT EXISTS (
			  SELECT 1
			  FROM document_usage_events due
			  WHERE due.document_id = d.id
			    AND due.was_permitted = TRUE
			    AND due.created_at >= now() - ($1 * INTERVAL '1 day')
		  )
		ORDER BY d.updated_at ASC, d.created_at ASC
		LIMIT $2`, days, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres.MonitoringRepo.GetDeadKnowledge: %w", err)
	}
	defer rows.Close()

	out := []entity.DeadKnowledgeItem{}
	for rows.Next() {
		var item entity.DeadKnowledgeItem
		if err := rows.Scan(
			&item.DocumentID, &item.Title, &item.SourceID, &item.SourceName,
			&item.IndexStatus, &item.CreatedAt, &item.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.MonitoringRepo.GetDeadKnowledge scan: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetKnowledgeGaps aggregates non-denied redacted queries with no-answer or low top relevance score.
func (r *MonitoringRepo) GetKnowledgeGaps(ctx context.Context, hours, limit int) ([]entity.KnowledgeGapItem, error) {
	if hours <= 0 {
		hours = 24
	}
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := r.pool.Query(ctx, `
		SELECT query_text_redacted,
		       COUNT(*) AS occurrences,
		       COUNT(*) FILTER (WHERE is_no_answer = TRUE) AS no_answer_count,
		       COALESCE(AVG(top_score), 0)::float8 AS avg_top_score,
		       MAX(created_at) AS last_seen_at
		FROM audit_requests
		WHERE created_at >= now() - ($1 * INTERVAL '1 hour')
		  AND COALESCE(query_text_redacted, '') <> ''
		  AND policy_decision <> 'deny'
		  AND (is_no_answer = TRUE OR COALESCE(top_score, 0) < 0.35)
		GROUP BY query_text_redacted
		ORDER BY occurrences DESC, no_answer_count DESC, last_seen_at DESC
		LIMIT $2`, hours, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres.MonitoringRepo.GetKnowledgeGaps: %w", err)
	}
	defer rows.Close()

	out := []entity.KnowledgeGapItem{}
	for rows.Next() {
		var item entity.KnowledgeGapItem
		if err := rows.Scan(
			&item.QueryText, &item.Occurrences, &item.NoAnswerCount,
			&item.AvgTopScore, &item.LastSeenAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.MonitoringRepo.GetKnowledgeGaps scan: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetDeniedDemand delegates to AuditRepo for security_officer-only denied demand metrics.
func (r *MonitoringRepo) GetDeniedDemand(ctx context.Context, hours, limit int) ([]entity.DeniedDemandItem, error) {
	return r.audit.GetDeniedDemand(ctx, hours, limit)
}

func scanAuditRecord(row interface{ Scan(...any) error }) (entity.AuditRecord, error) {
	var rec entity.AuditRecord
	var spansRaw []byte
	if err := row.Scan(
		&rec.ID, &rec.TraceID, &rec.AgentID, &rec.UserID,
		&rec.DocumentID, &rec.ClientID, &rec.RoleSnapshot, &rec.Endpoint,
		&rec.QueryTextRedacted, &rec.PolicyDecision, &rec.PolicyRuleID,
		&rec.DenyReason, &rec.RetrievalStrategy, &rec.RerankApplied,
		&rec.ChunksReturned, &rec.CitationsCount, &rec.TopScore, &rec.IsNoAnswer, &rec.LLMModel,
		&rec.TokensIn, &rec.TokensOut, &rec.TotalDurationMS, &spansRaw,
		&rec.Feedback, &rec.FeedbackComment, &rec.CreatedAt,
	); err != nil {
		return entity.AuditRecord{}, err
	}
	if len(spansRaw) > 0 {
		_ = json.Unmarshal(spansRaw, &rec.SpansMS)
	}
	if rec.SpansMS == nil {
		rec.SpansMS = map[string]int{}
	}
	if rec.RoleSnapshot == nil {
		rec.RoleSnapshot = []string{}
	}
	return rec, nil
}
