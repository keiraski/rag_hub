package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

var _ ports.AlertRepository = (*AlertRepo)(nil)

// TrafficLightReport summarizes Green/Orange/Red security posture over a lookback period.
type TrafficLightReport struct {
	PeriodHours     int                    `json:"period_hours"`
	GreenCount      int64                  `json:"green_count"`
	OrangeCount     int64                  `json:"orange_count"`
	RedCount        int64                  `json:"red_count"`
	OpenAlerts      int64                  `json:"open_alerts"`
	PendingFlags    int64                  `json:"pending_flag_requests"`
	RecentAlerts    []entity.SecurityAlert `json:"recent_alerts"`
	GreenBreakdown  map[string]int64       `json:"green_breakdown"`
}

// AlertRepo manages Traffic-Light security alerts, deduplication, and flag_requests.
type AlertRepo struct {
	pool *pgxpool.Pool
}

// NewAlertRepo constructs an AlertRepo.
func NewAlertRepo(pool *pgxpool.Pool) *AlertRepo {
	return &AlertRepo{pool: pool}
}

func (r *AlertRepo) ListAlerts(ctx context.Context, severity, status string, limit int) ([]entity.SecurityAlert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var conds []string
	var args []any
	if severity != "" {
		args = append(args, severity)
		conds = append(conds, fmt.Sprintf("severity = $%d", len(args)))
	}
	if status != "" {
		args = append(args, status)
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	query := fmt.Sprintf(`
		SELECT id::text, severity, category, COALESCE(flag_code, ''), COALESCE(document_id::text, ''),
		       COALESCE(user_id::text, ''), COALESCE(agent_id::text, ''), COALESCE(request_id::text, ''),
		       summary, details_json, status, COALESCE(resolved_by::text, ''), resolved_at, created_at
		FROM security_alerts %s ORDER BY created_at DESC LIMIT $%d`, where, len(args))

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres.AlertRepo.ListAlerts: %w", err)
	}
	defer rows.Close()

	var out []entity.SecurityAlert
	for rows.Next() {
		var a entity.SecurityAlert
		var detailsRaw []byte
		if err := rows.Scan(
			&a.ID, &a.Severity, &a.Category, &a.FlagCode, &a.DocumentID,
			&a.UserID, &a.AgentID, &a.RequestID, &a.Summary, &detailsRaw,
			&a.Status, &a.ResolvedBy, &a.ResolvedAt, &a.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.AlertRepo.ListAlerts scan: %w", err)
		}
		if len(detailsRaw) > 0 {
			_ = json.Unmarshal(detailsRaw, &a.Details)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *AlertRepo) UpdateAlertStatus(ctx context.Context, id, status, resolvedBy string) error {
	var byPtr *string
	if resolvedBy != "" {
		byPtr = &resolvedBy
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE security_alerts
		SET status = $2,
		    resolved_by = CASE WHEN $2 IN ('resolved', 'dismissed') THEN $3::uuid ELSE resolved_by END,
		    resolved_at = CASE WHEN $2 IN ('resolved', 'dismissed') THEN now() ELSE resolved_at END
		WHERE id = $1::uuid`, id, status, byPtr)
	if err != nil {
		return fmt.Errorf("postgres.AlertRepo.UpdateAlertStatus: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.AlertRepo.UpdateAlertStatus: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *AlertRepo) CountRecentDenials(ctx context.Context, userID, docID string, since time.Time) (int, error) {
	var cnt int
	var err error
	if docID != "" {
		err = r.pool.QueryRow(ctx, `
			SELECT COUNT(*) FROM audit_requests
			WHERE user_id = $1::uuid AND document_id = $2::uuid AND policy_decision = 'deny' AND created_at >= $3`,
			userID, docID, since).Scan(&cnt)
	} else {
		err = r.pool.QueryRow(ctx, `
			SELECT COUNT(*) FROM audit_requests
			WHERE user_id = $1::uuid AND policy_decision = 'deny' AND created_at >= $2`,
			userID, since).Scan(&cnt)
	}
	if err != nil {
		return 0, fmt.Errorf("postgres.AlertRepo.CountRecentDenials: %w", err)
	}
	return cnt, nil
}

// CreateOrDeduplicateAlert inserts a new alert or updates an active open/flag_requested duplicate.
func (r *AlertRepo) CreateOrDeduplicateAlert(ctx context.Context, alert entity.SecurityAlert) error {
	detailsBytes, err := json.Marshal(nonNilMap(alert.Details))
	if err != nil {
		return fmt.Errorf("postgres.AlertRepo.CreateOrDeduplicateAlert marshal: %w", err)
	}
	docPtr := nullableUUID(alert.DocumentID)
	userPtr := nullableUUID(alert.UserID)
	agentPtr := nullableUUID(alert.AgentID)
	reqPtr := nullableUUID(alert.RequestID)
	flagPtr := nullableText(alert.FlagCode)

	var existingID string
	err = r.pool.QueryRow(ctx, `
		SELECT id::text FROM security_alerts
		WHERE status IN ('open', 'flag_requested')
		  AND severity = $1
		  AND category = $2
		  AND COALESCE(flag_code, '') = COALESCE($3, '')
		  AND document_id IS NOT DISTINCT FROM $4::uuid
		  AND user_id IS NOT DISTINCT FROM $5::uuid
		ORDER BY created_at DESC LIMIT 1`,
		alert.Severity, alert.Category, flagPtr, docPtr, userPtr).Scan(&existingID)
	if err == nil && existingID != "" {
		_, updErr := r.pool.Exec(ctx, `
			UPDATE security_alerts
			SET summary = $2,
			    details_json = $3::jsonb,
			    request_id = COALESCE($4::uuid, request_id)
			WHERE id = $1::uuid`,
			existingID, alert.Summary, string(detailsBytes), reqPtr)
		return updErr
	}
	id := alert.ID
	if id == "" {
		id = uuid.NewString()
	}
	status := alert.Status
	if status == "" {
		status = "open"
	}
	_, err = r.pool.Exec(ctx, `
		INSERT INTO security_alerts (id, severity, category, flag_code, document_id, user_id, agent_id, request_id, summary, details_json, status)
		VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6::uuid, $7::uuid, $8::uuid, $9, $10::jsonb, $11)`,
		id, alert.Severity, alert.Category, flagPtr, docPtr, userPtr, agentPtr, reqPtr, alert.Summary, string(detailsBytes), status)
	if err != nil {
		return fmt.Errorf("postgres.AlertRepo.CreateOrDeduplicateAlert insert: %w", err)
	}
	return nil
}

// GetTrafficLightReport computes Green/Orange/Red counts and recent alerts for a period.
func (r *AlertRepo) GetTrafficLightReport(ctx context.Context, hours int) (TrafficLightReport, error) {
	if hours <= 0 {
		hours = 24
	}
	rep := TrafficLightReport{
		PeriodHours:    hours,
		GreenBreakdown: make(map[string]int64),
	}
	var allowedReqs, flaggedDLP, okSyncs int64
	_ = r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_requests WHERE policy_decision = 'allow' AND created_at >= now() - ($1 * INTERVAL '1 hour')`, hours).Scan(&allowedReqs)
	_ = r.pool.QueryRow(ctx, `SELECT COALESCE(SUM(matches_count), 0) FROM dlp_events WHERE was_doc_flagged = TRUE AND created_at >= now() - ($1 * INTERVAL '1 hour')`, hours).Scan(&flaggedDLP)
	_ = r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM sync_jobs WHERE status = 'ok' AND started_at >= now() - ($1 * INTERVAL '1 hour')`, hours).Scan(&okSyncs)
	rep.GreenBreakdown["allowed_requests"] = allowedReqs
	rep.GreenBreakdown["flagged_dlp_masks"] = flaggedDLP
	rep.GreenBreakdown["successful_syncs"] = okSyncs
	rep.GreenCount = allowedReqs + flaggedDLP + okSyncs

	if err := r.pool.QueryRow(ctx, `
		SELECT COUNT(*) FILTER (WHERE severity = 'orange'),
		       COUNT(*) FILTER (WHERE severity = 'red'),
		       COUNT(*) FILTER (WHERE status IN ('open', 'flag_requested'))
		FROM security_alerts WHERE created_at >= now() - ($1 * INTERVAL '1 hour')`, hours).
		Scan(&rep.OrangeCount, &rep.RedCount, &rep.OpenAlerts); err != nil {
		return TrafficLightReport{}, fmt.Errorf("postgres.AlertRepo.GetTrafficLightReport alerts: %w", err)
	}
	_ = r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM flag_requests WHERE status = 'pending'`).Scan(&rep.PendingFlags)

	alerts, err := r.ListAlerts(ctx, "", "", 50)
	if err != nil {
		return TrafficLightReport{}, err
	}
	rep.RecentAlerts = alerts
	return rep, nil
}

func nullableUUID(val string) *string {
	if val == "" {
		return nil
	}
	if _, err := uuid.Parse(val); err != nil {
		return nil
	}
	return &val
}

func nullableText(val string) *string {
	if val == "" {
		return nil
	}
	return &val
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}
