package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

var _ ports.DLPRepository = (*DLPRepo)(nil)

// DLPRuleStat aggregates trigger counts for a DLP rule over a lookback period.
type DLPRuleStat struct {
	RuleID         string `json:"rule_id"`
	RuleName       string `json:"rule_name"`
	FlagCode       string `json:"flag_code"`
	TotalMatches   int64  `json:"total_matches"`
	FlaggedMatches int64  `json:"flagged_matches"`
	UnflaggedHits  int64  `json:"unflagged_hits"`
}

// DLPRepo manages RE2 DLP rules and hit statistics in PostgreSQL.
type DLPRepo struct {
	pool *pgxpool.Pool
}

// NewDLPRepo constructs a DLPRepo.
func NewDLPRepo(pool *pgxpool.Pool) *DLPRepo {
	return &DLPRepo{pool: pool}
}

const dlpSelectSQL = `
	SELECT id::text, name, flag_code, pattern_re2, regex_flags, scope, action,
	       COALESCE(label_text, ''), is_global_safety_net, severity_if_unflagged,
	       validate_checksum, priority, exceptions, COALESCE(owner_scope_doc_id::text, ''),
	       is_enabled, COALESCE(created_by::text, ''), updated_at
	FROM dlp_rules`

func (r *DLPRepo) ListEnabled(ctx context.Context) ([]entity.DLPRule, error) {
	return r.queryMany(ctx, dlpSelectSQL+` WHERE is_enabled = TRUE ORDER BY priority ASC, name ASC`)
}

func (r *DLPRepo) ListAll(ctx context.Context) ([]entity.DLPRule, error) {
	return r.queryMany(ctx, dlpSelectSQL+` ORDER BY priority ASC, name ASC`)
}

func (r *DLPRepo) GetByID(ctx context.Context, id string) (entity.DLPRule, error) {
	var rule entity.DLPRule
	var scopeStr, actionStr string
	err := r.pool.QueryRow(ctx, dlpSelectSQL+` WHERE id = $1::uuid`, id).Scan(
		&rule.ID, &rule.Name, &rule.FlagCode, &rule.PatternRE2, &rule.RegexFlags,
		&scopeStr, &actionStr, &rule.LabelText, &rule.IsGlobalSafetyNet,
		&rule.SeverityIfUnflagged, &rule.ValidateChecksum, &rule.Priority,
		&rule.Exceptions, &rule.OwnerScopeDocID, &rule.IsEnabled, &rule.CreatedBy, &rule.UpdatedAt,
	)
	if err != nil {
		return entity.DLPRule{}, fmt.Errorf("postgres.DLPRepo.GetByID: %w", err)
	}
	rule.Scope = entity.DLPScope(scopeStr)
	rule.Action = entity.DLPAction(actionStr)
	return rule, nil
}

func (r *DLPRepo) Create(ctx context.Context, rule entity.DLPRule) (entity.DLPRule, error) {
	if rule.ID == "" {
		rule.ID = uuid.NewString()
	}
	if rule.Scope == "" {
		rule.Scope = entity.DLPScopeBoth
	}
	if rule.SeverityIfUnflagged == "" {
		rule.SeverityIfUnflagged = "orange"
	}
	var labelPtr, ownerDocPtr, createdByPtr *string
	if rule.LabelText != "" {
		labelPtr = &rule.LabelText
	}
	if rule.OwnerScopeDocID != "" {
		ownerDocPtr = &rule.OwnerScopeDocID
		rule.IsGlobalSafetyNet = false
	}
	if rule.CreatedBy != "" {
		createdByPtr = &rule.CreatedBy
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO dlp_rules (
			id, name, flag_code, pattern_re2, regex_flags, scope, action, label_text,
			is_global_safety_net, severity_if_unflagged, validate_checksum, priority,
			exceptions, owner_scope_doc_id, is_enabled, created_by
		) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::text[], $14::uuid, $15, $16::uuid)`,
		rule.ID, rule.Name, rule.FlagCode, rule.PatternRE2, rule.RegexFlags,
		string(rule.Scope), string(rule.Action), labelPtr, rule.IsGlobalSafetyNet,
		rule.SeverityIfUnflagged, rule.ValidateChecksum, rule.Priority,
		nonNilSlice(rule.Exceptions), ownerDocPtr, rule.IsEnabled, createdByPtr)
	if err != nil {
		return entity.DLPRule{}, fmt.Errorf("postgres.DLPRepo.Create: %w", err)
	}
	return r.GetByID(ctx, rule.ID)
}

func (r *DLPRepo) Update(ctx context.Context, rule entity.DLPRule) error {
	var labelPtr *string
	if rule.LabelText != "" {
		labelPtr = &rule.LabelText
	}
	if rule.OwnerScopeDocID != "" {
		rule.IsGlobalSafetyNet = false
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE dlp_rules
		SET name = $2, flag_code = $3, pattern_re2 = $4, regex_flags = $5,
		    scope = $6, action = $7, label_text = $8, is_global_safety_net = $9,
		    severity_if_unflagged = $10, validate_checksum = $11, priority = $12,
		    exceptions = $13::text[], is_enabled = $14, updated_at = now()
		WHERE id = $1::uuid`,
		rule.ID, rule.Name, rule.FlagCode, rule.PatternRE2, rule.RegexFlags,
		string(rule.Scope), string(rule.Action), labelPtr, rule.IsGlobalSafetyNet,
		rule.SeverityIfUnflagged, rule.ValidateChecksum, rule.Priority,
		nonNilSlice(rule.Exceptions), rule.IsEnabled)
	if err != nil {
		return fmt.Errorf("postgres.DLPRepo.Update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.DLPRepo.Update: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *DLPRepo) Delete(ctx context.Context, id string) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM dlp_rules WHERE id = $1::uuid`, id)
	if err != nil {
		return fmt.Errorf("postgres.DLPRepo.Delete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.DLPRepo.Delete: %w", pgx.ErrNoRows)
	}
	return nil
}

// GetRuleStats aggregates DLP redaction counts per rule for DLP Studio.
func (r *DLPRepo) GetRuleStats(ctx context.Context, hours int) ([]DLPRuleStat, error) {
	if hours <= 0 {
		hours = 24
	}
	rows, err := r.pool.Query(ctx, `
		SELECT COALESCE(dr.id::text, ''), COALESCE(dr.name, de.rule_name), COALESCE(dr.flag_code, de.flag_code),
		       COALESCE(SUM(de.matches_count), 0) AS total_matches,
		       COALESCE(SUM(de.matches_count) FILTER (WHERE de.was_doc_flagged), 0) AS flagged_matches,
		       COALESCE(SUM(de.matches_count) FILTER (WHERE NOT de.was_doc_flagged), 0) AS unflagged_hits
		FROM dlp_rules dr
		LEFT JOIN dlp_events de ON de.rule_id = dr.id AND de.created_at >= now() - ($1 * INTERVAL '1 hour')
		GROUP BY dr.id, dr.name, dr.flag_code, de.rule_name, de.flag_code
		ORDER BY total_matches DESC, dr.priority ASC`, hours)
	if err != nil {
		return nil, fmt.Errorf("postgres.DLPRepo.GetRuleStats: %w", err)
	}
	defer rows.Close()

	var out []DLPRuleStat
	for rows.Next() {
		var st DLPRuleStat
		if err := rows.Scan(&st.RuleID, &st.RuleName, &st.FlagCode, &st.TotalMatches, &st.FlaggedMatches, &st.UnflaggedHits); err != nil {
			return nil, fmt.Errorf("postgres.DLPRepo.GetRuleStats scan: %w", err)
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (r *DLPRepo) queryMany(ctx context.Context, query string, args ...any) ([]entity.DLPRule, error) {
	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres.DLPRepo.queryMany: %w", err)
	}
	defer rows.Close()

	var out []entity.DLPRule
	for rows.Next() {
		var rule entity.DLPRule
		var scopeStr, actionStr string
		if err := rows.Scan(
			&rule.ID, &rule.Name, &rule.FlagCode, &rule.PatternRE2, &rule.RegexFlags,
			&scopeStr, &actionStr, &rule.LabelText, &rule.IsGlobalSafetyNet,
			&rule.SeverityIfUnflagged, &rule.ValidateChecksum, &rule.Priority,
			&rule.Exceptions, &rule.OwnerScopeDocID, &rule.IsEnabled, &rule.CreatedBy, &rule.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.DLPRepo.queryMany scan: %w", err)
		}
		rule.Scope = entity.DLPScope(scopeStr)
		rule.Action = entity.DLPAction(actionStr)
		out = append(out, rule)
	}
	return out, rows.Err()
}
