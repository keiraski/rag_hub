package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"rag-hub/internal/domain/entity"
)

func (r *AlertRepo) ListFlagRequests(ctx context.Context, assignedTo string) ([]entity.FlagRequest, error) {
	query := `
		SELECT id::text, document_id::text, requested_flag, reason, COALESCE(alert_id::text, ''),
		       requested_by::text, assigned_to::text, status, COALESCE(resolved_by::text, ''),
		       COALESCE(resolution_comment, ''), resolved_at, created_at
		FROM flag_requests`
	var args []any
	if assignedTo != "" {
		query += ` WHERE assigned_to = $1::uuid`
		args = append(args, assignedTo)
	}
	query += ` ORDER BY created_at DESC`

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres.AlertRepo.ListFlagRequests: %w", err)
	}
	defer rows.Close()

	var out []entity.FlagRequest
	for rows.Next() {
		var fr entity.FlagRequest
		if err := rows.Scan(
			&fr.ID, &fr.DocumentID, &fr.RequestedFlag, &fr.Reason, &fr.AlertID,
			&fr.RequestedBy, &fr.AssignedTo, &fr.Status, &fr.ResolvedBy,
			&fr.ResolutionComment, &fr.ResolvedAt, &fr.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.AlertRepo.ListFlagRequests scan: %w", err)
		}
		out = append(out, fr)
	}
	return out, rows.Err()
}

func (r *AlertRepo) GetFlagRequest(ctx context.Context, id string) (entity.FlagRequest, error) {
	var fr entity.FlagRequest
	err := r.pool.QueryRow(ctx, `
		SELECT id::text, document_id::text, requested_flag, reason, COALESCE(alert_id::text, ''),
		       requested_by::text, assigned_to::text, status, COALESCE(resolved_by::text, ''),
		       COALESCE(resolution_comment, ''), resolved_at, created_at
		FROM flag_requests WHERE id = $1::uuid`, id).Scan(
		&fr.ID, &fr.DocumentID, &fr.RequestedFlag, &fr.Reason, &fr.AlertID,
		&fr.RequestedBy, &fr.AssignedTo, &fr.Status, &fr.ResolvedBy,
		&fr.ResolutionComment, &fr.ResolvedAt, &fr.CreatedAt,
	)
	if err != nil {
		return entity.FlagRequest{}, fmt.Errorf("postgres.AlertRepo.GetFlagRequest: %w", err)
	}
	return fr, nil
}

func (r *AlertRepo) CreateFlagRequest(ctx context.Context, req entity.FlagRequest) (entity.FlagRequest, error) {
	if req.ID == "" {
		req.ID = uuid.NewString()
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return entity.FlagRequest{}, fmt.Errorf("postgres.AlertRepo.CreateFlagRequest begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	alertPtr := nullableUUID(req.AlertID)
	if _, err := tx.Exec(ctx, `
		INSERT INTO flag_requests (id, document_id, requested_flag, reason, alert_id, requested_by, assigned_to, status)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5::uuid, $6::uuid, $7::uuid, 'pending')`,
		req.ID, req.DocumentID, req.RequestedFlag, req.Reason, alertPtr, req.RequestedBy, req.AssignedTo); err != nil {
		return entity.FlagRequest{}, fmt.Errorf("postgres.AlertRepo.CreateFlagRequest insert: %w", err)
	}
	if req.AlertID != "" {
		if _, err := tx.Exec(ctx, `UPDATE security_alerts SET status = 'flag_requested' WHERE id = $1::uuid AND status = 'open'`, req.AlertID); err != nil {
			return entity.FlagRequest{}, fmt.Errorf("postgres.AlertRepo.CreateFlagRequest alert update: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return entity.FlagRequest{}, fmt.Errorf("postgres.AlertRepo.CreateFlagRequest commit: %w", err)
	}
	return r.GetFlagRequest(ctx, req.ID)
}

func (r *AlertRepo) ResolveFlagRequest(ctx context.Context, id, status, resolvedBy, comment string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres.AlertRepo.ResolveFlagRequest begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var docID, flag, alertID string
	err = tx.QueryRow(ctx, `
		UPDATE flag_requests
		SET status = $2, resolved_by = $3::uuid, resolution_comment = $4, resolved_at = now()
		WHERE id = $1::uuid AND status = 'pending'
		RETURNING document_id::text, requested_flag, COALESCE(alert_id::text, '')`,
		id, status, resolvedBy, comment).Scan(&docID, &flag, &alertID)
	if err != nil {
		return fmt.Errorf("postgres.AlertRepo.ResolveFlagRequest update: %w", err)
	}

	if status == "applied" {
		if _, err := tx.Exec(ctx, `
			UPDATE documents
			SET sensitivity_flags = ARRAY(SELECT DISTINCT x FROM unnest(sensitivity_flags || ARRAY[$2]::text[]) AS x),
			    updated_at = now()
			WHERE id = $1::uuid`, docID, flag); err != nil {
			return fmt.Errorf("postgres.AlertRepo.ResolveFlagRequest add flag: %w", err)
		}
		if alertID != "" {
			if _, err := tx.Exec(ctx, `
				UPDATE security_alerts SET status = 'resolved', resolved_by = $2::uuid, resolved_at = now()
				WHERE id = $1::uuid`, alertID, resolvedBy); err != nil {
				return fmt.Errorf("postgres.AlertRepo.ResolveFlagRequest resolve alert: %w", err)
			}
		}
	}
	return tx.Commit(ctx)
}
