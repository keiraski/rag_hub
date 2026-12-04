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

var _ ports.ACLRepository = (*ACLRepo)(nil)

// ACLRepo manages 2-level RBAC allow/deny rules in PostgreSQL.
type ACLRepo struct {
	pool *pgxpool.Pool
}

// NewACLRepo constructs an ACLRepo.
func NewACLRepo(pool *pgxpool.Pool) *ACLRepo {
	return &ACLRepo{pool: pool}
}

const aclSelectSQL = `
	SELECT id::text, subject_type, subject_id::text, resource_type, resource_id::text,
	       actions, effect, COALESCE(granted_by::text, ''), created_at
	FROM acl_rules`

func (r *ACLRepo) ListAll(ctx context.Context) ([]entity.ACLRule, error) {
	return r.queryMany(ctx, aclSelectSQL+` ORDER BY created_at DESC`)
}

func (r *ACLRepo) ListForSubject(ctx context.Context, userID string, roleIDs []string) ([]entity.ACLRule, error) {
	return r.queryMany(ctx, aclSelectSQL+`
		WHERE (subject_type = 'user' AND subject_id = $1::uuid)
		   OR (subject_type = 'role' AND (
		        subject_id::text = ANY($2::text[])
		        OR subject_id IN (SELECT id FROM roles WHERE name = ANY($2::text[]))
		   ))`,
		userID, nonNilSlice(roleIDs))
}

func (r *ACLRepo) GetByID(ctx context.Context, id string) (entity.ACLRule, error) {
	var rule entity.ACLRule
	err := r.pool.QueryRow(ctx, aclSelectSQL+` WHERE id = $1::uuid`, id).Scan(
		&rule.ID, &rule.SubjectType, &rule.SubjectID, &rule.ResourceType,
		&rule.ResourceID, &rule.Actions, &rule.Effect, &rule.GrantedBy, &rule.CreatedAt,
	)
	if err != nil {
		return entity.ACLRule{}, fmt.Errorf("postgres.ACLRepo.GetByID: %w", err)
	}
	return rule, nil
}

func (r *ACLRepo) Create(ctx context.Context, rule entity.ACLRule) (entity.ACLRule, error) {
	if rule.ID == "" {
		rule.ID = uuid.NewString()
	}
	subjectID, err := r.resolveSubjectID(ctx, rule.SubjectType, rule.SubjectID)
	if err != nil {
		return entity.ACLRule{}, err
	}
	var grantedBy *string
	if rule.GrantedBy != "" {
		grantedBy = &rule.GrantedBy
	}
	var out entity.ACLRule
	err = r.pool.QueryRow(ctx, `
		INSERT INTO acl_rules (id, subject_type, subject_id, resource_type, resource_id, actions, effect, granted_by)
		VALUES ($1::uuid, $2, $3::uuid, $4, $5::uuid, $6::text[], $7, $8::uuid)
		ON CONFLICT (subject_type, subject_id, resource_type, resource_id, effect) DO UPDATE
		SET actions = EXCLUDED.actions, granted_by = EXCLUDED.granted_by
		RETURNING id::text, subject_type, subject_id::text, resource_type, resource_id::text,
		          actions, effect, COALESCE(granted_by::text, ''), created_at`,
		rule.ID, rule.SubjectType, subjectID, rule.ResourceType, rule.ResourceID,
		nonNilSlice(rule.Actions), rule.Effect, grantedBy,
	).Scan(
		&out.ID, &out.SubjectType, &out.SubjectID, &out.ResourceType,
		&out.ResourceID, &out.Actions, &out.Effect, &out.GrantedBy, &out.CreatedAt,
	)
	if err != nil {
		return entity.ACLRule{}, fmt.Errorf("postgres.ACLRepo.Create: %w", err)
	}
	return out, nil
}

func (r *ACLRepo) Update(ctx context.Context, rule entity.ACLRule) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE acl_rules SET actions = $2::text[], effect = $3 WHERE id = $1::uuid`,
		rule.ID, nonNilSlice(rule.Actions), rule.Effect)
	if err != nil {
		return fmt.Errorf("postgres.ACLRepo.Update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.ACLRepo.Update: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *ACLRepo) Delete(ctx context.Context, id string) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM acl_rules WHERE id = $1::uuid`, id)
	if err != nil {
		return fmt.Errorf("postgres.ACLRepo.Delete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.ACLRepo.Delete: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *ACLRepo) resolveSubjectID(ctx context.Context, subjectType, subjectRef string) (string, error) {
	if _, err := uuid.Parse(subjectRef); err == nil {
		return subjectRef, nil
	}
	if subjectType != "role" {
		return "", fmt.Errorf("postgres.ACLRepo: invalid subject UUID %q", subjectRef)
	}
	var id string
	if err := r.pool.QueryRow(ctx, `SELECT id::text FROM roles WHERE name = $1`, subjectRef).Scan(&id); err != nil {
		return "", fmt.Errorf("postgres.ACLRepo: lookup role %q: %w", subjectRef, err)
	}
	return id, nil
}

func (r *ACLRepo) queryMany(ctx context.Context, query string, args ...any) ([]entity.ACLRule, error) {
	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres.ACLRepo.queryMany: %w", err)
	}
	defer rows.Close()

	var out []entity.ACLRule
	for rows.Next() {
		var rule entity.ACLRule
		if err := rows.Scan(
			&rule.ID, &rule.SubjectType, &rule.SubjectID, &rule.ResourceType,
			&rule.ResourceID, &rule.Actions, &rule.Effect, &rule.GrantedBy, &rule.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.ACLRepo.queryMany scan: %w", err)
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}
