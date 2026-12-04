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

var _ ports.AgentRepository = (*AgentRepo)(nil)

// AgentRepo manages external AI agent principals and their allowed source scopes.
type AgentRepo struct {
	pool *pgxpool.Pool
}

// NewAgentRepo constructs an AgentRepo.
func NewAgentRepo(pool *pgxpool.Pool) *AgentRepo {
	return &AgentRepo{pool: pool}
}

const agentSelectSQL = `
	SELECT id::text, name, description, api_key_prefix, api_key_hash,
	       COALESCE(allowed_source_ids::text[], '{}'), is_active,
	       COALESCE(created_by::text, ''), last_used_at, created_at
	FROM agents`

func (r *AgentRepo) GetByKeyHash(ctx context.Context, keyHash string) (entity.Agent, error) {
	return r.scanOne(ctx, agentSelectSQL+` WHERE api_key_hash = $1`, keyHash)
}

func (r *AgentRepo) GetByID(ctx context.Context, id string) (entity.Agent, error) {
	return r.scanOne(ctx, agentSelectSQL+` WHERE id = $1::uuid`, id)
}

func (r *AgentRepo) scanOne(ctx context.Context, query string, args ...any) (entity.Agent, error) {
	var a entity.Agent
	err := r.pool.QueryRow(ctx, query, args...).Scan(
		&a.ID, &a.Name, &a.Description, &a.APIKeyPrefix, &a.APIKeyHash,
		&a.AllowedSourceIDs, &a.IsActive, &a.CreatedBy, &a.LastUsedAt, &a.CreatedAt,
	)
	if err != nil {
		return entity.Agent{}, fmt.Errorf("postgres.AgentRepo.scanOne: %w", err)
	}
	return a, nil
}

func (r *AgentRepo) List(ctx context.Context) ([]entity.Agent, error) {
	rows, err := r.pool.Query(ctx, agentSelectSQL+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("postgres.AgentRepo.List: %w", err)
	}
	defer rows.Close()

	var out []entity.Agent
	for rows.Next() {
		var a entity.Agent
		if err := rows.Scan(
			&a.ID, &a.Name, &a.Description, &a.APIKeyPrefix, &a.APIKeyHash,
			&a.AllowedSourceIDs, &a.IsActive, &a.CreatedBy, &a.LastUsedAt, &a.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.AgentRepo.List scan: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *AgentRepo) Create(ctx context.Context, agent entity.Agent) (entity.Agent, error) {
	if agent.ID == "" {
		agent.ID = uuid.NewString()
	}
	var createdBy *string
	if agent.CreatedBy != "" {
		createdBy = &agent.CreatedBy
	}
	var allowedSources []string
	if len(agent.AllowedSourceIDs) > 0 {
		allowedSources = agent.AllowedSourceIDs
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO agents (id, name, description, api_key_prefix, api_key_hash, allowed_source_ids, is_active, created_by)
		VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid[], $7, $8::uuid)`,
		agent.ID, agent.Name, agent.Description, agent.APIKeyPrefix, agent.APIKeyHash,
		allowedSources, agent.IsActive, createdBy)
	if err != nil {
		return entity.Agent{}, fmt.Errorf("postgres.AgentRepo.Create: %w", err)
	}
	return r.GetByID(ctx, agent.ID)
}

func (r *AgentRepo) Update(ctx context.Context, agent entity.Agent) error {
	var allowedSources []string
	if len(agent.AllowedSourceIDs) > 0 {
		allowedSources = agent.AllowedSourceIDs
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE agents
		SET name = $2, description = $3, allowed_source_ids = $4::uuid[], is_active = $5
		WHERE id = $1::uuid`,
		agent.ID, agent.Name, agent.Description, allowedSources, agent.IsActive)
	if err != nil {
		return fmt.Errorf("postgres.AgentRepo.Update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.AgentRepo.Update: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *AgentRepo) RotateKey(ctx context.Context, id, prefix, hash string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE agents SET api_key_prefix = $2, api_key_hash = $3 WHERE id = $1::uuid`,
		id, prefix, hash)
	if err != nil {
		return fmt.Errorf("postgres.AgentRepo.RotateKey: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.AgentRepo.RotateKey: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *AgentRepo) Delete(ctx context.Context, id string) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM agents WHERE id = $1::uuid`, id)
	if err != nil {
		return fmt.Errorf("postgres.AgentRepo.Delete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.AgentRepo.Delete: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *AgentRepo) TouchLastUsed(ctx context.Context, id string) error {
	_, err := r.pool.Exec(ctx, `UPDATE agents SET last_used_at = now() WHERE id = $1::uuid`, id)
	if err != nil {
		return fmt.Errorf("postgres.AgentRepo.TouchLastUsed: %w", err)
	}
	return nil
}
