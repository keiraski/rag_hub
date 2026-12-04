package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
)

// SourceRepo persists data sources and sync job locks in PostgreSQL.
type SourceRepo struct {
	pool *pgxpool.Pool
}

// NewSourceRepo constructs a SourceRepo.
func NewSourceRepo(pool *pgxpool.Pool) *SourceRepo {
	return &SourceRepo{pool: pool}
}

func (r *SourceRepo) GetByID(ctx context.Context, id string) (entity.Source, error) {
	var s entity.Source
	err := r.pool.QueryRow(ctx, `
		SELECT id::text, name, source_type, config_encrypted, COALESCE(sync_schedule, ''),
		       sync_status, sync_progress, last_sync_at, COALESCE(last_error, ''),
		       deleted_at, purge_after, COALESCE(created_by::text, ''), created_at, updated_at
		FROM sources
		WHERE id = $1::uuid`, id).Scan(
		&s.ID, &s.Name, &s.Type, &s.ConfigEncrypted, &s.SyncSchedule,
		&s.SyncStatus, &s.SyncProgress, &s.LastSyncAt, &s.LastError,
		&s.DeletedAt, &s.PurgeAfter, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt,
	)
	if err != nil {
		return entity.Source{}, fmt.Errorf("postgres.SourceRepo.GetByID: %w", err)
	}
	return s, nil
}

func (r *SourceRepo) ListActive(ctx context.Context) ([]entity.Source, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, name, source_type, config_encrypted, COALESCE(sync_schedule, ''),
		       sync_status, sync_progress, last_sync_at, COALESCE(last_error, ''),
		       deleted_at, purge_after, COALESCE(created_by::text, ''), created_at, updated_at
		FROM sources
		WHERE deleted_at IS NULL
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("postgres.SourceRepo.ListActive: %w", err)
	}
	defer rows.Close()

	var out []entity.Source
	for rows.Next() {
		var s entity.Source
		if err := rows.Scan(
			&s.ID, &s.Name, &s.Type, &s.ConfigEncrypted, &s.SyncSchedule,
			&s.SyncStatus, &s.SyncProgress, &s.LastSyncAt, &s.LastError,
			&s.DeletedAt, &s.PurgeAfter, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.SourceRepo.ListActive scan: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *SourceRepo) Create(ctx context.Context, src entity.Source) (entity.Source, error) {
	if src.ID == "" {
		src.ID = uuid.NewString()
	}
	var createdBy *string
	if src.CreatedBy != "" {
		createdBy = &src.CreatedBy
	}
	var sched *string
	if src.SyncSchedule != "" {
		sched = &src.SyncSchedule
	}
	cfgEnc := src.ConfigEncrypted
	if cfgEnc == nil {
		cfgEnc = []byte{}
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO sources (id, name, source_type, config_encrypted, sync_schedule, created_by)
		VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid)`,
		src.ID, src.Name, string(src.Type), cfgEnc, sched, createdBy)
	if err != nil {
		return entity.Source{}, fmt.Errorf("postgres.SourceRepo.Create: %w", err)
	}
	return r.GetByID(ctx, src.ID)
}

func (r *SourceRepo) Update(ctx context.Context, src entity.Source) error {
	var sched *string
	if src.SyncSchedule != "" {
		sched = &src.SyncSchedule
	}
	var cfgEnc []byte
	if len(src.ConfigEncrypted) > 0 {
		cfgEnc = src.ConfigEncrypted
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE sources
		SET name = $2,
		    config_encrypted = COALESCE($3, config_encrypted),
		    sync_schedule = $4,
		    updated_at = now()
		WHERE id = $1::uuid AND deleted_at IS NULL`,
		src.ID, src.Name, cfgEnc, sched)
	if err != nil {
		return fmt.Errorf("postgres.SourceRepo.Update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.SourceRepo.Update: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *SourceRepo) SoftDelete(ctx context.Context, id string, retentionDays int) error {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres.SourceRepo.SoftDelete begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE sources
		SET deleted_at = now(), purge_after = now() + ($2 * INTERVAL '1 day'), updated_at = now()
		WHERE id = $1::uuid AND deleted_at IS NULL`, id, retentionDays); err != nil {
		return fmt.Errorf("postgres.SourceRepo.SoftDelete source: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE documents
		SET deleted_at = COALESCE(deleted_at, now()),
		    purge_after = COALESCE(purge_after, now() + ($2 * INTERVAL '1 day')),
		    updated_at = now()
		WHERE source_id = $1::uuid`, id, retentionDays); err != nil {
		return fmt.Errorf("postgres.SourceRepo.SoftDelete docs: %w", err)
	}
	return tx.Commit(ctx)
}

func (r *SourceRepo) UpdateSyncProgress(ctx context.Context, id, status string, progress int, lastErr string) error {
	var errPtr *string
	if lastErr != "" {
		errPtr = &lastErr
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE sources
		SET sync_status = $2,
		    sync_progress = $3,
		    last_error = $4,
		    last_sync_at = CASE WHEN $2 IN ('ok', 'error') THEN now() ELSE last_sync_at END,
		    updated_at = now()
		WHERE id = $1::uuid`, id, status, progress, errPtr)
	if err != nil {
		return fmt.Errorf("postgres.SourceRepo.UpdateSyncProgress: %w", err)
	}
	return nil
}

func (r *SourceRepo) TryStartSyncJob(ctx context.Context, sourceID, triggerType string) (entity.SyncJob, error) {
	var job entity.SyncJob
	err := r.pool.QueryRow(ctx, `
		INSERT INTO sync_jobs (source_id, status, trigger_type)
		VALUES ($1::uuid, 'running', $2)
		ON CONFLICT (source_id) WHERE status = 'running' DO NOTHING
		RETURNING id::text, source_id::text, status, trigger_type, started_at`,
		sourceID, triggerType).Scan(&job.ID, &job.SourceID, &job.Status, &job.TriggerType, &job.StartedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return entity.SyncJob{}, fmt.Errorf("postgres.TryStartSyncJob: sync already running for source %s", sourceID)
	}
	if err != nil {
		return entity.SyncJob{}, fmt.Errorf("postgres.TryStartSyncJob: %w", err)
	}
	return job, nil
}

func (r *SourceRepo) FinishSyncJob(ctx context.Context, jobID, status string, processed, deleted int, errSummary string) error {
	var errPtr *string
	if errSummary != "" {
		errPtr = &errSummary
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE sync_jobs
		SET status = $2, docs_processed = $3, docs_deleted = $4, error_summary = $5, finished_at = now()
		WHERE id = $1::uuid`, jobID, status, processed, deleted, errPtr)
	if err != nil {
		return fmt.Errorf("postgres.FinishSyncJob: %w", err)
	}
	return nil
}
