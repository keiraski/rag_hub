package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
)

// DocumentRepo manages documents, versions, chunks, graph persistence, and 30-day purge.
type DocumentRepo struct {
	pool *pgxpool.Pool
}

// NewDocumentRepo constructs a DocumentRepo.
func NewDocumentRepo(pool *pgxpool.Pool) *DocumentRepo {
	return &DocumentRepo{pool: pool}
}

func (r *DocumentRepo) GetByID(ctx context.Context, id string) (entity.Document, error) {
	return r.scanOne(ctx, `
		SELECT id::text, source_id::text, external_id, title, mime_type, COALESCE(source_url, ''),
		       owner_id::text, current_version, COALESCE(current_version_id::text, ''),
		       sensitivity_flags, tags, index_status, COALESCE(index_error, ''),
		       deleted_at, purge_after, created_at, updated_at
		FROM documents WHERE id = $1::uuid`, id)
}

func (r *DocumentRepo) GetByExternalID(ctx context.Context, sourceID, externalID string) (entity.Document, error) {
	return r.scanOne(ctx, `
		SELECT id::text, source_id::text, external_id, title, mime_type, COALESCE(source_url, ''),
		       owner_id::text, current_version, COALESCE(current_version_id::text, ''),
		       sensitivity_flags, tags, index_status, COALESCE(index_error, ''),
		       deleted_at, purge_after, created_at, updated_at
		FROM documents WHERE source_id = $1::uuid AND external_id = $2`, sourceID, externalID)
}

func (r *DocumentRepo) scanOne(ctx context.Context, query string, args ...any) (entity.Document, error) {
	var d entity.Document
	err := r.pool.QueryRow(ctx, query, args...).Scan(
		&d.ID, &d.SourceID, &d.ExternalID, &d.Title, &d.MimeType, &d.SourceURL,
		&d.OwnerID, &d.CurrentVersion, &d.CurrentVersionID,
		&d.SensitivityFlags, &d.Tags, &d.IndexStatus, &d.IndexError,
		&d.DeletedAt, &d.PurgeAfter, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return entity.Document{}, fmt.Errorf("postgres.DocumentRepo.scanOne: %w", err)
	}
	return d, nil
}

func (r *DocumentRepo) GetVersion(ctx context.Context, docID string, versionNum int) (entity.DocumentVersion, error) {
	var v entity.DocumentVersion
	var metaBytes []byte
	query := `
		SELECT dv.id::text, dv.document_id::text, dv.version_num, dv.content_sha256, dv.raw_content, dv.metadata_json, dv.created_at
		FROM document_versions dv
		WHERE dv.document_id = $1::uuid`
	args := []any{docID}
	if versionNum > 0 {
		query += ` AND dv.version_num = $2`
		args = append(args, versionNum)
	} else {
		query += ` ORDER BY dv.version_num DESC LIMIT 1`
	}
	if err := r.pool.QueryRow(ctx, query, args...).Scan(
		&v.ID, &v.DocumentID, &v.VersionNum, &v.ContentSHA256, &v.RawContent, &metaBytes, &v.CreatedAt,
	); err != nil {
		return entity.DocumentVersion{}, fmt.Errorf("postgres.DocumentRepo.GetVersion: %w", err)
	}
	var meta struct {
		Pages []entity.PageSpan `json:"pages"`
	}
	if len(metaBytes) > 0 {
		_ = json.Unmarshal(metaBytes, &meta)
		v.Pages = meta.Pages
	}
	return v, nil
}

func (r *DocumentRepo) ListVersions(ctx context.Context, docID string) ([]entity.DocumentVersion, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, document_id::text, version_num, content_sha256, created_at
		FROM document_versions WHERE document_id = $1::uuid ORDER BY version_num DESC`, docID)
	if err != nil {
		return nil, fmt.Errorf("postgres.DocumentRepo.ListVersions: %w", err)
	}
	defer rows.Close()

	var out []entity.DocumentVersion
	for rows.Next() {
		var v entity.DocumentVersion
		if err := rows.Scan(&v.ID, &v.DocumentID, &v.VersionNum, &v.ContentSHA256, &v.CreatedAt); err != nil {
			return nil, fmt.Errorf("postgres.DocumentRepo.ListVersions scan: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (r *DocumentRepo) ListMetadata(ctx context.Context, includeDeletedOnly bool) ([]entity.Document, error) {
	cond := "deleted_at IS NULL"
	if includeDeletedOnly {
		cond = "deleted_at IS NOT NULL"
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, source_id::text, external_id, title, mime_type, COALESCE(source_url, ''),
		       owner_id::text, current_version, COALESCE(current_version_id::text, ''),
		       sensitivity_flags, tags, index_status, COALESCE(index_error, ''),
		       deleted_at, purge_after, created_at, updated_at
		FROM documents WHERE `+cond+` ORDER BY updated_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("postgres.DocumentRepo.ListMetadata: %w", err)
	}
	defer rows.Close()

	var out []entity.Document
	for rows.Next() {
		var d entity.Document
		if err := rows.Scan(
			&d.ID, &d.SourceID, &d.ExternalID, &d.Title, &d.MimeType, &d.SourceURL,
			&d.OwnerID, &d.CurrentVersion, &d.CurrentVersionID,
			&d.SensitivityFlags, &d.Tags, &d.IndexStatus, &d.IndexError,
			&d.DeletedAt, &d.PurgeAfter, &d.CreatedAt, &d.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres.DocumentRepo.ListMetadata scan: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (r *DocumentRepo) UpdateFlags(ctx context.Context, docID string, flags []string) error {
	_, err := r.pool.Exec(ctx, `UPDATE documents SET sensitivity_flags = $2, updated_at = now() WHERE id = $1::uuid`, docID, nonNilSlice(flags))
	return err
}

func (r *DocumentRepo) SoftDelete(ctx context.Context, docID string, retentionDays int) error {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE documents
		SET deleted_at = now(), purge_after = now() + ($2 * INTERVAL '1 day'), updated_at = now()
		WHERE id = $1::uuid AND deleted_at IS NULL`, docID, retentionDays)
	return err
}

func (r *DocumentRepo) SoftDeleteMissing(ctx context.Context, sourceID string, activeExternalIDs []string, retentionDays int) (int, error) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE documents
		SET deleted_at = now(), purge_after = now() + ($3 * INTERVAL '1 day'), updated_at = now()
		WHERE source_id = $1::uuid
		  AND deleted_at IS NULL
		  AND NOT (external_id = ANY($2::text[]))`,
		sourceID, nonNilSlice(activeExternalIDs), retentionDays)
	if err != nil {
		return 0, fmt.Errorf("postgres.SoftDeleteMissing: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (r *DocumentRepo) Restore(ctx context.Context, docID string) error {
	_, err := r.pool.Exec(ctx, `UPDATE documents SET deleted_at = NULL, purge_after = NULL, updated_at = now() WHERE id = $1::uuid`, docID)
	return err
}

func (r *DocumentRepo) PurgeExpired(ctx context.Context) (entity.PurgeResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return entity.PurgeResult{}, fmt.Errorf("postgres.PurgeExpired begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var res entity.PurgeResult
	tagDocs, err := tx.Exec(ctx, `DELETE FROM documents WHERE deleted_at IS NOT NULL AND purge_after <= now()`)
	if err != nil {
		return res, fmt.Errorf("postgres.PurgeExpired docs: %w", err)
	}
	res.PurgedDocuments = int(tagDocs.RowsAffected())

	tagSrc, err := tx.Exec(ctx, `DELETE FROM sources WHERE deleted_at IS NOT NULL AND purge_after <= now()`)
	if err != nil {
		return res, fmt.Errorf("postgres.PurgeExpired sources: %w", err)
	}
	res.PurgedSources = int(tagSrc.RowsAffected())

	if _, err := tx.Exec(ctx, `
		DELETE FROM entities e
		WHERE e.alias_of IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM entity_mentions em WHERE em.entity_id = e.alias_of)`); err != nil {
		return res, fmt.Errorf("postgres.PurgeExpired alias entities: %w", err)
	}
	tagEnt, err := tx.Exec(ctx, `
		DELETE FROM entities e
		WHERE e.alias_of IS NULL
		  AND NOT EXISTS (SELECT 1 FROM entity_mentions em WHERE em.entity_id = e.id)`)
	if err != nil {
		return res, fmt.Errorf("postgres.PurgeExpired entities: %w", err)
	}
	res.PrunedEntities = int(tagEnt.RowsAffected())

	tagACL, err := tx.Exec(ctx, `
		DELETE FROM acl_rules a
		WHERE (a.resource_type = 'document' AND NOT EXISTS (SELECT 1 FROM documents d WHERE d.id = a.resource_id))
		   OR (a.resource_type = 'source' AND NOT EXISTS (SELECT 1 FROM sources s WHERE s.id = a.resource_id))`)
	if err != nil {
		return res, fmt.Errorf("postgres.PurgeExpired acls: %w", err)
	}
	res.PrunedACLs = int(tagACL.RowsAffected())

	if err := tx.Commit(ctx); err != nil {
		return res, fmt.Errorf("postgres.PurgeExpired commit: %w", err)
	}
	return res, nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

var _ = uuid.Nil
