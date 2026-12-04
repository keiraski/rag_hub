package retrieval

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGStore executes ParadeDB BM25, pgvector HNSW, and Provenance Graph queries against PostgreSQL 17.
type PGStore struct {
	db DBPool
}

// NewPGStore wraps a pgxpool.Pool into a retrieval Store.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	if pool == nil {
		return &PGStore{}
	}
	return &PGStore{db: pgxPoolAdapter{pool: pool}}
}

func newPGStoreWithDB(db DBPool) *PGStore {
	return &PGStore{db: db}
}

type pgxPoolAdapter struct {
	pool *pgxpool.Pool
}

func (a pgxPoolAdapter) QueryRow(ctx context.Context, sql string, args ...any) DBRow {
	return a.pool.QueryRow(ctx, sql, args...)
}

func (a pgxPoolAdapter) Query(ctx context.Context, sql string, args ...any) (DBRows, error) {
	return a.pool.Query(ctx, sql, args...)
}

func (a pgxPoolAdapter) BeginTx(ctx context.Context, txOptions pgx.TxOptions) (DBTx, error) {
	tx, err := a.pool.BeginTx(ctx, txOptions)
	if err != nil {
		return nil, err
	}
	return pgxTxAdapter{tx: tx}, nil
}

type pgxTxAdapter struct {
	tx pgx.Tx
}

func (t pgxTxAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := t.tx.Exec(ctx, sql, arguments...)
	return err
}

func (t pgxTxAdapter) Query(ctx context.Context, sql string, args ...any) (DBRows, error) {
	return t.tx.Query(ctx, sql, args...)
}

func (t pgxTxAdapter) Commit(ctx context.Context) error {
	return t.tx.Commit(ctx)
}

func (t pgxTxAdapter) Rollback(ctx context.Context) error {
	return t.tx.Rollback(ctx)
}

func vectorCastType(dim int) (string, error) {
	switch dim {
	case 384:
		return "vector(384)", nil
	case 768:
		return "vector(768)", nil
	case 1024:
		return "vector(1024)", nil
	case 2560:
		return "halfvec(2560)", nil
	default:
		return "", fmt.Errorf("retrieval: unsupported embedding dimension %d", dim)
	}
}

func formatVectorLiteral(vec []float32) string {
	var b strings.Builder
	b.Grow(len(vec)*8 + 2)
	b.WriteByte('[')
	for i, v := range vec {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(v), 'f', 6, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// CheckVectorCompatibility verifies whether allowed chunks share the active (embedding_model, embedding_dim).
func (s *PGStore) CheckVectorCompatibility(ctx context.Context, allowedDocIDs []string, model string, dim int) (VectorCompat, error) {
	if len(allowedDocIDs) == 0 {
		return VectorCompat{}, nil
	}
	if s.db == nil {
		return VectorCompat{}, errors.New("retrieval.CheckVectorCompatibility: db pool is nil")
	}

	var compat VectorCompat
	err := s.db.QueryRow(ctx, `
		SELECT
			EXISTS (
				SELECT 1 FROM chunks c
				JOIN documents d ON d.id = c.document_id
				WHERE d.deleted_at IS NULL
				  AND c.document_id = ANY($1::uuid[])
				  AND (d.current_version_id IS NULL OR c.version_id = d.current_version_id)
				  AND c.embedding IS NOT NULL
				  AND c.embedding_model = $2
				  AND c.embedding_dim = $3
			) AS has_matching_model,
			EXISTS (
				SELECT 1 FROM chunks c
				JOIN documents d ON d.id = c.document_id
				WHERE d.deleted_at IS NULL
				  AND c.document_id = ANY($1::uuid[])
				  AND (d.current_version_id IS NULL OR c.version_id = d.current_version_id)
				  AND c.embedding IS NOT NULL
				  AND (c.embedding_model <> $2 OR c.embedding_dim <> $3)
			) AS has_other_model,
			EXISTS (
				SELECT 1 FROM chunks c
				JOIN documents d ON d.id = c.document_id
				WHERE d.deleted_at IS NULL
				  AND c.document_id = ANY($1::uuid[])
				  AND (d.current_version_id IS NULL OR c.version_id = d.current_version_id)
			) AS has_any_chunks`,
		allowedDocIDs, model, dim,
	).Scan(&compat.HasMatchingModel, &compat.HasOtherModel, &compat.HasAnyChunks)
	if err != nil {
		return VectorCompat{}, fmt.Errorf("retrieval.CheckVectorCompatibility: %w", err)
	}
	return compat, nil
}

// SearchBM25 runs ParadeDB BM25 search with pre-filtered document ACLs and soft-delete exclusion.
func (s *PGStore) SearchBM25(ctx context.Context, allowedDocIDs []string, query string, limit int) ([]candidateHit, error) {
	if len(allowedDocIDs) == 0 || strings.TrimSpace(query) == "" || limit <= 0 {
		return nil, nil
	}
	if s.db == nil {
		return nil, errors.New("retrieval.SearchBM25: db pool is nil")
	}

	rows, err := s.db.Query(ctx, `
		SELECT c.id::text, c.document_id::text, d.title, c.source_id::text,
		       COALESCE(d.source_url, ''), d.current_version, c.page_number,
		       c.section_path, c.content_text, d.sensitivity_flags, d.updated_at,
		       pdb.score(c.id)::real AS bm25_score
		FROM chunks c
		JOIN documents d ON d.id = c.document_id
		WHERE d.deleted_at IS NULL
		  AND c.document_id = ANY($1::uuid[])
		  AND (d.current_version_id IS NULL OR c.version_id = d.current_version_id)
		  AND c.search_text @@@ pdb.parse($2, lenient => true)
		ORDER BY bm25_score DESC
		LIMIT $3`,
		allowedDocIDs, query, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("retrieval.SearchBM25 query: %w", err)
	}
	defer rows.Close()

	hits, err := scanScoredCandidates(rows, "bm25", -1)
	if err != nil {
		return nil, fmt.Errorf("retrieval.SearchBM25 scan: %w", err)
	}
	return hits, nil
}

// SearchVector runs partial HNSW cosine search inside a read-only transaction with iterative_scan enabled.
func (s *PGStore) SearchVector(
	ctx context.Context,
	allowedDocIDs []string,
	vec []float32,
	model string,
	dim int,
	minSim float32,
	limit int,
) ([]candidateHit, error) {
	if len(allowedDocIDs) == 0 || len(vec) == 0 || limit <= 0 {
		return nil, nil
	}
	if s.db == nil {
		return nil, errors.New("retrieval.SearchVector: db pool is nil")
	}
	castType, err := vectorCastType(dim)
	if err != nil {
		return nil, err
	}
	if len(vec) != dim {
		return nil, fmt.Errorf("retrieval.SearchVector: vector length %d != dim %d", len(vec), dim)
	}

	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("retrieval.SearchVector begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, `SET LOCAL hnsw.iterative_scan = relaxed_order`); err != nil {
		return nil, fmt.Errorf("retrieval.SearchVector set iterative_scan: %w", err)
	}

	sqlQuery := fmt.Sprintf(`
		SELECT c.id::text, c.document_id::text, d.title, c.source_id::text,
		       COALESCE(d.source_url, ''), d.current_version, c.page_number,
		       c.section_path, c.content_text, d.sensitivity_flags, d.updated_at,
		       (1.0 - (c.embedding::%s <=> $1::%s))::real AS sim_score
		FROM chunks c
		JOIN documents d ON d.id = c.document_id
		WHERE d.deleted_at IS NULL
		  AND c.document_id = ANY($2::uuid[])
		  AND (d.current_version_id IS NULL OR c.version_id = d.current_version_id)
		  AND c.embedding IS NOT NULL
		  AND c.embedding_model = $3
		  AND c.embedding_dim = $4
		ORDER BY c.embedding::%s <=> $1::%s ASC
		LIMIT $5`,
		castType, castType, castType, castType,
	)

	rows, err := tx.Query(ctx, sqlQuery, formatVectorLiteral(vec), allowedDocIDs, model, dim, limit)
	if err != nil {
		return nil, fmt.Errorf("retrieval.SearchVector query: %w", err)
	}
	defer rows.Close()

	hits, err := scanScoredCandidates(rows, "vector", minSim)
	if err != nil {
		return nil, fmt.Errorf("retrieval.SearchVector scan: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("retrieval.SearchVector commit: %w", err)
	}
	return hits, nil
}

func scanScoredCandidates(rows DBRows, channel string, minScore float32) ([]candidateHit, error) {
	var hits []candidateHit
	for rows.Next() {
		var h candidateHit
		if err := rows.Scan(
			&h.ChunkID, &h.DocumentID, &h.DocumentTitle, &h.SourceID,
			&h.SourceURL, &h.VersionNum, &h.PageNumber,
			&h.SectionPath, &h.ContentText, &h.SensitivityFlags, &h.UpdatedAt,
			&h.ChannelScore,
		); err != nil {
			return nil, err
		}
		if minScore >= 0 && h.ChannelScore < minScore {
			continue
		}
		h.Channel = channel
		h.Rank = len(hits) + 1
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hits, nil
}
