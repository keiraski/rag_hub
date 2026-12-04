package postgres

import (
	"context"
	"fmt"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

var _ ports.DocumentRepository = (*DocumentRepo)(nil)

// GetChunksByDocument returns active chunks for the document's current version ordered by chunk_index.
func (r *DocumentRepo) GetChunksByDocument(ctx context.Context, docID string) ([]entity.Chunk, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT c.id::text, c.document_id::text, c.version_id::text, c.source_id::text,
		       c.chunk_index, c.section_path, c.page_number, c.content_text, c.search_text,
		       c.embedding_model, c.embedding_dim, c.char_start, c.char_end
		FROM chunks c
		JOIN documents d ON d.id = c.document_id
		WHERE c.document_id = $1::uuid
		  AND c.version_id = d.current_version_id
		  AND d.deleted_at IS NULL
		ORDER BY c.chunk_index ASC`, docID)
	if err != nil {
		return nil, fmt.Errorf("postgres.DocumentRepo.GetChunksByDocument: %w", err)
	}
	defer rows.Close()

	out := []entity.Chunk{}
	for rows.Next() {
		var c entity.Chunk
		if err := rows.Scan(
			&c.ID, &c.DocumentID, &c.VersionID, &c.SourceID,
			&c.ChunkIndex, &c.SectionPath, &c.PageNumber, &c.ContentText, &c.SearchText,
			&c.EmbeddingModel, &c.EmbeddingDim, &c.CharStart, &c.CharEnd,
		); err != nil {
			return nil, fmt.Errorf("postgres.DocumentRepo.GetChunksByDocument scan: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetGraphByDocument returns entities and provenance-verified edges belonging to an active document.
func (r *DocumentRepo) GetGraphByDocument(ctx context.Context, docID string) (entity.GraphSubgraph, error) {
	sub := entity.GraphSubgraph{
		Nodes: []entity.GraphNode{},
		Edges: []entity.GraphEdge{},
	}

	nodeRows, err := r.pool.Query(ctx, `
		SELECT DISTINCT e.id::text, e.entity_type, e.canonical_name
		FROM entities e
		JOIN (
			SELECT em.entity_id
			FROM entity_mentions em
			JOIN documents d ON d.id = em.document_id
			WHERE em.document_id = $1::uuid AND d.deleted_at IS NULL
			UNION
			SELECT ed.from_entity_id AS entity_id
			FROM entity_edges ed
			JOIN documents d ON d.id = ed.document_id
			WHERE ed.document_id = $1::uuid AND d.deleted_at IS NULL
			UNION
			SELECT ed.to_entity_id AS entity_id
			FROM entity_edges ed
			JOIN documents d ON d.id = ed.document_id
			WHERE ed.document_id = $1::uuid AND d.deleted_at IS NULL
		) doc_ents ON doc_ents.entity_id = e.id
		ORDER BY e.canonical_name ASC`, docID)
	if err != nil {
		return sub, fmt.Errorf("postgres.DocumentRepo.GetGraphByDocument nodes: %w", err)
	}
	defer nodeRows.Close()

	for nodeRows.Next() {
		var n entity.GraphNode
		if err := nodeRows.Scan(&n.ID, &n.EntityType, &n.CanonicalName); err != nil {
			return sub, fmt.Errorf("postgres.DocumentRepo.GetGraphByDocument node scan: %w", err)
		}
		sub.Nodes = append(sub.Nodes, n)
	}
	if err := nodeRows.Err(); err != nil {
		return sub, fmt.Errorf("postgres.DocumentRepo.GetGraphByDocument nodes err: %w", err)
	}

	edgeRows, err := r.pool.Query(ctx, `
		SELECT ed.from_entity_id::text, ed.to_entity_id::text, ed.relation_type, ed.document_id::text, ed.weight
		FROM entity_edges ed
		JOIN documents d ON d.id = ed.document_id
		WHERE ed.document_id = $1::uuid AND d.deleted_at IS NULL
		ORDER BY ed.weight DESC, ed.relation_type ASC`, docID)
	if err != nil {
		return sub, fmt.Errorf("postgres.DocumentRepo.GetGraphByDocument edges: %w", err)
	}
	defer edgeRows.Close()

	for edgeRows.Next() {
		var ed entity.GraphEdge
		if err := edgeRows.Scan(&ed.FromEntityID, &ed.ToEntityID, &ed.RelationType, &ed.DocumentID, &ed.Weight); err != nil {
			return sub, fmt.Errorf("postgres.DocumentRepo.GetGraphByDocument edge scan: %w", err)
		}
		sub.Edges = append(sub.Edges, ed)
	}
	if err := edgeRows.Err(); err != nil {
		return sub, fmt.Errorf("postgres.DocumentRepo.GetGraphByDocument edges err: %w", err)
	}
	return sub, nil
}

// ListEntities returns distinct entities visible in the actor's allowed active documents.
func (r *DocumentRepo) ListEntities(ctx context.Context, allowedDocIDs []string, query string, limit int) ([]entity.GraphNode, error) {
	if len(allowedDocIDs) == 0 {
		return []entity.GraphNode{}, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := strings.TrimSpace(query)

	rows, err := r.pool.Query(ctx, `
		SELECT DISTINCT e.id::text, e.entity_type, e.canonical_name
		FROM entities e
		JOIN entity_mentions em ON em.entity_id = e.id
		JOIN documents d ON d.id = em.document_id
		WHERE d.deleted_at IS NULL
		  AND d.id = ANY($1::uuid[])
		  AND ($2 = '' OR e.canonical_name ILIKE '%' || $2 || '%')
		ORDER BY e.canonical_name ASC
		LIMIT $3`, allowedDocIDs, q, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres.DocumentRepo.ListEntities: %w", err)
	}
	defer rows.Close()

	out := []entity.GraphNode{}
	for rows.Next() {
		var n entity.GraphNode
		if err := rows.Scan(&n.ID, &n.EntityType, &n.CanonicalName); err != nil {
			return nil, fmt.Errorf("postgres.DocumentRepo.ListEntities scan: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
