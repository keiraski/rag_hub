package retrieval

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"rag-hub/internal/domain/entity"
)

// FindSeedEntities resolves canonical entity IDs from query terms via exact match and pg_trgm fallback.
func (s *PGStore) FindSeedEntities(ctx context.Context, allowedDocIDs []string, terms []string, limit int) ([]string, error) {
	cleanTerms := normalizeTerms(terms)
	if len(allowedDocIDs) == 0 || len(cleanTerms) == 0 || limit <= 0 {
		return nil, nil
	}
	if s.db == nil {
		return nil, errors.New("retrieval.FindSeedEntities: db pool is nil")
	}

	seeds, err := s.queryStringIDs(ctx, `
		SELECT DISTINCT COALESCE(e.alias_of, e.id)::text AS canon_id
		FROM entities e
		WHERE LOWER(e.canonical_name) = ANY($1::text[])
		  AND EXISTS (
		      SELECT 1 FROM entity_mentions em JOIN documents d ON d.id = em.document_id
		      WHERE em.entity_id = COALESCE(e.alias_of, e.id) AND d.deleted_at IS NULL AND d.id = ANY($2::uuid[])
		  )
		LIMIT $3`, cleanTerms, allowedDocIDs, limit)
	if err != nil {
		return nil, fmt.Errorf("retrieval.FindSeedEntities exact: %w", err)
	}
	if len(seeds) > 0 {
		return seeds, nil
	}

	trgmTerms := filterMinRuneLen(cleanTerms, 3)
	if len(trgmTerms) == 0 {
		return seeds, nil
	}
	fuzzy, err := s.queryStringIDs(ctx, `
		SELECT DISTINCT COALESCE(e.alias_of, e.id)::text AS canon_id
		FROM entities e
		CROSS JOIN LATERAL unnest($1::text[]) AS t(term)
		WHERE length(t.term) >= 3
		  AND (similarity(e.canonical_name, t.term) >= 0.55 OR e.canonical_name ILIKE '%' || replace(replace(replace(t.term, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\')
		  AND EXISTS (
		      SELECT 1 FROM entity_mentions em JOIN documents d ON d.id = em.document_id
		      WHERE em.entity_id = COALESCE(e.alias_of, e.id) AND d.deleted_at IS NULL AND d.id = ANY($2::uuid[])
		  )
		LIMIT $3`, trgmTerms, allowedDocIDs, limit)
	if err != nil {
		return nil, fmt.Errorf("retrieval.FindSeedEntities fuzzy: %w", err)
	}
	return mergeUniqueStrings(seeds, fuzzy, limit), nil
}

// FindChunkEntities expands graph seeds from top primary BM25/Vector hits within permitted documents.
func (s *PGStore) FindChunkEntities(ctx context.Context, allowedDocIDs []string, chunkIDs []string, limit int) ([]string, error) {
	if len(allowedDocIDs) == 0 || len(chunkIDs) == 0 || limit <= 0 {
		return nil, nil
	}
	if s.db == nil {
		return nil, errors.New("retrieval.FindChunkEntities: db pool is nil")
	}
	ids, err := s.queryStringIDs(ctx, `
		SELECT DISTINCT em.entity_id::text
		FROM entity_mentions em
		JOIN documents d ON d.id = em.document_id
		WHERE em.chunk_id = ANY($1::uuid[]) AND d.deleted_at IS NULL AND d.id = ANY($2::uuid[])
		LIMIT $3`, chunkIDs, allowedDocIDs, limit)
	if err != nil {
		return nil, fmt.Errorf("retrieval.FindChunkEntities: %w", err)
	}
	return ids, nil
}

// SearchGraph traverses entity edges via WITH RECURSIVE with per-edge ACL and cycle guard path_entities.
func (s *PGStore) SearchGraph(
	ctx context.Context,
	allowedDocIDs []string,
	seedIDs []string,
	hops int,
	limit int,
) ([]candidateHit, entity.GraphSubgraph, error) {
	empty := entity.GraphSubgraph{Nodes: []entity.GraphNode{}, Edges: []entity.GraphEdge{}}
	if len(allowedDocIDs) == 0 || len(seedIDs) == 0 || limit <= 0 {
		return nil, empty, nil
	}
	if s.db == nil {
		return nil, empty, errors.New("retrieval.SearchGraph: db pool is nil")
	}
	hops = clampHops(hops)

	rows, err := s.db.Query(ctx, `
		WITH RECURSIVE graph_walk(entity_id, depth, path_entities, path_weight) AS (
		    SELECT e.id, 0, ARRAY[e.id], 1.0::real FROM entities e
		    WHERE e.id = ANY($1::uuid[])
		      AND EXISTS (SELECT 1 FROM entity_mentions em JOIN documents d ON d.id = em.document_id
		                  WHERE em.entity_id = e.id AND d.deleted_at IS NULL AND d.id = ANY($2::uuid[]))
		    UNION ALL
		    SELECT COALESCE(te.alias_of, ed.to_entity_id), gw.depth + 1,
		           gw.path_entities || COALESCE(te.alias_of, ed.to_entity_id),
		           (gw.path_weight * GREATEST(ed.weight, 0.1))::real
		    FROM graph_walk gw
		    JOIN entity_edges ed ON ed.from_entity_id = gw.entity_id
		    JOIN entities te ON te.id = ed.to_entity_id
		    JOIN documents d ON d.id = ed.document_id
		    WHERE gw.depth < $3 AND d.deleted_at IS NULL AND d.id = ANY($2::uuid[])
		      AND NOT (COALESCE(te.alias_of, ed.to_entity_id) = ANY(gw.path_entities))
		)
		SELECT c.id::text, c.document_id::text, d.title, c.source_id::text,
		       COALESCE(d.source_url, ''), d.current_version, c.page_number,
		       c.section_path, c.content_text, d.sensitivity_flags, d.updated_at,
		       MIN(gw.depth) AS min_depth, MAX(gw.path_weight) AS max_weight
		FROM graph_walk gw
		JOIN entity_mentions em ON em.entity_id = gw.entity_id
		JOIN chunks c ON c.id = em.chunk_id
		JOIN documents d ON d.id = em.document_id
		WHERE d.deleted_at IS NULL AND d.id = ANY($2::uuid[])
		  AND (d.current_version_id IS NULL OR c.version_id = d.current_version_id)
		GROUP BY c.id, c.document_id, d.title, c.source_id, d.source_url, d.current_version,
		         c.page_number, c.section_path, c.content_text, d.sensitivity_flags, d.updated_at
		ORDER BY min_depth ASC, max_weight DESC, d.updated_at DESC
		LIMIT $4`, seedIDs, allowedDocIDs, hops, limit)
	if err != nil {
		return nil, empty, fmt.Errorf("retrieval.SearchGraph query: %w", err)
	}
	defer rows.Close()

	hits, err := scanGraphCandidates(rows)
	if err != nil {
		return nil, empty, fmt.Errorf("retrieval.SearchGraph scan: %w", err)
	}
	visited, err := s.walkVisitedEntities(ctx, allowedDocIDs, seedIDs, hops, false, 50)
	if err != nil {
		return nil, empty, fmt.Errorf("retrieval.SearchGraph visited: %w", err)
	}
	subgraph, err := s.loadSubgraphByVisited(ctx, allowedDocIDs, visited, 50, 100)
	if err != nil {
		return nil, empty, err
	}
	return hits, subgraph, nil
}

// ExploreGraph returns an ACL-filtered 1-2 hop subgraph around an entity name, document, or top entities.
func (s *PGStore) ExploreGraph(ctx context.Context, allowedDocIDs []string, req entity.GraphExploreRequest) (entity.GraphSubgraph, error) {
	empty := entity.GraphSubgraph{Nodes: []entity.GraphNode{}, Edges: []entity.GraphEdge{}}
	if len(allowedDocIDs) == 0 {
		return empty, nil
	}
	if s.db == nil {
		return empty, errors.New("retrieval.ExploreGraph: db pool is nil")
	}
	seeds, err := s.resolveExploreSeeds(ctx, allowedDocIDs, req)
	if err != nil || len(seeds) == 0 {
		return empty, err
	}
	visited, err := s.walkVisitedEntities(ctx, allowedDocIDs, seeds, clampHops(req.Hops), true, 100)
	if err != nil {
		return empty, fmt.Errorf("retrieval.ExploreGraph walk: %w", err)
	}
	return s.loadSubgraphByVisited(ctx, allowedDocIDs, visited, 100, 200)
}

func (s *PGStore) resolveExploreSeeds(ctx context.Context, allowedDocIDs []string, req entity.GraphExploreRequest) ([]string, error) {
	if docID := strings.TrimSpace(req.DocumentID); docID != "" {
		if !slices.Contains(allowedDocIDs, docID) {
			return nil, nil
		}
		return s.queryStringIDs(ctx, `
			SELECT DISTINCT em.entity_id::text FROM entity_mentions em
			JOIN documents d ON d.id = em.document_id
			WHERE em.document_id = $1::uuid AND d.deleted_at IS NULL LIMIT 25`, docID)
	}
	if name := strings.TrimSpace(req.EntityName); name != "" {
		return s.FindSeedEntities(ctx, allowedDocIDs, []string{name}, 10)
	}
	return s.queryStringIDs(ctx, `
		SELECT DISTINCT em.entity_id::text FROM entity_mentions em
		JOIN documents d ON d.id = em.document_id
		WHERE d.deleted_at IS NULL AND d.id = ANY($1::uuid[]) LIMIT 15`, allowedDocIDs)
}

func (s *PGStore) walkVisitedEntities(ctx context.Context, allowedDocIDs, seedIDs []string, hops int, bidir bool, limit int) ([]string, error) {
	if len(seedIDs) == 0 || len(allowedDocIDs) == 0 {
		return nil, nil
	}
	joinCond, targetExpr := `ed.from_entity_id = gw.entity_id`, `ed.to_entity_id`
	if bidir {
		joinCond = `(ed.from_entity_id = gw.entity_id OR ed.to_entity_id = gw.entity_id)`
		targetExpr = `CASE WHEN ed.from_entity_id = gw.entity_id THEN ed.to_entity_id ELSE ed.from_entity_id END`
	}
	q := fmt.Sprintf(`
		WITH RECURSIVE graph_walk(entity_id, depth, path_entities) AS (
		    SELECT e.id, 0, ARRAY[e.id] FROM entities e
		    WHERE e.id = ANY($1::uuid[])
		      AND EXISTS (SELECT 1 FROM entity_mentions em JOIN documents d ON d.id = em.document_id
		                  WHERE em.entity_id = e.id AND d.deleted_at IS NULL AND d.id = ANY($2::uuid[]))
		    UNION ALL
		    SELECT COALESCE(te.alias_of, %s), gw.depth + 1, gw.path_entities || COALESCE(te.alias_of, %s)
		    FROM graph_walk gw JOIN entity_edges ed ON %s JOIN entities te ON te.id = %s JOIN documents d ON d.id = ed.document_id
		    WHERE gw.depth < $3 AND d.deleted_at IS NULL AND d.id = ANY($2::uuid[])
		      AND NOT (COALESCE(te.alias_of, %s) = ANY(gw.path_entities))
		)
		SELECT DISTINCT entity_id::text FROM graph_walk LIMIT $4`,
		targetExpr, targetExpr, joinCond, targetExpr, targetExpr)
	return s.queryStringIDs(ctx, q, seedIDs, allowedDocIDs, hops, limit)
}

func (s *PGStore) loadSubgraphByVisited(ctx context.Context, allowedDocIDs, visitedIDs []string, maxNodes, maxEdges int) (entity.GraphSubgraph, error) {
	out := entity.GraphSubgraph{Nodes: []entity.GraphNode{}, Edges: []entity.GraphEdge{}}
	if len(visitedIDs) == 0 {
		return out, nil
	}
	var err error
	if out.Nodes, err = s.loadVisibleNodes(ctx, visitedIDs, maxNodes); err != nil {
		return out, err
	}
	if out.Edges, err = s.loadVisibleEdges(ctx, allowedDocIDs, visitedIDs, maxEdges); err != nil {
		return out, err
	}
	return out, nil
}

func (s *PGStore) loadVisibleNodes(ctx context.Context, visitedIDs []string, maxNodes int) ([]entity.GraphNode, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id::text, entity_type, canonical_name FROM entities
		WHERE id = ANY($1::uuid[]) ORDER BY canonical_name LIMIT $2`, visitedIDs, maxNodes)
	if err != nil {
		return nil, fmt.Errorf("retrieval.loadVisibleNodes: %w", err)
	}
	defer rows.Close()
	nodes := []entity.GraphNode{}
	for rows.Next() {
		var n entity.GraphNode
		if err := rows.Scan(&n.ID, &n.EntityType, &n.CanonicalName); err != nil {
			return nil, fmt.Errorf("retrieval.loadVisibleNodes scan: %w", err)
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

func (s *PGStore) loadVisibleEdges(ctx context.Context, allowedDocIDs, visitedIDs []string, maxEdges int) ([]entity.GraphEdge, error) {
	rows, err := s.db.Query(ctx, `
		SELECT ed.from_entity_id::text, ed.to_entity_id::text, ed.relation_type, ed.document_id::text, ed.weight
		FROM entity_edges ed JOIN documents d ON d.id = ed.document_id
		WHERE d.deleted_at IS NULL AND ed.document_id = ANY($1::uuid[])
		  AND ed.from_entity_id = ANY($2::uuid[]) AND ed.to_entity_id = ANY($2::uuid[])
		ORDER BY ed.weight DESC LIMIT $3`, allowedDocIDs, visitedIDs, maxEdges)
	if err != nil {
		return nil, fmt.Errorf("retrieval.loadVisibleEdges: %w", err)
	}
	defer rows.Close()
	edges := []entity.GraphEdge{}
	for rows.Next() {
		var e entity.GraphEdge
		if err := rows.Scan(&e.FromEntityID, &e.ToEntityID, &e.RelationType, &e.DocumentID, &e.Weight); err != nil {
			return nil, fmt.Errorf("retrieval.loadVisibleEdges scan: %w", err)
		}
		edges = append(edges, e)
	}
	return edges, rows.Err()
}

func (s *PGStore) queryStringIDs(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

func scanGraphCandidates(rows DBRows) ([]candidateHit, error) {
	var hits []candidateHit
	for rows.Next() {
		var h candidateHit
		var minDepth int
		var maxWeight float32
		if err := rows.Scan(
			&h.ChunkID, &h.DocumentID, &h.DocumentTitle, &h.SourceID,
			&h.SourceURL, &h.VersionNum, &h.PageNumber,
			&h.SectionPath, &h.ContentText, &h.SensitivityFlags, &h.UpdatedAt,
			&minDepth, &maxWeight,
		); err != nil {
			return nil, err
		}
		h.Channel, h.Rank, h.ChannelScore = "graph", len(hits)+1, maxWeight/float32(minDepth+1)
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

func clampHops(hops int) int {
	if hops <= 0 {
		return 1
	}
	if hops > 2 {
		return 2
	}
	return hops
}

func normalizeTerms(terms []string) []string {
	out := make([]string, 0, len(terms))
	for _, t := range terms {
		if clean := strings.ToLower(strings.TrimSpace(t)); clean != "" && !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	return out
}

func filterMinRuneLen(terms []string, minLen int) []string {
	var out []string
	for _, t := range terms {
		if len([]rune(t)) >= minLen {
			out = append(out, t)
		}
	}
	return out
}

func mergeUniqueStrings(base, extra []string, limit int) []string {
	out := slices.Clone(base)
	for _, item := range extra {
		if limit > 0 && len(out) >= limit {
			break
		}
		if item != "" && !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out
}
