package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rag-hub/internal/domain/entity"
)

func (r *DocumentRepo) SaveParsedVersionTx(
	ctx context.Context,
	doc entity.Document,
	ver entity.DocumentVersion,
	parsed entity.ParsedDocument,
) (entity.Document, error) {
	if doc.ID == "" {
		doc.ID = uuid.NewString()
	}
	if ver.ID == "" {
		ver.ID = uuid.NewString()
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return entity.Document{}, fmt.Errorf("postgres.SaveParsedVersionTx begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := upsertDocumentRow(ctx, tx, &doc, ver.ID); err != nil {
		return entity.Document{}, err
	}
	ver.DocumentID = doc.ID
	if err := insertVersionRow(ctx, tx, ver, parsed.Pages); err != nil {
		return entity.Document{}, err
	}
	if err := replaceChunksAndGraph(ctx, tx, doc, ver.ID, parsed); err != nil {
		return entity.Document{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return entity.Document{}, fmt.Errorf("postgres.SaveParsedVersionTx commit: %w", err)
	}
	return r.GetByID(ctx, doc.ID)
}

func upsertDocumentRow(ctx context.Context, tx pgx.Tx, doc *entity.Document, verID string) error {
	var errMsg *string
	if doc.IndexError != "" {
		errMsg = &doc.IndexError
	}
	err := tx.QueryRow(ctx, `
		INSERT INTO documents (id, source_id, external_id, title, mime_type, source_url, owner_id, current_version, current_version_id, sensitivity_flags, tags, index_status, index_error)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7::uuid, $8, $9::uuid, $10, $11, $12, $13)
		ON CONFLICT (source_id, external_id) DO UPDATE SET
			title = EXCLUDED.title,
			mime_type = EXCLUDED.mime_type,
			source_url = EXCLUDED.source_url,
			current_version = EXCLUDED.current_version,
			current_version_id = EXCLUDED.current_version_id,
			tags = EXCLUDED.tags,
			index_status = EXCLUDED.index_status,
			index_error = EXCLUDED.index_error,
			updated_at = now()
		RETURNING id::text`,
		doc.ID, doc.SourceID, doc.ExternalID, doc.Title, doc.MimeType, doc.SourceURL,
		doc.OwnerID, doc.CurrentVersion, verID, nonNilSlice(doc.SensitivityFlags), nonNilSlice(doc.Tags), doc.IndexStatus, errMsg,
	).Scan(&doc.ID)
	if err != nil {
		return fmt.Errorf("postgres.upsertDocumentRow: %w", err)
	}
	return nil
}

func insertVersionRow(ctx context.Context, tx pgx.Tx, ver entity.DocumentVersion, pages []entity.PageSpan) error {
	metaBytes, err := json.Marshal(map[string]any{"pages": pages})
	if err != nil {
		return fmt.Errorf("postgres.insertVersionRow marshal: %w", err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO document_versions (id, document_id, version_num, content_sha256, raw_content, metadata_json)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb)`,
		ver.ID, ver.DocumentID, ver.VersionNum, ver.ContentSHA256, ver.RawContent, string(metaBytes))
	if err != nil {
		return fmt.Errorf("postgres.insertVersionRow exec: %w", err)
	}
	return nil
}

func replaceChunksAndGraph(ctx context.Context, tx pgx.Tx, doc entity.Document, verID string, parsed entity.ParsedDocument) error {
	for _, stmt := range []string{
		`DELETE FROM entity_edges WHERE document_id = $1::uuid`,
		`DELETE FROM entity_mentions WHERE document_id = $1::uuid`,
		`DELETE FROM chunks WHERE document_id = $1::uuid`,
	} {
		if _, err := tx.Exec(ctx, stmt, doc.ID); err != nil {
			return fmt.Errorf("postgres.replaceChunksAndGraph cleanup: %w", err)
		}
	}

	chunkIDs := make(map[int]string, len(parsed.Chunks))
	for _, ch := range parsed.Chunks {
		cid := uuid.NewString()
		chunkIDs[ch.ChunkIndex] = cid
		var vecLiteral *string
		if len(ch.Embedding) > 0 {
			s := formatVectorLiteral(ch.Embedding)
			vecLiteral = &s
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO chunks (id, document_id, version_id, source_id, chunk_index, section_path, page_number, content_text, search_text, embedding_model, embedding_dim, embedding, char_start, char_end)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7, $8, $9, $10, $11, $12::vector, $13, $14)`,
			cid, doc.ID, verID, doc.SourceID, ch.ChunkIndex, ch.SectionPath, ch.PageNumber,
			ch.ContentText, ch.SearchText, ch.EmbeddingModel, ch.EmbeddingDim, vecLiteral, ch.CharStart, ch.CharEnd,
		); err != nil {
			return fmt.Errorf("postgres.replaceChunksAndGraph insert chunk: %w", err)
		}
	}

	if err := persistGraphEntities(ctx, tx, doc, verID, parsed, chunkIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM entities e
		WHERE e.alias_of IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM entity_mentions em WHERE em.entity_id = e.alias_of)`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		DELETE FROM entities e
		WHERE e.alias_of IS NULL
		  AND NOT EXISTS (SELECT 1 FROM entity_mentions em WHERE em.entity_id = e.id)`)
	return err
}

func persistGraphEntities(ctx context.Context, tx pgx.Tx, doc entity.Document, verID string, parsed entity.ParsedDocument, chunkIDs map[int]string) error {
	entityIDs := make(map[string]string)
	for _, ent := range parsed.Entities {
		var aliasID *string
		if ent.AliasOfName != "" {
			if id, ok := entityIDs["component:"+ent.AliasOfName]; ok {
				aliasID = &id
			}
		}
		var eid string
		if err := tx.QueryRow(ctx, `
			INSERT INTO entities (entity_type, canonical_name, alias_of)
			VALUES ($1, $2, $3::uuid)
			ON CONFLICT (entity_type, canonical_name) DO UPDATE SET
				alias_of = COALESCE(entities.alias_of, EXCLUDED.alias_of)
			RETURNING COALESCE(alias_of, id)::text`,
			ent.EntityType, ent.CanonicalName, aliasID).Scan(&eid); err != nil {
			return fmt.Errorf("postgres.persistGraphEntities upsert entity: %w", err)
		}
		entityIDs[ent.EntityType+":"+ent.CanonicalName] = eid
		if cid, ok := chunkIDs[ent.ChunkIndex]; ok {
			if _, err := tx.Exec(ctx, `
				INSERT INTO entity_mentions (entity_id, document_id, version_id, source_id, chunk_id)
				VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid)
				ON CONFLICT DO NOTHING`,
				eid, doc.ID, verID, doc.SourceID, cid); err != nil {
				return fmt.Errorf("postgres.persistGraphEntities mention: %w", err)
			}
		}
	}

	for _, edge := range parsed.Edges {
		fromID, ok1 := entityIDs[edge.FromType+":"+edge.FromName]
		toID, ok2 := entityIDs[edge.ToType+":"+edge.ToName]
		if !ok1 || !ok2 || fromID == toID {
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO entity_edges (from_entity_id, to_entity_id, relation_type, document_id, version_id, source_id, weight)
			VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5::uuid, $6::uuid, $7)
			ON CONFLICT DO NOTHING`,
			fromID, toID, edge.RelationType, doc.ID, verID, doc.SourceID, edge.Weight); err != nil {
			return fmt.Errorf("postgres.persistGraphEntities edge: %w", err)
		}
	}
	return nil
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
