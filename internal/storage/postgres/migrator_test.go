package postgres

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/migrations"
	"rag-hub/pkg/logger"
)

func TestEmbeddedMigrationsOrder(t *testing.T) {
	files, err := listSQLFiles(migrations.Files)
	if err != nil {
		t.Fatalf("listSQLFiles failed: %v", err)
	}
	if len(files) != 5 {
		t.Fatalf("expected 5 embedded SQL migrations, got %v", files)
	}
	want := []string{
		"001_users_sources_agents.sql",
		"002_docs_chunks_graph.sql",
		"003_rbac_dlp_audit.sql",
		"004_seed_defaults.sql",
		"005_re2_private_key.sql",
	}
	for i := range want {
		if files[i] != want[i] {
			t.Fatalf("expected migration[%d]=%s, got %s", i, want[i], files[i])
		}
	}
}

func TestParadeDBMigrationsBM25AndVectorSmoke(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("RAGHUB_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("RAGHUB_TEST_DATABASE_URL is not set; skipping live ParadeDB smoke test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New failed: %v", err)
	}
	defer pool.Close()

	log := logger.New("debug", os.Stdout)
	if err := RunMigrations(ctx, pool, log); err != nil {
		t.Fatalf("first RunMigrations failed: %v", err)
	}
	if err := RunMigrations(ctx, pool, log); err != nil {
		t.Fatalf("second (idempotent) RunMigrations failed: %v", err)
	}

	var roleCount, dlpCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM roles`).Scan(&roleCount); err != nil || roleCount < 4 {
		t.Fatalf("expected >=4 seeded roles, got %d (err=%v)", roleCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM dlp_rules WHERE owner_scope_doc_id IS NULL`).Scan(&dlpCount); err != nil || dlpCount < 11 {
		t.Fatalf("expected >=11 seeded DLP rules, got %d (err=%v)", dlpCount, err)
	}
	assertSeededRulesCompile(ctx, t, pool)

	var tokens []string
	if err := pool.QueryRow(ctx, `SELECT 'программирование систем'::pdb.unicode_words('stemmer=russian')::text[]`).Scan(&tokens); err != nil {
		t.Fatalf("russian stemmer tokenizer check failed: %v", err)
	}
	if len(tokens) != 2 {
		t.Fatalf("expected 2 stemmed tokens, got %v", tokens)
	}

	verifyBM25AndVectorQuery(ctx, t, pool)
}

func assertSeededRulesCompile(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT name, pattern_re2, regex_flags FROM dlp_rules WHERE owner_scope_doc_id IS NULL`)
	if err != nil {
		t.Fatalf("query seeded DLP rules: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name, pattern, flags string
		if err := rows.Scan(&name, &pattern, &flags); err != nil {
			t.Fatalf("scan seeded DLP rule: %v", err)
		}
		if flags != "" {
			pattern = "(?" + flags + ")" + pattern
		}
		if _, err := regexp.Compile(pattern); err != nil {
			t.Fatalf("seeded rule %q is not valid Go RE2: %v", name, err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate seeded DLP rules: %v", err)
	}
}

func verifyBM25AndVectorQuery(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	userID := uuid.New()
	srcID := uuid.New()
	docID := uuid.New()
	verID := uuid.New()
	chunk384ID := uuid.New()
	chunk1024ID := uuid.New()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	_, err = tx.Exec(ctx, `INSERT INTO users (id, email, full_name, password_hash) VALUES ($1, $2, 'Smoke User', 'hash')`,
		userID, fmt.Sprintf("smoke-%s@local", userID.String()[:8]))
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO sources (id, name, source_type, config_encrypted, created_by) VALUES ($1, 'SmokeSrc', 'upload', '\x00', $2)`,
		srcID, userID)
	if err != nil {
		t.Fatalf("insert source: %v", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO documents (id, source_id, external_id, title, owner_id) VALUES ($1, $2, 'smoke.md', 'Smoke Doc', $3)`,
		docID, srcID, userID)
	if err != nil {
		t.Fatalf("insert document: %v", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO document_versions (id, document_id, version_num, content_sha256, raw_content) VALUES ($1, $2, 1, 'abc', 'Программирование защищённых RAG систем')`,
		verID, docID)
	if err != nil {
		t.Fatalf("insert version: %v", err)
	}

	vec384 := unitVectorLiteral(384, 0)
	vec1024 := unitVectorLiteral(1024, 0)

	_, err = tx.Exec(ctx, `INSERT INTO chunks (id, document_id, version_id, source_id, chunk_index, content_text, search_text, embedding_model, embedding_dim, embedding)
		VALUES ($1, $2, $3, $4, 0, 'Программирование защищённых RAG систем', 'Программирование защищённых RAG систем', 'multilingual-e5-small', 384, $5::vector),
		       ($6, $2, $3, $4, 1, 'Корпоративный шлюз знаний', 'Корпоративный шлюз знаний', 'Embeddings', 1024, $7::vector)`,
		chunk384ID, docID, verID, srcID, vec384, chunk1024ID, vec1024)
	if err != nil {
		t.Fatalf("insert chunks: %v", err)
	}

	var matchedID uuid.UUID
	var bm25Score float64
	err = tx.QueryRow(ctx, `
		SELECT c.id, pdb.score(c.id) AS score
		FROM chunks c
		JOIN documents d ON d.id = c.document_id
		WHERE d.deleted_at IS NULL
		  AND c.document_id = ANY($1::uuid[])
		  AND c.search_text @@@ pdb.parse($2, lenient => true)
		ORDER BY score DESC
		LIMIT 1`,
		[]uuid.UUID{docID}, "программирования ERR_AUTH:401 [test]",
	).Scan(&matchedID, &bm25Score)
	if err != nil || matchedID != chunk384ID || bm25Score <= 0 {
		t.Fatalf("BM25 query failed: id=%v score=%v err=%v", matchedID, bm25Score, err)
	}

	if _, err := tx.Exec(ctx, `SET LOCAL hnsw.iterative_scan = relaxed_order`); err != nil {
		t.Fatalf("SET LOCAL hnsw.iterative_scan failed: %v", err)
	}

	var vecMatchedID uuid.UUID
	var dist float64
	err = tx.QueryRow(ctx, `
		SELECT c.id, (c.embedding::vector(384) <=> $1::vector(384)) AS dist
		FROM chunks c
		JOIN documents d ON d.id = c.document_id
		WHERE d.deleted_at IS NULL
		  AND c.document_id = ANY($2::uuid[])
		  AND c.embedding_model = 'multilingual-e5-small'
		  AND c.embedding_dim = 384
		ORDER BY dist ASC
		LIMIT 1`,
		vec384, []uuid.UUID{docID},
	).Scan(&vecMatchedID, &dist)
	if err != nil || vecMatchedID != chunk384ID {
		t.Fatalf("vector 384d query failed: id=%v dist=%v err=%v", vecMatchedID, dist, err)
	}
}

func unitVectorLiteral(dim, hotIdx int) string {
	var b strings.Builder
	b.WriteByte('[')
	for i := range dim {
		if i > 0 {
			b.WriteByte(',')
		}
		if i == hotIdx {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	b.WriteByte(']')
	return b.String()
}
