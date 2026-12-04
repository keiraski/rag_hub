package retrieval

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/dlp"
	"rag-hub/internal/storage/postgres"
	"rag-hub/pkg/logger"
)

func openLiveRetrievalPool(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("RAGHUB_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("RAGHUB_TEST_DATABASE_URL is not set; skipping live ParadeDB retrieval integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := postgres.RunMigrations(ctx, pool, logger.New("error", os.Stdout)); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return pool, ctx
}

func TestLiveParadeDB_TriHybridGraphLeakAndSoftDelete(t *testing.T) {
	pool, ctx := openLiveRetrievalPool(t)
	userRepo := postgres.NewUserRepo(pool)
	srcRepo := postgres.NewSourceRepo(pool)
	docRepo := postgres.NewDocumentRepo(pool)
	dlpRepo := postgres.NewDLPRepo(pool)

	suffix := uuid.NewString()[:8]
	owner, err := userRepo.Create(ctx, entity.User{
		Email: fmt.Sprintf("ret-%s@test.local", suffix), FullName: "Retrieval Test", PasswordHash: "h", IsActive: true,
	}, []string{"knowledge_owner"})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = pool.Exec(cctx, `DELETE FROM users WHERE id = $1::uuid`, owner.ID)
	})

	src, err := srcRepo.Create(ctx, entity.Source{
		Name: "RetSrc-" + suffix, Type: entity.SourceDemoSeed, ConfigEncrypted: []byte{1}, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("create source: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = pool.Exec(cctx, `DELETE FROM sources WHERE id = $1::uuid`, src.ID)
	})

	vecA := basisVec(384, 0)
	vecB := basisVec(384, 1)
	vecC := basisVec(384, 2)

	docA, err := docRepo.SaveParsedVersionTx(ctx,
		entity.Document{SourceID: src.ID, ExternalID: "a.md", Title: "Gateway A", OwnerID: owner.ID, CurrentVersion: 1, IndexStatus: "indexed"},
		entity.DocumentVersion{VersionNum: 1, ContentSHA256: "sa", RawContent: "Программирование шлюза"},
		entity.ParsedDocument{
			Chunks: []entity.Chunk{{ChunkIndex: 0, SectionPath: "Intro", ContentText: "Программирование шлюза знаний", SearchText: "Программирование шлюза знаний", EmbeddingModel: "e5-small", EmbeddingDim: 384, Embedding: vecA}},
			Entities: []entity.ExtractedEntity{
				{EntityType: "component", CanonicalName: "AlphaGate-" + suffix, ChunkIndex: 0},
				{EntityType: "component", CanonicalName: "AG-" + suffix, AliasOfName: "AlphaGate-" + suffix, ChunkIndex: 0},
				{EntityType: "component", CanonicalName: "SecretBridge-" + suffix, ChunkIndex: 0},
			},
			Edges: []entity.ExtractedEdge{
				{FromType: "component", FromName: "AlphaGate-" + suffix, ToType: "component", ToName: "SecretBridge-" + suffix, RelationType: "DEPENDS_ON", Weight: 0.9},
			},
		},
	)
	if err != nil {
		t.Fatalf("save docA: %v", err)
	}

	// Doc B (denied to user) links SecretBridge -> TargetC
	docB, err := docRepo.SaveParsedVersionTx(ctx,
		entity.Document{SourceID: src.ID, ExternalID: "b.md", Title: "Secret B", OwnerID: owner.ID, CurrentVersion: 1, IndexStatus: "indexed"},
		entity.DocumentVersion{VersionNum: 1, ContentSHA256: "sb", RawContent: "Secret bridge doc"},
		entity.ParsedDocument{
			Chunks: []entity.Chunk{{ChunkIndex: 0, SectionPath: "Secret", ContentText: "SecretBridge connects TargetC", SearchText: "SecretBridge connects TargetC", EmbeddingModel: "e5-small", EmbeddingDim: 384, Embedding: vecB}},
			Entities: []entity.ExtractedEntity{
				{EntityType: "component", CanonicalName: "SecretBridge-" + suffix, ChunkIndex: 0},
				{EntityType: "component", CanonicalName: "TargetC-" + suffix, ChunkIndex: 0},
			},
			Edges: []entity.ExtractedEdge{
				{FromType: "component", FromName: "SecretBridge-" + suffix, ToType: "component", ToName: "TargetC-" + suffix, RelationType: "LINKS_TO", Weight: 1.0},
			},
		},
	)
	if err != nil {
		t.Fatalf("save docB: %v", err)
	}

	// Doc C (allowed) mentions TargetC
	docC, err := docRepo.SaveParsedVersionTx(ctx,
		entity.Document{SourceID: src.ID, ExternalID: "c.md", Title: "Target C", OwnerID: owner.ID, CurrentVersion: 1, IndexStatus: "indexed"},
		entity.DocumentVersion{VersionNum: 1, ContentSHA256: "sc", RawContent: "Target C details"},
		entity.ParsedDocument{
			Chunks: []entity.Chunk{{ChunkIndex: 0, SectionPath: "Details", ContentText: "TargetC service overview", SearchText: "TargetC service overview", EmbeddingModel: "e5-small", EmbeddingDim: 384, Embedding: vecC}},
			Entities: []entity.ExtractedEntity{
				{EntityType: "component", CanonicalName: "TargetC-" + suffix, ChunkIndex: 0},
			},
		},
	)
	if err != nil {
		t.Fatalf("save docC: %v", err)
	}

	eng := NewEngine(pool, nil, dlpRepo, dlp.NewEngine("salt"), DefaultConfig(), logger.New("error", os.Stdout))

	seedTerms := []string{"AG-" + suffix}
	seeds, seedErr := eng.store.FindSeedEntities(ctx, []string{docA.ID, docC.ID}, seedTerms, 10)
	if seedErr != nil {
		t.Fatalf("debug FindSeedEntities: %v", seedErr)
	}
	bm25Debug, bm25Err := eng.store.SearchBM25(ctx, []string{docA.ID, docC.ID}, "программирования шлюза", 20)
	if bm25Err != nil {
		t.Fatalf("debug SearchBM25: %v", bm25Err)
	}
	chunkSeeds, chunkSeedErr := eng.store.FindChunkEntities(ctx, []string{docA.ID, docC.ID}, collectTopChunkIDs(bm25Debug, nil, 5), 10)
	if chunkSeedErr != nil {
		t.Fatalf("debug FindChunkEntities: %v", chunkSeedErr)
	}
	graphDebug, _, graphErr := eng.store.SearchGraph(ctx, []string{docA.ID, docC.ID}, mergeUniqueStrings(seeds, chunkSeeds, 15), 1, 20)
	if graphErr != nil {
		t.Fatalf("debug SearchGraph: %v", graphErr)
	}
	rows, nameErr := pool.Query(ctx, `SELECT id::text, entity_type, canonical_name, COALESCE(alias_of::text, '') FROM entities WHERE id = ANY($1::uuid[]) ORDER BY canonical_name`, seeds)
	if nameErr != nil {
		t.Fatalf("debug entity names: %v", nameErr)
	}
	var seedNames []string
	for rows.Next() {
		var id, typ, name, alias string
		if err := rows.Scan(&id, &typ, &name, &alias); err != nil {
			t.Fatalf("debug entity scan: %v", err)
		}
		seedNames = append(seedNames, fmt.Sprintf("%s:%s(alias=%s)", typ, name, alias))
	}
	rows.Close()
	t.Logf("debug seeds=%v names=%v bm25_docs=%v chunk_seeds=%v graph_docs=%v", seeds, seedNames, candidateDocIDs(bm25Debug), chunkSeeds, candidateDocIDs(graphDebug))

	// 1. Tri-Hybrid + Russian BM25 stemmer + Negative #4 Graph Inference A-B-C check
	res, err := eng.Retrieve(ctx, entity.RetrieveRequest{
		Query: "программирования шлюза", UseGraph: true,
		QueryVector: vecA, EmbedModel: "e5-small", EmbedDim: 384,
		SeedLemmas: []string{"AG-" + suffix},
	}, []string{docA.ID, docC.ID})
	if err != nil {
		t.Fatalf("live Retrieve failed: %v", err)
	}
	if res.Strategy != "tri_hybrid" || len(res.Hits) == 0 || res.Hits[0].DocumentID != docA.ID {
		t.Fatalf("expected tri_hybrid hitting docA, got %+v", res)
	}
	for _, h := range res.Hits {
		if h.DocumentID == docB.ID || h.DocumentID == docC.ID {
			t.Fatalf("graph inference leak! docB or docC reached via closed docB: %+v", res.Hits)
		}
	}
	for _, edge := range res.Graph.Edges {
		if edge.DocumentID == docB.ID {
			t.Fatalf("secret edge from docB leaked into graph: %+v", edge)
		}
	}

	// 2. Model mismatch -> bm25_graph_fallback
	fbRes, err := eng.Retrieve(ctx, entity.RetrieveRequest{
		Query: "программирования шлюза", UseGraph: false,
		QueryVector: vecA, EmbedModel: "different-model", EmbedDim: 384,
	}, []string{docA.ID})
	if err != nil || fbRes.Strategy != "bm25_graph_fallback" || len(fbRes.Hits) == 0 {
		t.Fatalf("expected bm25_graph_fallback hit, got %+v err=%v", fbRes, err)
	}

	// 3. ExploreGraph alias resolution + 1-2 hops without docB leak
	sub, err := eng.ExploreGraph(ctx, entity.GraphExploreRequest{EntityName: "AG-" + suffix, Hops: 2}, []string{docA.ID, docC.ID})
	if err != nil {
		t.Fatalf("ExploreGraph failed: %v", err)
	}
	var names []string
	for _, n := range sub.Nodes {
		names = append(names, n.CanonicalName)
	}
	if !slices.Contains(names, "AlphaGate-"+suffix) || slices.Contains(names, "TargetC-"+suffix) {
		t.Fatalf("expected alias resolved to AlphaGate and no TargetC leak via docB, got %v", names)
	}

	// 4. Negative #6: Soft Delete instant disappearance from BM25, Vector, Graph
	if err := docRepo.SoftDelete(ctx, docA.ID, 30); err != nil {
		t.Fatalf("SoftDelete docA: %v", err)
	}
	afterDel, err := eng.Retrieve(ctx, entity.RetrieveRequest{
		Query: "программирования шлюза", UseGraph: true,
		QueryVector: vecA, EmbedModel: "e5-small", EmbedDim: 384,
		SeedLemmas: []string{"AlphaGate-" + suffix},
	}, []string{docA.ID})
	if err != nil || len(afterDel.Hits) != 0 || !afterDel.IsNoAnswer {
		t.Fatalf("expected 0 hits immediately after SoftDelete, got %+v err=%v", afterDel, err)
	}
}

func candidateDocIDs(hits []candidateHit) []string {
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.DocumentID)
	}
	return out
}

func basisVec(dim, idx int) []float32 {
	v := make([]float32, dim)
	v[idx] = 1.0
	return v
}
