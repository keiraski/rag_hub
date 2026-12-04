package retrieval

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/dlp"
	"rag-hub/pkg/logger"
)

type mockStore struct {
	compat      VectorCompat
	compatErr   error
	bm25Hits    []candidateHit
	bm25Err     error
	vecHits     []candidateHit
	vecErr      error
	seedIDs     []string
	chunkSeeds  []string
	graphHits   []candidateHit
	subgraph    entity.GraphSubgraph
	exploreRes  entity.GraphSubgraph
	exploreErr  error
	lastHops    int
	searchCalls int
}

func (m *mockStore) CheckVectorCompatibility(context.Context, []string, string, int) (VectorCompat, error) {
	return m.compat, m.compatErr
}
func (m *mockStore) SearchBM25(context.Context, []string, string, int) ([]candidateHit, error) {
	return m.bm25Hits, m.bm25Err
}
func (m *mockStore) SearchVector(context.Context, []string, []float32, string, int, float32, int) ([]candidateHit, error) {
	m.searchCalls++
	return m.vecHits, m.vecErr
}
func (m *mockStore) FindSeedEntities(context.Context, []string, []string, int) ([]string, error) {
	return m.seedIDs, nil
}
func (m *mockStore) FindChunkEntities(context.Context, []string, []string, int) ([]string, error) {
	return m.chunkSeeds, nil
}
func (m *mockStore) SearchGraph(_ context.Context, _ []string, _ []string, hops int, _ int) ([]candidateHit, entity.GraphSubgraph, error) {
	m.lastHops = hops
	return m.graphHits, m.subgraph, nil
}
func (m *mockStore) ExploreGraph(_ context.Context, _ []string, _ entity.GraphExploreRequest) (entity.GraphSubgraph, error) {
	return m.exploreRes, m.exploreErr
}

type mockIngestion struct {
	embedRes   entity.EmbedResult
	embedErr   error
	analyzeRes entity.QueryAnalysis
	analyzeErr error
}

func (m *mockIngestion) Health(context.Context) (entity.WorkerHealth, error) {
	return entity.WorkerHealth{}, nil
}
func (m *mockIngestion) ParseAndChunk(context.Context, entity.ParseRequest) (entity.ParsedDocument, error) {
	return entity.ParsedDocument{}, nil
}
func (m *mockIngestion) EmbedTexts(context.Context, []string, entity.EmbedPurpose) (entity.EmbedResult, error) {
	return m.embedRes, m.embedErr
}
func (m *mockIngestion) AnalyzeQuery(context.Context, string) (entity.QueryAnalysis, error) {
	return m.analyzeRes, m.analyzeErr
}

func TestEngineRetrieve_TriHybridAndGraph(t *testing.T) {
	now := time.Now().UTC()
	store := &mockStore{
		compat: VectorCompat{HasMatchingModel: true, HasAnyChunks: true},
		bm25Hits: []candidateHit{
			{ChunkID: "c1", DocumentID: "d1", DocumentTitle: "Auth", ContentText: "JWT email admin@corp.ru", UpdatedAt: now, Rank: 1},
		},
		vecHits: []candidateHit{
			{ChunkID: "c1", DocumentID: "d1", DocumentTitle: "Auth", ContentText: "JWT email admin@corp.ru", UpdatedAt: now, Rank: 1},
		},
		seedIDs:    []string{"e1"},
		chunkSeeds: []string{"e2"},
		graphHits: []candidateHit{
			{ChunkID: "c2", DocumentID: "d2", DocumentTitle: "GraphDoc", ContentText: "Linked", UpdatedAt: now, Rank: 1},
		},
		subgraph: entity.GraphSubgraph{
			Nodes: []entity.GraphNode{{ID: "e1", CanonicalName: "OAuth2"}},
			Edges: []entity.GraphEdge{{FromEntityID: "e1", ToEntityID: "e2", RelationType: "CO_OCCURS", DocumentID: "d1", Weight: 1}},
		},
	}
	ing := &mockIngestion{
		embedRes:   entity.EmbedResult{Vectors: [][]float32{make([]float32, 384)}, Model: "e5-small", Dimensions: 384},
		analyzeRes: entity.QueryAnalysis{Terms: []string{"OAuth2"}, Lemmas: []string{"jwt"}},
	}
	dlpRepo := &stubDLPRepo{rules: sampleOutputAndIngestionRules()}
	eng := NewEngineWithStore(store, ing, dlpRepo, dlp.NewEngine("salt"), DefaultConfig(), logger.New("error", io.Discard))

	res, err := eng.Retrieve(context.Background(), entity.RetrieveRequest{Query: "OAuth2 JWT", UseGraph: true}, []string{"d1", "d2"})
	if err != nil {
		t.Fatalf("Retrieve failed: %v", err)
	}
	if res.Strategy != "tri_hybrid" || !res.RerankApplied || len(res.Hits) != 2 || res.IsNoAnswer {
		t.Fatalf("unexpected tri_hybrid result: %+v", res)
	}
	if strings.Contains(res.Hits[0].Text, "admin@corp.ru") {
		t.Fatalf("expected DLP masking on hit text, got %q", res.Hits[0].Text)
	}
	if len(res.UsageEvents) != 2 || !res.UsageEvents[0].WasPermitted {
		t.Fatalf("expected 2 permitted usage events, got %+v", res.UsageEvents)
	}
}

func TestEngineRetrieve_FallbackModesAndGuards(t *testing.T) {
	ctx := context.Background()
	dlpRepo := &stubDLPRepo{rules: sampleOutputAndIngestionRules()}
	dlpEng := dlp.NewEngine("salt")

	t.Run("empty query returns ErrInvalidQuery", func(t *testing.T) {
		eng := NewEngineWithStore(&mockStore{}, nil, dlpRepo, dlpEng, DefaultConfig(), nil)
		if _, err := eng.Retrieve(ctx, entity.RetrieveRequest{Query: "   "}, []string{"d1"}); !errors.Is(err, ErrInvalidQuery) {
			t.Fatalf("expected ErrInvalidQuery, got %v", err)
		}
	})

	t.Run("empty allowedDocIDs returns empty no-answer", func(t *testing.T) {
		eng := NewEngineWithStore(&mockStore{}, nil, dlpRepo, dlpEng, DefaultConfig(), nil)
		res, err := eng.Retrieve(ctx, entity.RetrieveRequest{Query: "hello"}, nil)
		if err != nil || !res.IsNoAnswer || len(res.Hits) != 0 {
			t.Fatalf("unexpected empty ACL result: %+v err=%v", res, err)
		}
	})

	t.Run("embed error triggers bm25_graph_fallback", func(t *testing.T) {
		store := &mockStore{bm25Hits: []candidateHit{{ChunkID: "c1", DocumentID: "d1", Rank: 1}}}
		ing := &mockIngestion{embedErr: errors.New("worker down"), analyzeErr: errors.New("nlp down")}
		eng := NewEngineWithStore(store, ing, dlpRepo, dlpEng, DefaultConfig(), nil)

		res, err := eng.Retrieve(ctx, entity.RetrieveRequest{Query: "token", UseGraph: false}, []string{"d1"})
		if err != nil || res.Strategy != "bm25_graph_fallback" || store.searchCalls != 0 {
			t.Fatalf("expected bm25_graph_fallback without vector search, got %+v err=%v calls=%d", res, err, store.searchCalls)
		}
	})

	t.Run("model mismatch triggers bm25_graph_fallback", func(t *testing.T) {
		store := &mockStore{
			compat:   VectorCompat{HasAnyChunks: true, HasOtherModel: true, HasMatchingModel: false},
			bm25Hits: []candidateHit{{ChunkID: "c1", DocumentID: "d1", Rank: 1}},
		}
		ing := &mockIngestion{embedRes: entity.EmbedResult{Vectors: [][]float32{make([]float32, 384)}, Model: "new-model", Dimensions: 384}}
		eng := NewEngineWithStore(store, ing, dlpRepo, dlpEng, DefaultConfig(), nil)

		res, err := eng.Retrieve(ctx, entity.RetrieveRequest{Query: "token"}, []string{"d1"})
		if err != nil || res.Strategy != "bm25_graph_fallback" || store.searchCalls != 0 {
			t.Fatalf("expected bm25_graph_fallback on model mismatch, got %+v err=%v", res, err)
		}
	})

	t.Run("unsupported dim triggers bm25_graph_fallback", func(t *testing.T) {
		store := &mockStore{bm25Hits: []candidateHit{{ChunkID: "c1", DocumentID: "d1", Rank: 1}}}
		ing := &mockIngestion{embedRes: entity.EmbedResult{Vectors: [][]float32{make([]float32, 512)}, Model: "custom", Dimensions: 512}}
		eng := NewEngineWithStore(store, ing, dlpRepo, dlpEng, DefaultConfig(), nil)

		res, err := eng.Retrieve(ctx, entity.RetrieveRequest{Query: "token"}, []string{"d1"})
		if err != nil || res.Strategy != "bm25_graph_fallback" {
			t.Fatalf("expected fallback for unsupported 512d, got %+v err=%v", res, err)
		}
	})

	t.Run("ExploreGraph sanitizes node names and handles empty docs", func(t *testing.T) {
		store := &mockStore{
			exploreRes: entity.GraphSubgraph{
				Nodes: []entity.GraphNode{{ID: "n1", CanonicalName: "alice@corp.ru"}},
			},
		}
		eng := NewEngineWithStore(store, nil, dlpRepo, dlpEng, DefaultConfig(), nil)
		empty, err := eng.ExploreGraph(ctx, entity.GraphExploreRequest{Hops: 5}, nil)
		if err != nil || len(empty.Nodes) != 0 {
			t.Fatalf("expected empty graph for empty allowedDocIDs, got %+v err=%v", empty, err)
		}
		g, err := eng.ExploreGraph(ctx, entity.GraphExploreRequest{EntityName: "x", Hops: 2}, []string{"d1"})
		if err != nil || strings.Contains(g.Nodes[0].CanonicalName, "alice@corp.ru") {
			t.Fatalf("expected sanitized node name, got %+v err=%v", g, err)
		}
	})

	t.Run("pre-supplied QueryVector, SeedLemmas, TopK clamp, and SearchVector error fallback", func(t *testing.T) {
		store := &mockStore{
			compat:   VectorCompat{HasMatchingModel: true, HasAnyChunks: true},
			bm25Hits: []candidateHit{{ChunkID: "c1", DocumentID: "d1", Rank: 1}},
			vecErr:   errors.New("hnsw error"),
		}
		eng := NewEngineWithStore(store, nil, dlpRepo, dlpEng, DefaultConfig(), nil)
		res, err := eng.Retrieve(ctx, entity.RetrieveRequest{
			Query: "token", TopK: 999, UseGraph: true,
			QueryVector: make([]float32, 384), EmbedModel: "e5", EmbedDim: 384,
			SeedLemmas: []string{"token"},
		}, []string{"d1"})
		if err != nil || res.Strategy != "bm25_graph_fallback" {
			t.Fatalf("expected fallback on SearchVector error, got %+v err=%v", res, err)
		}

		// NewEngine with nil pool returns store error gracefully on Retrieve
		nilEng := NewEngine(nil, nil, dlpRepo, dlpEng, DefaultConfig(), nil)
		if _, err := nilEng.Retrieve(ctx, entity.RetrieveRequest{Query: "hello"}, []string{"d1"}); err == nil {
			t.Fatal("expected error when NewEngine has nil pool")
		}
	})
}
