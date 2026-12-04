package retrieval

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/logger"
)

var _ ports.Retriever = (*Engine)(nil)

// Engine executes Tri-Hybrid retrieval (ParadeDB BM25 + pgvector HNSW + Provenance Graph),
// RRF fusion, Go reranking, graceful bm25_graph_fallback, and fail-closed output DLP.
type Engine struct {
	store     Store
	ingestion ports.IngestionClient
	dlpRepo   ports.DLPRepository
	dlpEngine ports.DLPEngine
	cfg       Config
	log       *slog.Logger
}

// NewEngine constructs a retrieval Engine backed by a PostgreSQL connection pool.
func NewEngine(
	pool *pgxpool.Pool,
	ingestion ports.IngestionClient,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	cfg Config,
	log *slog.Logger,
) *Engine {
	return NewEngineWithStore(NewPGStore(pool), ingestion, dlpRepo, dlpEngine, cfg, log)
}

// NewEngineWithStore constructs a retrieval Engine with a custom Store (used in unit tests).
func NewEngineWithStore(
	store Store,
	ingestion ports.IngestionClient,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	cfg Config,
	log *slog.Logger,
) *Engine {
	return &Engine{
		store:     store,
		ingestion: ingestion,
		dlpRepo:   dlpRepo,
		dlpEngine: dlpEngine,
		cfg:       normalizeConfig(cfg),
		log:       log,
	}
}

// Retrieve implements ports.Retriever using pre-filtered allowedDocIDs.
func (e *Engine) Retrieve(ctx context.Context, req entity.RetrieveRequest, allowedDocIDs []string) (entity.RetrieveResult, error) {
	query := strings.TrimSpace(req.Query)
	if query == "" {
		return entity.RetrieveResult{}, ErrInvalidQuery
	}
	if e.store == nil {
		return entity.RetrieveResult{}, errors.New("retrieval.Engine.Retrieve: store is nil")
	}

	topK := e.clampTopK(req.TopK)
	if len(allowedDocIDs) == 0 {
		return entity.RetrieveResult{
			Strategy:   "bm25_graph_fallback",
			IsNoAnswer: true,
			Hits:       []entity.RetrieveHit{},
			Graph:      emptySubgraph(),
			SpansMS:    map[string]int{},
		}, nil
	}

	spans := make(map[string]int)
	candidateLimit := max(topK*3, 20)

	bm25Start := time.Now()
	bm25Hits, err := e.store.SearchBM25(ctx, allowedDocIDs, query, candidateLimit)
	spans["bm25"] = elapsedMS(bm25Start)
	if err != nil {
		return entity.RetrieveResult{}, fmt.Errorf("retrieval.Engine.Retrieve bm25: %w", err)
	}

	vecHits, vectorActive, strategy := e.runVectorChannel(ctx, req, allowedDocIDs, candidateLimit, spans)

	var graphHits []candidateHit
	subgraph := emptySubgraph()
	if req.UseGraph {
		graphStart := time.Now()
		graphHits, subgraph = e.runGraphChannel(ctx, req, allowedDocIDs, bm25Hits, vecHits, candidateLimit)
		spans["graph"] = elapsedMS(graphStart)
	}

	rerankStart := time.Now()
	fused := fuseRRF(bm25Hits, vecHits, graphHits, e.cfg, vectorActive)
	ranked := rerankHits(fused, query, topK, time.Now().UTC())
	spans["rerank"] = elapsedMS(rerankStart)

	dlpStart := time.Now()
	maskedHits, dlpEvents, err := maskRetrieveHits(ctx, e.dlpRepo, e.dlpEngine, "", ranked)
	if err != nil {
		return entity.RetrieveResult{}, err
	}
	subgraph, err = sanitizeGraphNodes(ctx, e.dlpRepo, e.dlpEngine, subgraph)
	spans["dlp"] = elapsedMS(dlpStart)
	if err != nil {
		return entity.RetrieveResult{}, err
	}

	topScore, noAnswer := isNoAnswer(ranked, e.cfg.NoAnswerThreshold)
	return entity.RetrieveResult{
		Strategy:      strategy,
		RerankApplied: len(maskedHits) > 0,
		TopScore:      topScore,
		IsNoAnswer:    noAnswer,
		Hits:          maskedHits,
		Graph:         subgraph,
		SpansMS:       spans,
		UsageEvents:   buildPermittedUsageEvents(maskedHits),
		DLPEvents:     dlpEvents,
	}, nil
}

// ExploreGraph implements ports.Retriever for 1-2 hop ACL-filtered graph exploration.
func (e *Engine) ExploreGraph(ctx context.Context, req entity.GraphExploreRequest, allowedDocIDs []string) (entity.GraphSubgraph, error) {
	if e.store == nil {
		return emptySubgraph(), errors.New("retrieval.Engine.ExploreGraph: store is nil")
	}
	if len(allowedDocIDs) == 0 {
		return emptySubgraph(), nil
	}
	graph, err := e.store.ExploreGraph(ctx, allowedDocIDs, req)
	if err != nil {
		return emptySubgraph(), fmt.Errorf("retrieval.Engine.ExploreGraph: %w", err)
	}
	sanitized, err := sanitizeGraphNodes(ctx, e.dlpRepo, e.dlpEngine, graph)
	if err != nil {
		return emptySubgraph(), err
	}
	return sanitized, nil
}

func (e *Engine) runVectorChannel(
	ctx context.Context,
	req entity.RetrieveRequest,
	allowedDocIDs []string,
	limit int,
	spans map[string]int,
) ([]candidateHit, bool, string) {
	vec, model, dim, ok := e.resolveQueryVector(ctx, req, spans)
	if !ok {
		return nil, false, "bm25_graph_fallback"
	}
	if _, err := vectorCastType(dim); err != nil {
		logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: unsupported embedding dim, falling back", slog.Int("dim", dim))
		return nil, false, "bm25_graph_fallback"
	}

	compat, err := e.store.CheckVectorCompatibility(ctx, allowedDocIDs, model, dim)
	if err != nil {
		logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: vector compatibility check failed, falling back", slog.Any("error", err))
		return nil, false, "bm25_graph_fallback"
	}
	if compat.HasAnyChunks && !compat.HasMatchingModel {
		logger.FromContext(ctx, e.log).InfoContext(ctx, "retrieval: embedding model/dim mismatch, degrading to bm25_graph_fallback",
			slog.String("model", model), slog.Int("dim", dim), slog.Bool("has_other_model", compat.HasOtherModel))
		return nil, false, "bm25_graph_fallback"
	}

	vecStart := time.Now()
	hits, err := e.store.SearchVector(ctx, allowedDocIDs, vec, model, dim, e.cfg.MinVectorSimilarity, limit)
	spans["vector"] = elapsedMS(vecStart)
	if err != nil {
		logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: vector search failed, degrading to bm25_graph_fallback", slog.Any("error", err))
		return nil, false, "bm25_graph_fallback"
	}
	return hits, true, "tri_hybrid"
}

func (e *Engine) resolveQueryVector(ctx context.Context, req entity.RetrieveRequest, spans map[string]int) ([]float32, string, int, bool) {
	if len(req.QueryVector) > 0 {
		dim := req.EmbedDim
		if dim <= 0 {
			dim = len(req.QueryVector)
		}
		return req.QueryVector, req.EmbedModel, dim, len(req.QueryVector) == dim
	}
	if e.ingestion == nil {
		return nil, "", 0, false
	}

	embedStart := time.Now()
	res, err := e.ingestion.EmbedTexts(ctx, []string{req.Query}, entity.EmbedPurposeQuery)
	spans["embed"] = elapsedMS(embedStart)
	if err != nil || len(res.Vectors) == 0 || len(res.Vectors[0]) == 0 {
		if err != nil {
			logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: query embed failed, degrading to bm25_graph_fallback", slog.Any("error", err))
		}
		return nil, "", 0, false
	}
	dim := res.Dimensions
	if dim <= 0 {
		dim = len(res.Vectors[0])
	}
	if len(res.Vectors[0]) != dim {
		return nil, "", 0, false
	}
	return res.Vectors[0], res.Model, dim, true
}

func (e *Engine) runGraphChannel(
	ctx context.Context,
	req entity.RetrieveRequest,
	allowedDocIDs []string,
	bm25Hits, vecHits []candidateHit,
	limit int,
) ([]candidateHit, entity.GraphSubgraph) {
	terms := e.resolveSeedTerms(ctx, req)
	seeds, err := e.store.FindSeedEntities(ctx, allowedDocIDs, terms, 10)
	if err != nil {
		logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: FindSeedEntities failed", slog.Any("error", err))
	}

	topChunks := collectTopChunkIDs(bm25Hits, vecHits, 5)
	if len(topChunks) > 0 {
		chunkSeeds, cerr := e.store.FindChunkEntities(ctx, allowedDocIDs, topChunks, 10)
		if cerr != nil {
			logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: FindChunkEntities failed", slog.Any("error", cerr))
		} else {
			seeds = mergeUniqueStrings(seeds, chunkSeeds, 15)
		}
	}

	if len(seeds) == 0 {
		return nil, emptySubgraph()
	}
	hits, graph, err := e.store.SearchGraph(ctx, allowedDocIDs, seeds, e.cfg.DefaultHops, limit)
	if err != nil {
		logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: SearchGraph failed", slog.Any("error", err))
		return nil, emptySubgraph()
	}
	return hits, graph
}

func (e *Engine) resolveSeedTerms(ctx context.Context, req entity.RetrieveRequest) []string {
	if len(req.SeedLemmas) > 0 {
		return req.SeedLemmas
	}
	if e.ingestion != nil {
		qa, err := e.ingestion.AnalyzeQuery(ctx, req.Query)
		if err == nil {
			combined := mergeUniqueStrings(qa.Terms, qa.Lemmas, 20)
			if len(combined) > 0 {
				return combined
			}
		} else {
			logger.FromContext(ctx, e.log).WarnContext(ctx, "retrieval: AnalyzeQuery failed, using local tokenizer", slog.Any("error", err))
		}
	}
	return tokenizeQuery(req.Query)
}

func (e *Engine) clampTopK(topK int) int {
	if topK <= 0 {
		return e.cfg.DefaultTopK
	}
	if topK > e.cfg.MaxTopK {
		return e.cfg.MaxTopK
	}
	return topK
}

func collectTopChunkIDs(bm25Hits, vecHits []candidateHit, maxTotal int) []string {
	var out []string
	for _, h := range bm25Hits {
		if len(out) >= maxTotal {
			return out
		}
		if h.ChunkID != "" && !slices.Contains(out, h.ChunkID) {
			out = append(out, h.ChunkID)
		}
	}
	for _, h := range vecHits {
		if len(out) >= maxTotal {
			return out
		}
		if h.ChunkID != "" && !slices.Contains(out, h.ChunkID) {
			out = append(out, h.ChunkID)
		}
	}
	return out
}

func buildPermittedUsageEvents(hits []entity.RetrieveHit) []entity.DocUsageEvent {
	events := make([]entity.DocUsageEvent, 0, len(hits))
	for i, h := range hits {
		rank := i + 1
		score := h.Score
		ch := "bm25"
		if len(h.Channels) > 0 {
			ch = h.Channels[0]
		}
		events = append(events, entity.DocUsageEvent{
			DocumentID:            h.DocumentID,
			DocumentTitleSnapshot: h.DocumentName,
			SourceID:              h.SourceID,
			ChunkID:               h.ChunkID,
			Channel:               ch,
			RankPos:               &rank,
			Score:                 &score,
			WasPermitted:          true,
		})
	}
	return events
}

func emptySubgraph() entity.GraphSubgraph {
	return entity.GraphSubgraph{
		Nodes: []entity.GraphNode{},
		Edges: []entity.GraphEdge{},
	}
}

func elapsedMS(start time.Time) int {
	ms := int(time.Since(start).Milliseconds())
	if ms < 0 {
		return 0
	}
	return ms
}
