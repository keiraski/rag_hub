package retrieval

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"rag-hub/internal/domain/entity"
)

var (
	// ErrAdminContentIsolation signals that platform_admin or security_officer attempted content retrieval.
	ErrAdminContentIsolation = errors.New("retrieval: admin content isolation")
	// ErrInvalidQuery signals that the search query is empty or whitespace-only.
	ErrInvalidQuery = errors.New("retrieval: query must not be empty")
	// ErrDLPUnavailable signals that DLP protection is not configured (fail-closed).
	ErrDLPUnavailable = errors.New("retrieval: dlp repository or engine unavailable")
)

// Config controls Tri-Hybrid RRF weights, thresholds, graph bounds, and async Denied Demand worker settings.
type Config struct {
	RRFK                  float64
	WeightBM25            float64
	WeightVector          float64
	WeightGraph           float64
	MinVectorSimilarity   float32
	NoAnswerThreshold     float32
	DefaultTopK           int
	MaxTopK               int
	DefaultHops           int
	MaxHops               int
	DeniedDemandQueueSize int
	DeniedDemandWorkers   int
	DeniedDemandTimeout   time.Duration
}

// DefaultConfig returns production defaults aligned with ARCHITECTURE.md §7.
func DefaultConfig() Config {
	return Config{
		RRFK:                  60.0,
		WeightBM25:            1.0,
		WeightVector:          1.0,
		WeightGraph:           0.75,
		MinVectorSimilarity:   0.51,
		NoAnswerThreshold:     0.05,
		DefaultTopK:           8,
		MaxTopK:               50,
		DefaultHops:           1,
		MaxHops:               2,
		DeniedDemandQueueSize: 128,
		DeniedDemandWorkers:   2,
		DeniedDemandTimeout:   5 * time.Second,
	}
}

func normalizeConfig(cfg Config) Config {
	def := DefaultConfig()
	if cfg.RRFK <= 0 {
		cfg.RRFK = def.RRFK
	}
	if cfg.WeightBM25 <= 0 {
		cfg.WeightBM25 = def.WeightBM25
	}
	if cfg.WeightVector <= 0 {
		cfg.WeightVector = def.WeightVector
	}
	if cfg.WeightGraph <= 0 {
		cfg.WeightGraph = def.WeightGraph
	}
	if cfg.MinVectorSimilarity <= 0 {
		cfg.MinVectorSimilarity = def.MinVectorSimilarity
	}
	if cfg.NoAnswerThreshold <= 0 {
		cfg.NoAnswerThreshold = def.NoAnswerThreshold
	}
	if cfg.DefaultTopK <= 0 {
		cfg.DefaultTopK = def.DefaultTopK
	}
	if cfg.MaxTopK <= 0 {
		cfg.MaxTopK = def.MaxTopK
	}
	if cfg.DefaultHops <= 0 {
		cfg.DefaultHops = def.DefaultHops
	}
	if cfg.MaxHops <= 0 {
		cfg.MaxHops = def.MaxHops
	}
	if cfg.DeniedDemandQueueSize <= 0 {
		cfg.DeniedDemandQueueSize = def.DeniedDemandQueueSize
	}
	if cfg.DeniedDemandWorkers <= 0 {
		cfg.DeniedDemandWorkers = def.DeniedDemandWorkers
	}
	if cfg.DeniedDemandTimeout <= 0 {
		cfg.DeniedDemandTimeout = def.DeniedDemandTimeout
	}
	return cfg
}

// VectorCompat summarizes whether permitted chunks match the active embedding model and dimension.
type VectorCompat struct {
	HasMatchingModel bool
	HasOtherModel    bool
	HasAnyChunks     bool
}

type candidateHit struct {
	ChunkID          string
	DocumentID       string
	DocumentTitle    string
	SourceID         string
	SourceURL        string
	VersionNum       int
	PageNumber       *int
	SectionPath      string
	ContentText      string
	SensitivityFlags []string
	UpdatedAt        time.Time
	Channel          string
	Rank             int
	ChannelScore     float32
}

type fusedHit struct {
	candidateHit
	Channels  []string
	RRFScore  float64
	VectorSim float32
	Score     float32
}

// Store abstracts ParadeDB BM25, pgvector HNSW, and Provenance Graph persistence queries.
type Store interface {
	CheckVectorCompatibility(ctx context.Context, allowedDocIDs []string, model string, dim int) (VectorCompat, error)
	SearchBM25(ctx context.Context, allowedDocIDs []string, query string, limit int) ([]candidateHit, error)
	SearchVector(ctx context.Context, allowedDocIDs []string, vec []float32, model string, dim int, minSim float32, limit int) ([]candidateHit, error)
	FindSeedEntities(ctx context.Context, allowedDocIDs []string, terms []string, limit int) ([]string, error)
	FindChunkEntities(ctx context.Context, allowedDocIDs []string, chunkIDs []string, limit int) ([]string, error)
	SearchGraph(ctx context.Context, allowedDocIDs []string, seedIDs []string, hops int, limit int) ([]candidateHit, entity.GraphSubgraph, error)
	ExploreGraph(ctx context.Context, allowedDocIDs []string, req entity.GraphExploreRequest) (entity.GraphSubgraph, error)
}

// DBRow abstracts a single PostgreSQL row scanner for unit testability.
type DBRow interface {
	Scan(dest ...any) error
}

// DBRows abstracts a PostgreSQL result set iterator for unit testability.
type DBRows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

// DBTx abstracts a PostgreSQL transaction for unit testability.
type DBTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	Query(ctx context.Context, sql string, args ...any) (DBRows, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// DBPool abstracts a PostgreSQL connection pool for unit testability.
type DBPool interface {
	QueryRow(ctx context.Context, sql string, args ...any) DBRow
	Query(ctx context.Context, sql string, args ...any) (DBRows, error)
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (DBTx, error)
}

type deniedDemandJob struct {
	RequestID    string
	Query        string
	DeniedDocIDs []string
}
