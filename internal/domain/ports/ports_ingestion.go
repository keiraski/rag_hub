package ports

import (
	"context"
	"io"

	"rag-hub/internal/domain/entity"
)

// SourceConnector connects to an external or seeded document source.
type SourceConnector interface {
	Type() string
	TestConnection(ctx context.Context, cfg entity.SourceConfig) (entity.ConnectionInfo, error)
	Browse(ctx context.Context, cfg entity.SourceConfig, req entity.BrowseRequest) ([]entity.RemoteResource, error)
	ListFiles(ctx context.Context, cfg entity.SourceConfig, cursor string) (entity.InventoryResult, error)
	OpenFile(ctx context.Context, cfg entity.SourceConfig, file entity.RemoteFileMeta) (io.ReadCloser, error)
}

// IngestionClient communicates with the internal Python parsing and embedding worker.
type IngestionClient interface {
	Health(ctx context.Context) (entity.WorkerHealth, error)
	ParseAndChunk(ctx context.Context, req entity.ParseRequest) (entity.ParsedDocument, error)
	EmbedTexts(ctx context.Context, texts []string, purpose entity.EmbedPurpose) (entity.EmbedResult, error)
	AnalyzeQuery(ctx context.Context, query string) (entity.QueryAnalysis, error)
}
