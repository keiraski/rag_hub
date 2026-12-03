package entity

import (
	"io"
	"time"
)

// Document represents an indexed knowledge artifact with soft-delete support.
type Document struct {
	ID               string     `json:"id"`
	SourceID         string     `json:"source_id"`
	ExternalID       string     `json:"external_id"`
	Title            string     `json:"title"`
	MimeType         string     `json:"mime_type"`
	SourceURL        string     `json:"source_url,omitempty"`
	OwnerID          string     `json:"owner_id"`
	CurrentVersion   int        `json:"current_version"`
	CurrentVersionID string     `json:"current_version_id,omitempty"`
	SensitivityFlags []string   `json:"sensitivity_flags"`
	Tags             []string   `json:"tags"`
	IndexStatus      string     `json:"index_status"`
	IndexError       string     `json:"index_error,omitempty"`
	DeletedAt        *time.Time `json:"deleted_at,omitempty"`
	PurgeAfter       *time.Time `json:"purge_after,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// PageSpan maps a 1-based physical page to offsets inside raw_content.
type PageSpan struct {
	Page        int    `json:"page"`
	CharStart   int    `json:"char_start"`
	CharEnd     int    `json:"char_end"`
	SectionPath string `json:"section_path"`
}

// DocumentVersion stores immutable normalized content and page layout metadata.
type DocumentVersion struct {
	ID            string     `json:"id"`
	DocumentID    string     `json:"document_id"`
	VersionNum    int        `json:"version_num"`
	ContentSHA256 string     `json:"content_sha256"`
	RawContent    string     `json:"raw_content"`
	Pages         []PageSpan `json:"pages,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// Chunk represents a single retrievable segment of a document version.
type Chunk struct {
	ID             string    `json:"id"`
	DocumentID     string    `json:"document_id"`
	VersionID      string    `json:"version_id"`
	SourceID       string    `json:"source_id"`
	ChunkIndex     int       `json:"chunk_index"`
	SectionPath    string    `json:"section_path"`
	PageNumber     *int      `json:"page_number,omitempty"`
	ContentText    string    `json:"content_text"`
	SearchText     string    `json:"search_text"`
	EmbeddingModel string    `json:"embedding_model"`
	EmbeddingDim   int       `json:"embedding_dim"`
	Embedding      []float32 `json:"embedding,omitempty"`
	CharStart      int       `json:"char_start"`
	CharEnd        int       `json:"char_end"`
}

// ParseRequest streams a file to the Python ingestion worker.
type ParseRequest struct {
	Filename       string
	MimeType       string
	Content        io.Reader
	ChunkSize      int
	ChunkOverlap   int
	MaxTokens      int
	SecretPatterns []string
}

// ExtractedEntity describes an entity found in secret-scrubbed document text.
type ExtractedEntity struct {
	EntityType    string `json:"entity_type"`
	CanonicalName string `json:"canonical_name"`
	AliasOfName   string `json:"alias_of_name,omitempty"`
	ChunkIndex    int    `json:"chunk_index"`
}

// ExtractedEdge describes a typed relation extracted from a document.
type ExtractedEdge struct {
	FromType     string  `json:"from_type"`
	FromName     string  `json:"from_name"`
	ToType       string  `json:"to_type"`
	ToName       string  `json:"to_name"`
	RelationType string  `json:"relation_type"`
	Weight       float32 `json:"weight"`
}

// ParsedDocument is returned by IngestionClient.ParseAndChunk.
type ParsedDocument struct {
	RawContent string            `json:"raw_content"`
	Pages      []PageSpan        `json:"pages"`
	Chunks     []Chunk           `json:"chunks"`
	Entities   []ExtractedEntity `json:"entities"`
	Edges      []ExtractedEdge   `json:"edges"`
	Tags       []string          `json:"tags"`
}

// EmbedPurpose selects query vs passage formatting for asymmetric models like E5.
type EmbedPurpose string

const (
	EmbedPurposeQuery   EmbedPurpose = "query"
	EmbedPurposePassage EmbedPurpose = "passage"
)

// EmbedResult carries vectors along with active model metadata.
type EmbedResult struct {
	Vectors    [][]float32 `json:"vectors"`
	Provider   string      `json:"provider"`
	Model      string      `json:"model"`
	Dimensions int         `json:"dimensions"`
}

// QueryAnalysis contains lemmatized tokens and entity candidates for graph seeding.
type QueryAnalysis struct {
	Lemmas []string `json:"lemmas"`
	Terms  []string `json:"terms"`
}

// WorkerHealth reports readiness and active embedding configuration of ingestion-worker.
type WorkerHealth struct {
	Status            string `json:"status"`
	EmbeddingProvider string `json:"embedding_provider"`
	EmbeddingModel    string `json:"embedding_model"`
	EmbeddingDim      int    `json:"embedding_dim"`
}
