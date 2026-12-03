package ingestion

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/crypto"
	"rag-hub/pkg/logger"
)

// SafetyNetScanFunc runs asynchronous or post-index DLP alert scanning without altering raw storage.
type SafetyNetScanFunc func(ctx context.Context, doc entity.Document, rawContent string)

// OrchestratorConfig controls chunking and embedding batching during document ingestion.
type OrchestratorConfig struct {
	ChunkSize    int
	ChunkOverlap int
	MaxTokens    int
}

// IngestInput carries a raw file stream and ownership metadata.
type IngestInput struct {
	SourceID         string
	ExternalID       string
	Title            string
	MimeType         string
	SourceURL        string
	OwnerID          string
	SensitivityFlags []string
	Content          io.Reader
}

// IngestOutcome reports whether the file created a new version or was skipped.
type IngestOutcome struct {
	Document entity.Document
	Skipped  bool
	Reason   string
}

// Orchestrator coordinates deduplication, parsing, embedding, versioning, and ingestion DLP scan.
type Orchestrator struct {
	cfg      OrchestratorConfig
	worker   ports.IngestionClient
	docs     ports.DocumentRepository
	dlpRepo  ports.DLPRepository
	scanner  SafetyNetScanFunc
	log      *slog.Logger
}

// NewOrchestrator constructs an Orchestrator.
func NewOrchestrator(
	cfg OrchestratorConfig,
	worker ports.IngestionClient,
	docs ports.DocumentRepository,
	dlpRepo ports.DLPRepository,
	scanner SafetyNetScanFunc,
	log *slog.Logger,
) *Orchestrator {
	return &Orchestrator{
		cfg:     cfg,
		worker:  worker,
		docs:    docs,
		dlpRepo: dlpRepo,
		scanner: scanner,
		log:     log,
	}
}

// IngestDocument reads content, deduplicates by SHA-256, parses/embeds via worker, and saves atomically.
func (o *Orchestrator) IngestDocument(ctx context.Context, in IngestInput) (IngestOutcome, error) {
	rawBytes, err := io.ReadAll(in.Content)
	if err != nil {
		return IngestOutcome{}, fmt.Errorf("ingestion.IngestDocument read: %w", err)
	}
	sha := crypto.SHA256Hex(rawBytes)

	existing, existsErr := o.docs.GetByExternalID(ctx, in.SourceID, in.ExternalID)
	hasExisting := existsErr == nil
	if hasExisting {
		if existing.DeletedAt != nil {
			return IngestOutcome{Document: existing, Skipped: true, Reason: "soft_deleted"}, nil
		}
		latestVer, verErr := o.docs.GetVersion(ctx, existing.ID, existing.CurrentVersion)
		if verErr == nil && latestVer.ContentSHA256 == sha {
			return IngestOutcome{Document: existing, Skipped: true, Reason: "unchanged_sha256"}, nil
		}
	}

	patterns := o.activeSecretPatterns(ctx)
	parsed, err := o.worker.ParseAndChunk(ctx, entity.ParseRequest{
		Filename:       in.Title,
		MimeType:       in.MimeType,
		Content:        bytes.NewReader(rawBytes),
		ChunkSize:      o.cfg.ChunkSize,
		ChunkOverlap:   o.cfg.ChunkOverlap,
		MaxTokens:      o.cfg.MaxTokens,
		SecretPatterns: patterns,
	})
	if err != nil {
		return IngestOutcome{}, fmt.Errorf("ingestion.IngestDocument parse: %w", err)
	}

	indexStatus := "indexed"
	indexErr := ""
	o.attachChunkEmbeddings(ctx, parsed.Chunks, &indexStatus, &indexErr)

	versionNum := 1
	flags := in.SensitivityFlags
	if hasExisting {
		versionNum = existing.CurrentVersion + 1
		if len(flags) == 0 {
			flags = existing.SensitivityFlags
		}
	}

	doc := entity.Document{
		ID:               existing.ID,
		SourceID:         in.SourceID,
		ExternalID:       in.ExternalID,
		Title:            in.Title,
		MimeType:         in.MimeType,
		SourceURL:        in.SourceURL,
		OwnerID:          in.OwnerID,
		CurrentVersion:   versionNum,
		SensitivityFlags: flags,
		Tags:             parsed.Tags,
		IndexStatus:      indexStatus,
		IndexError:       indexErr,
	}
	ver := entity.DocumentVersion{
		VersionNum:    versionNum,
		ContentSHA256: sha,
		RawContent:    parsed.RawContent,
		Pages:         parsed.Pages,
	}

	saved, err := o.docs.SaveParsedVersionTx(ctx, doc, ver, parsed)
	if err != nil {
		return IngestOutcome{}, fmt.Errorf("ingestion.IngestDocument save: %w", err)
	}
	if o.scanner != nil {
		o.scanner(ctx, saved, parsed.RawContent)
	}
	return IngestOutcome{Document: saved}, nil
}

func (o *Orchestrator) activeSecretPatterns(ctx context.Context) []string {
	if o.dlpRepo == nil {
		return nil
	}
	rules, err := o.dlpRepo.ListEnabled(ctx)
	if err != nil {
		logger.FromContext(ctx, o.log).WarnContext(ctx, "failed to load DLP patterns for NER scrub", slog.Any("error", err))
		return nil
	}
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		if r.PatternRE2 != "" {
			out = append(out, r.PatternRE2)
		}
	}
	return out
}

func (o *Orchestrator) attachChunkEmbeddings(ctx context.Context, chunks []entity.Chunk, status *string, errMsg *string) {
	if len(chunks) == 0 {
		return
	}
	texts := make([]string, len(chunks))
	for i, c := range chunks {
		texts[i] = c.ContentText
	}
	res, err := o.worker.EmbedTexts(ctx, texts, entity.EmbedPurposePassage)
	if err != nil || len(res.Vectors) != len(chunks) {
		*status = "bm25_only"
		if err != nil {
			*errMsg = err.Error()
		} else {
			*errMsg = errors.New("embedding vector count mismatch").Error()
		}
		logger.FromContext(ctx, o.log).WarnContext(ctx, "embeddings unavailable, saved as bm25_only", slog.String("reason", *errMsg))
		return
	}
	for i := range chunks {
		chunks[i].Embedding = res.Vectors[i]
		chunks[i].EmbeddingModel = res.Model
		chunks[i].EmbeddingDim = res.Dimensions
	}
}
