package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/crypto"
	"rag-hub/pkg/logger"
)

type memDocRepo struct {
	byExt   map[string]entity.Document
	versions map[string][]entity.DocumentVersion
	saved   []entity.Document
}

func newMemDocRepo() *memDocRepo {
	return &memDocRepo{
		byExt:    make(map[string]entity.Document),
		versions: make(map[string][]entity.DocumentVersion),
	}
}

func (m *memDocRepo) GetByID(_ context.Context, id string) (entity.Document, error) {
	for _, d := range m.byExt {
		if d.ID == id {
			return d, nil
		}
	}
	return entity.Document{}, errors.New("not found")
}

func (m *memDocRepo) GetByExternalID(_ context.Context, sourceID, extID string) (entity.Document, error) {
	d, ok := m.byExt[sourceID+":"+extID]
	if !ok {
		return entity.Document{}, errors.New("not found")
	}
	return d, nil
}

func (m *memDocRepo) GetVersion(_ context.Context, docID string, versionNum int) (entity.DocumentVersion, error) {
	for _, v := range m.versions[docID] {
		if v.VersionNum == versionNum {
			return v, nil
		}
	}
	return entity.DocumentVersion{}, errors.New("not found")
}

func (m *memDocRepo) ListVersions(_ context.Context, docID string) ([]entity.DocumentVersion, error) {
	return m.versions[docID], nil
}
func (m *memDocRepo) ListMetadata(_ context.Context, _ bool) ([]entity.Document, error) { return nil, nil }
func (m *memDocRepo) UpdateFlags(_ context.Context, _ string, _ []string) error       { return nil }
func (m *memDocRepo) SoftDelete(_ context.Context, _ string, _ int) error             { return nil }
func (m *memDocRepo) SoftDeleteMissing(_ context.Context, _ string, _ []string, _ int) (int, error) {
	return 0, nil
}
func (m *memDocRepo) Restore(_ context.Context, _ string) error               { return nil }
func (m *memDocRepo) PurgeExpired(_ context.Context) (entity.PurgeResult, error) { return entity.PurgeResult{}, nil }
func (m *memDocRepo) GetChunksByDocument(_ context.Context, _ string) ([]entity.Chunk, error) { return nil, nil }
func (m *memDocRepo) GetGraphByDocument(_ context.Context, _ string) (entity.GraphSubgraph, error) { return entity.GraphSubgraph{}, nil }
func (m *memDocRepo) ListEntities(_ context.Context, _ []string, _ string, _ int) ([]entity.GraphNode, error) { return nil, nil }

func (m *memDocRepo) SaveParsedVersionTx(_ context.Context, doc entity.Document, ver entity.DocumentVersion, _ entity.ParsedDocument) (entity.Document, error) {
	if doc.ID == "" {
		doc.ID = "doc-1"
	}
	ver.DocumentID = doc.ID
	m.byExt[doc.SourceID+":"+doc.ExternalID] = doc
	m.versions[doc.ID] = append(m.versions[doc.ID], ver)
	m.saved = append(m.saved, doc)
	return doc, nil
}

func TestClientMultipartAndOrchestratorDedupVersionFallback(t *testing.T) {
	embedShouldFail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_, _ = w.Write([]byte(`{"status":"ok","embedding_provider":"local","embedding_model":"e5","embedding_dim":384}`))
		case "/parse":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f, _, err := r.FormFile("file")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, _ := io.ReadAll(f)
			_ = f.Close()
			_ = json.NewEncoder(w).Encode(entity.ParsedDocument{
				RawContent: string(raw),
				Chunks:     []entity.Chunk{{ChunkIndex: 0, ContentText: string(raw), SearchText: string(raw)}},
				Tags:       []string{"payments"},
			})
		case "/embed":
			if embedShouldFail {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(entity.EmbedResult{
				Vectors:    [][]float32{{0.1, 0.2, 0.3}},
				Provider:   "local",
				Model:      "e5",
				Dimensions: 3,
			})
		case "/analyze-query":
			_ = json.NewEncoder(w).Encode(entity.QueryAnalysis{Lemmas: []string{"платеж"}, Terms: []string{"billing-core"}})
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if h, err := client.Health(t.Context()); err != nil || h.EmbeddingDim != 384 {
		t.Fatalf("Health unexpected: %+v err=%v", h, err)
	}
	if qa, err := client.AnalyzeQuery(t.Context(), "платеж"); err != nil || len(qa.Lemmas) != 1 {
		t.Fatalf("AnalyzeQuery unexpected: %+v err=%v", qa, err)
	}

	repo := newMemDocRepo()
	scanned := 0
	orch := NewOrchestrator(OrchestratorConfig{ChunkSize: 500, ChunkOverlap: 50, MaxTokens: 300}, client, repo, nil,
		func(_ context.Context, _ entity.Document, _ string) { scanned++ }, logger.New("debug", os.Stdout))

	// 1. Initial ingest -> v1 indexed
	out1, err := orch.IngestDocument(t.Context(), IngestInput{
		SourceID: "src-1", ExternalID: "a.md", Title: "a.md", OwnerID: "u-1",
		SensitivityFlags: []string{"PII_PHONE"}, Content: strings.NewReader("v1 content"),
	})
	if err != nil || out1.Skipped || out1.Document.CurrentVersion != 1 || out1.Document.IndexStatus != "indexed" {
		t.Fatalf("v1 ingest unexpected: %+v err=%v", out1, err)
	}

	// 2. Identical SHA-256 -> skipped
	out2, err := orch.IngestDocument(t.Context(), IngestInput{
		SourceID: "src-1", ExternalID: "a.md", Title: "a.md", OwnerID: "u-1",
		Content: strings.NewReader("v1 content"),
	})
	if err != nil || !out2.Skipped || out2.Reason != "unchanged_sha256" {
		t.Fatalf("expected sha256 skip, got %+v err=%v", out2, err)
	}

	// 3. Modified content + embedding failure -> v2 saved as bm25_only, flags inherited
	embedShouldFail = true
	out3, err := orch.IngestDocument(t.Context(), IngestInput{
		SourceID: "src-1", ExternalID: "a.md", Title: "a.md", OwnerID: "u-1",
		Content: strings.NewReader("v2 updated content"),
	})
	if err != nil || out3.Document.CurrentVersion != 2 || out3.Document.IndexStatus != "bm25_only" {
		t.Fatalf("v2 bm25_only unexpected: %+v err=%v", out3, err)
	}
	if len(out3.Document.SensitivityFlags) != 1 || out3.Document.SensitivityFlags[0] != "PII_PHONE" || scanned != 2 {
		t.Fatalf("expected inherited flags and 2 safety scans, got flags=%v scanned=%d", out3.Document.SensitivityFlags, scanned)
	}
	_ = crypto.SHA256Hex
}
