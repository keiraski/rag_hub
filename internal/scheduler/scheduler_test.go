package scheduler

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"rag-hub/internal/connectors"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/ingestion"
	"rag-hub/pkg/logger"
)

type stubSourceRepo struct {
	src      entity.Source
	progress []int
	status   string
	deleted  int
}

func (s *stubSourceRepo) GetByID(_ context.Context, _ string) (entity.Source, error) { return s.src, nil }
func (s *stubSourceRepo) ListActive(_ context.Context) ([]entity.Source, error)      { return []entity.Source{s.src}, nil }
func (s *stubSourceRepo) Create(_ context.Context, src entity.Source) (entity.Source, error) {
	return src, nil
}
func (s *stubSourceRepo) Update(_ context.Context, _ entity.Source) error     { return nil }
func (s *stubSourceRepo) SoftDelete(_ context.Context, _ string, _ int) error { return nil }
func (s *stubSourceRepo) UpdateSyncProgress(_ context.Context, _, status string, p int, _ string) error {
	s.status = status
	s.progress = append(s.progress, p)
	return nil
}
func (s *stubSourceRepo) TryStartSyncJob(_ context.Context, sourceID, trig string) (entity.SyncJob, error) {
	return entity.SyncJob{ID: "job-1", SourceID: sourceID, Status: "running", TriggerType: trig}, nil
}
func (s *stubSourceRepo) FinishSyncJob(_ context.Context, _, status string, _, deleted int, _ string) error {
	s.status = status
	s.deleted = deleted
	return nil
}

type stubWorker struct{}

func (stubWorker) Health(_ context.Context) (entity.WorkerHealth, error) {
	return entity.WorkerHealth{Status: "ok"}, nil
}
func (stubWorker) ParseAndChunk(_ context.Context, req entity.ParseRequest) (entity.ParsedDocument, error) {
	b, _ := io.ReadAll(req.Content)
	return entity.ParsedDocument{
		RawContent: string(b),
		Chunks:     []entity.Chunk{{ChunkIndex: 0, ContentText: string(b), SearchText: string(b)}},
	}, nil
}
func (stubWorker) EmbedTexts(_ context.Context, texts []string, _ entity.EmbedPurpose) (entity.EmbedResult, error) {
	vecs := make([][]float32, len(texts))
	for i := range vecs {
		vecs[i] = []float32{1, 0, 0}
	}
	return entity.EmbedResult{Vectors: vecs, Model: "test", Dimensions: 3}, nil
}
func (stubWorker) AnalyzeQuery(_ context.Context, _ string) (entity.QueryAnalysis, error) {
	return entity.QueryAnalysis{}, nil
}

type stubDocRepo struct {
	softDeletedMissing bool
	purged             bool
}

func (d *stubDocRepo) GetByID(_ context.Context, id string) (entity.Document, error) {
	return entity.Document{ID: id}, nil
}
func (d *stubDocRepo) GetByExternalID(_ context.Context, _, _ string) (entity.Document, error) {
	return entity.Document{}, os.ErrNotExist
}
func (d *stubDocRepo) GetVersion(_ context.Context, _ string, _ int) (entity.DocumentVersion, error) {
	return entity.DocumentVersion{}, os.ErrNotExist
}
func (d *stubDocRepo) ListVersions(_ context.Context, _ string) ([]entity.DocumentVersion, error) {
	return nil, nil
}
func (d *stubDocRepo) ListMetadata(_ context.Context, _ bool) ([]entity.Document, error) { return nil, nil }
func (d *stubDocRepo) SaveParsedVersionTx(_ context.Context, doc entity.Document, _ entity.DocumentVersion, _ entity.ParsedDocument) (entity.Document, error) {
	doc.ID = "doc-saved"
	return doc, nil
}
func (d *stubDocRepo) UpdateFlags(_ context.Context, _ string, _ []string) error { return nil }
func (d *stubDocRepo) SoftDelete(_ context.Context, _ string, _ int) error       { return nil }
func (d *stubDocRepo) SoftDeleteMissing(_ context.Context, _ string, _ []string, _ int) (int, error) {
	d.softDeletedMissing = true
	return 1, nil
}
func (d *stubDocRepo) Restore(_ context.Context, _ string) error { return nil }
func (d *stubDocRepo) PurgeExpired(_ context.Context) (entity.PurgeResult, error) {
	d.purged = true
	return entity.PurgeResult{PurgedDocuments: 2, PrunedEntities: 3, PrunedACLs: 1}, nil
}
func (d *stubDocRepo) GetChunksByDocument(_ context.Context, _ string) ([]entity.Chunk, error) { return nil, nil }
func (d *stubDocRepo) GetGraphByDocument(_ context.Context, _ string) (entity.GraphSubgraph, error) { return entity.GraphSubgraph{}, nil }
func (d *stubDocRepo) ListEntities(_ context.Context, _ []string, _ string, _ int) ([]entity.GraphNode, error) { return nil, nil }

func TestSyncManagerAndRetentionRunner(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "guide.md"), []byte("# Guide"), 0o600)

	rawCfg, _ := json.Marshal(entity.SourceConfig{})
	srcRepo := &stubSourceRepo{
		src: entity.Source{ID: "src-1", Name: "Demo", Type: entity.SourceDemoSeed, ConfigEncrypted: rawCfg, CreatedBy: "u-1"},
	}
	docRepo := &stubDocRepo{}
	log := logger.New("debug", os.Stdout)
	orch := ingestion.NewOrchestrator(ingestion.OrchestratorConfig{ChunkSize: 500}, stubWorker{}, docRepo, nil, nil, log)
	reg := connectors.NewRegistry(connectors.NewDemoSeedConnector(dir))

	mgr := NewSyncManager(srcRepo, docRepo, reg, orch, nil, 30, log)
	if err := mgr.TriggerSync(t.Context(), "src-1", "manual"); err != nil {
		t.Fatalf("TriggerSync failed: %v", err)
	}
	if srcRepo.status != "ok" || !docRepo.softDeletedMissing || srcRepo.deleted != 1 {
		t.Fatalf("expected ok status and soft-delete missing cleanup, got status=%s deleted=%d", srcRepo.status, srcRepo.deleted)
	}

	ret := NewRetentionRunner(docRepo, log)
	res, err := ret.RunPurge(t.Context())
	if err != nil || !docRepo.purged || res.PurgedDocuments != 2 {
		t.Fatalf("RunPurge unexpected: %+v err=%v", res, err)
	}
}
