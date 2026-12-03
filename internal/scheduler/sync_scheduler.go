package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"rag-hub/internal/connectors"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/ingestion"
	"rag-hub/pkg/logger"
)

// SyncManager runs manual and periodic connector syncs with per-source locking.
type SyncManager struct {
	sources       ports.SourceRepository
	docs          ports.DocumentRepository
	registry      *connectors.Registry
	orchestrator  *ingestion.Orchestrator
	cipher        ports.SecretCipher
	retentionDays int
	log           *slog.Logger
	mu            sync.Mutex
	lastRun       map[string]time.Time
}

// NewSyncManager constructs a SyncManager.
func NewSyncManager(
	sources ports.SourceRepository,
	docs ports.DocumentRepository,
	registry *connectors.Registry,
	orchestrator *ingestion.Orchestrator,
	cipher ports.SecretCipher,
	retentionDays int,
	log *slog.Logger,
) *SyncManager {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	return &SyncManager{
		sources:       sources,
		docs:          docs,
		registry:      registry,
		orchestrator:  orchestrator,
		cipher:        cipher,
		retentionDays: retentionDays,
		log:           log,
		lastRun:       make(map[string]time.Time),
	}
}

// Start polls scheduled sources periodically until ctx is cancelled.
func (s *SyncManager) Start(ctx context.Context) error {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			s.runDueSources(ctx)
		}
	}
}

func (s *SyncManager) runDueSources(ctx context.Context) {
	list, err := s.sources.ListActive(ctx)
	if err != nil {
		logger.FromContext(ctx, s.log).WarnContext(ctx, "scheduler list sources failed", slog.Any("error", err))
		return
	}
	for _, src := range list {
		if src.SyncSchedule == "" {
			continue
		}
		if s.shouldRunNow(src) {
			if err := s.TriggerSync(ctx, src.ID, "cron"); err != nil {
				logger.FromContext(ctx, s.log).WarnContext(ctx, "cron sync failed", slog.String("source_id", src.ID), slog.Any("error", err))
			}
		}
	}
}

func (s *SyncManager) shouldRunNow(src entity.Source) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok := s.lastRun[src.ID]
	if !ok && src.LastSyncAt != nil {
		last = *src.LastSyncAt
		ok = true
	}
	if ok && time.Since(last) < 55*time.Minute {
		return false
	}
	s.lastRun[src.ID] = time.Now()
	return true
}

// TriggerSync executes a single source synchronization cycle atomically.
func (s *SyncManager) TriggerSync(ctx context.Context, sourceID, triggerType string) error {
	src, err := s.sources.GetByID(ctx, sourceID)
	if err != nil {
		return fmt.Errorf("scheduler.TriggerSync get source: %w", err)
	}
	conn, err := s.registry.Get(src.Type)
	if err != nil {
		return err
	}
	job, err := s.sources.TryStartSyncJob(ctx, sourceID, triggerType)
	if err != nil {
		return err
	}
	_ = s.sources.UpdateSyncProgress(ctx, sourceID, "running", 5, "")

	cfg, err := s.decryptConfig(src.ConfigEncrypted)
	if err != nil {
		return s.failSync(ctx, sourceID, job.ID, err)
	}

	inv, err := conn.ListFiles(ctx, cfg, "")
	if err != nil {
		return s.failSync(ctx, sourceID, job.ID, err)
	}

	ownerID := src.CreatedBy
	processed := 0
	activeIDs := make([]string, 0, len(inv.Files))
	total := len(inv.Files)

	for i, meta := range inv.Files {
		activeIDs = append(activeIDs, meta.ExternalID)
		rc, openErr := conn.OpenFile(ctx, cfg, meta)
		if openErr != nil {
			logger.FromContext(ctx, s.log).WarnContext(ctx, "open file failed", slog.String("external_id", meta.ExternalID), slog.Any("error", openErr))
			continue
		}
		_, ingErr := s.orchestrator.IngestDocument(ctx, ingestion.IngestInput{
			SourceID:   sourceID,
			ExternalID: meta.ExternalID,
			Title:      meta.Title,
			MimeType:   meta.MimeType,
			SourceURL:  meta.SourceURL,
			OwnerID:    ownerID,
			Content:    rc,
		})
		_ = rc.Close()
		if ingErr != nil {
			logger.FromContext(ctx, s.log).WarnContext(ctx, "ingest file failed", slog.String("external_id", meta.ExternalID), slog.Any("error", ingErr))
			continue
		}
		processed++
		pct := 10 + ((i + 1) * 80 / max(total, 1))
		_ = s.sources.UpdateSyncProgress(ctx, sourceID, "running", pct, "")
	}

	deletedCount := 0
	if inv.Complete {
		deletedCount, _ = s.docs.SoftDeleteMissing(ctx, sourceID, activeIDs, s.retentionDays)
	}
	_ = s.sources.UpdateSyncProgress(ctx, sourceID, "ok", 100, "")
	_ = s.sources.FinishSyncJob(ctx, job.ID, "ok", processed, deletedCount, "")
	return nil
}

func (s *SyncManager) decryptConfig(enc []byte) (entity.SourceConfig, error) {
	if len(enc) == 0 || s.cipher == nil {
		return entity.SourceConfig{}, nil
	}
	plain, err := s.cipher.Decrypt(enc)
	if err != nil {
		return entity.SourceConfig{}, fmt.Errorf("scheduler.decryptConfig: %w", err)
	}
	var cfg entity.SourceConfig
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &cfg); err != nil {
			return entity.SourceConfig{}, fmt.Errorf("scheduler.decryptConfig json: %w", err)
		}
	}
	return cfg, nil
}

func (s *SyncManager) failSync(ctx context.Context, sourceID, jobID string, err error) error {
	msg := err.Error()
	_ = s.sources.UpdateSyncProgress(ctx, sourceID, "error", 0, msg)
	_ = s.sources.FinishSyncJob(ctx, jobID, "error", 0, 0, msg)
	return err
}
