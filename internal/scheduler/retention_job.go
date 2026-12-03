package scheduler

import (
	"context"
	"log/slog"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/logger"
)

// RetentionRunner periodically executes 30-day physical purge of soft-deleted items.
type RetentionRunner struct {
	docs ports.DocumentRepository
	log  *slog.Logger
}

// NewRetentionRunner constructs a RetentionRunner.
func NewRetentionRunner(docs ports.DocumentRepository, log *slog.Logger) *RetentionRunner {
	return &RetentionRunner{docs: docs, log: log}
}

// RunPurge runs physical cascade deletion once.
func (r *RetentionRunner) RunPurge(ctx context.Context) (entity.PurgeResult, error) {
	res, err := r.docs.PurgeExpired(ctx)
	if err != nil {
		return entity.PurgeResult{}, err
	}
	if res.PurgedDocuments > 0 || res.PurgedSources > 0 || res.PrunedEntities > 0 {
		logger.FromContext(ctx, r.log).InfoContext(ctx, "30-day retention purge completed",
			slog.Int("purged_documents", res.PurgedDocuments),
			slog.Int("purged_sources", res.PurgedSources),
			slog.Int("pruned_entities", res.PrunedEntities),
			slog.Int("pruned_acls", res.PrunedACLs),
		)
	}
	return res, nil
}

// Start runs RunPurge daily around 03:00 local time until ctx is cancelled.
func (r *RetentionRunner) Start(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	lastRunDate := ""

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			today := now.Format("2006-01-02")
			if now.Hour() == 3 && today != lastRunDate {
				lastRunDate = today
				if _, err := r.RunPurge(ctx); err != nil {
					logger.FromContext(ctx, r.log).ErrorContext(ctx, "retention purge failed", slog.Any("error", err))
				}
			}
		}
	}
}
