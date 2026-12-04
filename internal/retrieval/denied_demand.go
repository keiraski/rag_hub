package retrieval

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/logger"
)

// DeniedDemandWorker asynchronously records BM25 demand telemetry on denied documents
// into document_usage_events (was_permitted=FALSE) using a bounded worker pool.
type DeniedDemandWorker struct {
	queue     chan deniedDemandJob
	workers   int
	timeout   time.Duration
	store     Store
	audit     ports.AuditRecorder
	dlpRepo   ports.DLPRepository
	dlpEngine ports.DLPEngine
	log       *slog.Logger

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	startOnce sync.Once
	stopOnce  sync.Once
}

// NewDeniedDemandWorker creates a bounded async worker for Denied Demand tracking.
func NewDeniedDemandWorker(
	store Store,
	audit ports.AuditRecorder,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	cfg Config,
	log *slog.Logger,
) *DeniedDemandWorker {
	norm := normalizeConfig(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	return &DeniedDemandWorker{
		queue:     make(chan deniedDemandJob, norm.DeniedDemandQueueSize),
		workers:   norm.DeniedDemandWorkers,
		timeout:   norm.DeniedDemandTimeout,
		store:     store,
		audit:     audit,
		dlpRepo:   dlpRepo,
		dlpEngine: dlpEngine,
		log:       log,
		ctx:       ctx,
		cancel:    cancel,
	}
}

// Start launches the fixed worker goroutines idempotently.
func (w *DeniedDemandWorker) Start() {
	if w == nil {
		return
	}
	w.startOnce.Do(func() {
		for range w.workers {
			w.wg.Add(1)
			go w.workerLoop()
		}
	})
}

// Enqueue submits a Denied Demand job without blocking the retrieval request path.
func (w *DeniedDemandWorker) Enqueue(job deniedDemandJob) bool {
	if w == nil || job.RequestID == "" || job.Query == "" || len(job.DeniedDocIDs) == 0 {
		return false
	}
	select {
	case <-w.ctx.Done():
		return false
	default:
	}
	select {
	case w.queue <- job:
		return true
	default:
		logger.FromContext(w.ctx, w.log).Warn("retrieval.denied_demand queue full, dropping job",
			slog.String("request_id", job.RequestID),
			slog.Int("denied_docs", len(job.DeniedDocIDs)),
		)
		return false
	}
}

// Stop signals workers to drain pending jobs and waits until completion or ctx cancellation.
func (w *DeniedDemandWorker) Stop(ctx context.Context) error {
	if w == nil {
		return nil
	}
	w.stopOnce.Do(func() {
		w.cancel()
	})
	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *DeniedDemandWorker) workerLoop() {
	defer w.wg.Done()
	for {
		select {
		case <-w.ctx.Done():
			w.drain()
			return
		case job := <-w.queue:
			w.processJob(job)
		}
	}
}

func (w *DeniedDemandWorker) drain() {
	for {
		select {
		case job := <-w.queue:
			w.processJob(job)
		default:
			return
		}
	}
}

func (w *DeniedDemandWorker) processJob(job deniedDemandJob) {
	if w.store == nil || w.audit == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), w.timeout)
	defer cancel()

	hits, err := w.store.SearchBM25(ctx, job.DeniedDocIDs, job.Query, 10)
	if err != nil {
		logger.FromContext(ctx, w.log).WarnContext(ctx, "retrieval.denied_demand bm25 lookup failed",
			slog.String("request_id", job.RequestID), slog.Any("error", err))
		return
	}
	if len(hits) == 0 {
		return
	}

	outputRules, dlpErr := loadOutputRules(ctx, w.dlpRepo, w.dlpEngine)
	if dlpErr != nil {
		logger.FromContext(ctx, w.log).WarnContext(ctx, "retrieval.denied_demand dlp unavailable, redacting titles",
			slog.String("request_id", job.RequestID), slog.Any("error", dlpErr))
	}

	events := w.buildDeniedEvents(ctx, job.RequestID, hits, outputRules, dlpErr == nil)
	if len(events) == 0 {
		return
	}
	if err := w.audit.RecordUsage(ctx, events); err != nil {
		logger.FromContext(ctx, w.log).WarnContext(ctx, "retrieval.denied_demand record usage failed",
			slog.String("request_id", job.RequestID), slog.Any("error", err))
	}
}

func (w *DeniedDemandWorker) buildDeniedEvents(
	ctx context.Context,
	requestID string,
	hits []candidateHit,
	outputRules []entity.DLPRule,
	dlpReady bool,
) []entity.DocUsageEvent {
	seenDocs := make(map[string]struct{}, len(hits))
	events := make([]entity.DocUsageEvent, 0, len(hits))
	for _, h := range hits {
		if h.DocumentID == "" {
			continue
		}
		if _, exists := seenDocs[h.DocumentID]; exists {
			continue
		}
		seenDocs[h.DocumentID] = struct{}{}

		title := "[REDACTED_TITLE]"
		if dlpReady {
			if res, err := w.dlpEngine.SanitizeQuery(ctx, h.DocumentTitle, outputRules); err == nil {
				title = res.SanitizedText
			}
		}
		rank := len(events) + 1
		score := h.ChannelScore
		events = append(events, entity.DocUsageEvent{
			RequestID:             requestID,
			DocumentID:            h.DocumentID,
			DocumentTitleSnapshot: title,
			SourceID:              h.SourceID,
			ChunkID:               h.ChunkID,
			Channel:               "bm25",
			RankPos:               &rank,
			Score:                 &score,
			WasPermitted:          false,
		})
	}
	return events
}
