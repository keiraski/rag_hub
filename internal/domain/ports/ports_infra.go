package ports

import (
	"context"

	"rag-hub/internal/domain/entity"
)

// AuditRecorder persists sanitized query audit logs, usage events, DLP counts, and alerts.
type AuditRecorder interface {
	RecordRequest(ctx context.Context, rec entity.AuditRecord) error
	RecordUsage(ctx context.Context, events []entity.DocUsageEvent) error
	RecordDLPEvents(ctx context.Context, events []entity.DLPEvent) error
	CreateOrDeduplicateAlert(ctx context.Context, alert entity.SecurityAlert) error
	UpdateFeedback(ctx context.Context, requestID, feedback, commentRedacted string) error
}

// MonitoringRepository serves dashboard KPIs, latencies, topics, dead knowledge, and denied demand.
type MonitoringRepository interface {
	GetDashboardSummary(ctx context.Context, hours int) (entity.DashboardSummary, error)
	ListAuditRecords(ctx context.Context, limit, offset int) ([]entity.AuditRecord, error)
	GetAuditDetail(ctx context.Context, id string) (entity.AuditDetail, error)
	GetDocumentStats(ctx context.Context, hours, limit int) ([]entity.DocumentStatItem, error)
	GetTopics(ctx context.Context, hours, limit int) ([]entity.TopicStatItem, error)
	GetDeadKnowledge(ctx context.Context, days, limit int) ([]entity.DeadKnowledgeItem, error)
	GetKnowledgeGaps(ctx context.Context, hours, limit int) ([]entity.KnowledgeGapItem, error)
	GetDeniedDemand(ctx context.Context, hours, limit int) ([]entity.DeniedDemandItem, error)
}

// SyncScheduler triggers manual and cron-based source synchronization.
type SyncScheduler interface {
	Start(ctx context.Context) error
	TriggerSync(ctx context.Context, sourceID, triggerType string) error
}

// RetentionJob executes physical cascade purge for records past 30-day retention.
type RetentionJob interface {
	RunPurge(ctx context.Context) (entity.PurgeResult, error)
}

// EventStreamHub broadcasts real-time audit and security alert events over SSE.
type EventStreamHub interface {
	Publish(eventType string, payload any)
	Subscribe(ctx context.Context) (<-chan []byte, func())
}
