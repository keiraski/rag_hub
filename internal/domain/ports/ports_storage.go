package ports

import (
	"context"
	"time"

	"rag-hub/internal/domain/entity"
)

// UserRepository manages users, roles, and active sessions.
type UserRepository interface {
	GetByID(ctx context.Context, id string) (entity.User, error)
	GetByEmail(ctx context.Context, email string) (entity.User, error)
	List(ctx context.Context) ([]entity.User, error)
	Create(ctx context.Context, user entity.User, roleIDs []string) (entity.User, error)
	SetActive(ctx context.Context, id string, active bool) error
	SetRoles(ctx context.Context, userID string, roleIDs []string, assignedBy string) error
	ListRoles(ctx context.Context) ([]entity.Role, error)
	CreateRole(ctx context.Context, role entity.Role) (entity.Role, error)
	SaveSession(ctx context.Context, sess entity.Session) error
	IsSessionActive(ctx context.Context, jti string) (bool, error)
	RevokeSession(ctx context.Context, jti string) error
}

// AgentRepository manages external agent credentials and source scopes.
type AgentRepository interface {
	GetByKeyHash(ctx context.Context, keyHash string) (entity.Agent, error)
	List(ctx context.Context) ([]entity.Agent, error)
	Create(ctx context.Context, agent entity.Agent) (entity.Agent, error)
	Update(ctx context.Context, agent entity.Agent) error
	RotateKey(ctx context.Context, id, prefix, hash string) error
	Delete(ctx context.Context, id string) error
	TouchLastUsed(ctx context.Context, id string) error
}

// SourceRepository manages data sources and sync job locks.
type SourceRepository interface {
	GetByID(ctx context.Context, id string) (entity.Source, error)
	ListActive(ctx context.Context) ([]entity.Source, error)
	Create(ctx context.Context, src entity.Source) (entity.Source, error)
	Update(ctx context.Context, src entity.Source) error
	SoftDelete(ctx context.Context, id string, retentionDays int) error
	UpdateSyncProgress(ctx context.Context, id, status string, progress int, lastErr string) error
	TryStartSyncJob(ctx context.Context, sourceID, triggerType string) (entity.SyncJob, error)
	FinishSyncJob(ctx context.Context, jobID, status string, processed, deleted int, errSummary string) error
}

// DocumentRepository manages documents, versions, chunks, and 30-day purge.
type DocumentRepository interface {
	GetByID(ctx context.Context, id string) (entity.Document, error)
	GetByExternalID(ctx context.Context, sourceID, externalID string) (entity.Document, error)
	GetVersion(ctx context.Context, docID string, versionNum int) (entity.DocumentVersion, error)
	ListVersions(ctx context.Context, docID string) ([]entity.DocumentVersion, error)
	ListMetadata(ctx context.Context, includeDeletedOnly bool) ([]entity.Document, error)
	SaveParsedVersionTx(ctx context.Context, doc entity.Document, ver entity.DocumentVersion, parsed entity.ParsedDocument) (entity.Document, error)
	UpdateFlags(ctx context.Context, docID string, flags []string) error
	SoftDelete(ctx context.Context, docID string, retentionDays int) error
	SoftDeleteMissing(ctx context.Context, sourceID string, activeExternalIDs []string, retentionDays int) (int, error)
	Restore(ctx context.Context, docID string) error
	PurgeExpired(ctx context.Context) (entity.PurgeResult, error)
	GetChunksByDocument(ctx context.Context, docID string) ([]entity.Chunk, error)
	GetGraphByDocument(ctx context.Context, docID string) (entity.GraphSubgraph, error)
	ListEntities(ctx context.Context, allowedDocIDs []string, query string, limit int) ([]entity.GraphNode, error)
}

// ACLRepository manages 2-level RBAC rules.
type ACLRepository interface {
	ListAll(ctx context.Context) ([]entity.ACLRule, error)
	ListForSubject(ctx context.Context, userID string, roleIDs []string) ([]entity.ACLRule, error)
	Create(ctx context.Context, rule entity.ACLRule) (entity.ACLRule, error)
	Update(ctx context.Context, rule entity.ACLRule) error
	Delete(ctx context.Context, id string) error
}

// DLPRepository manages global and document-scoped RE2 DLP rules.
type DLPRepository interface {
	ListEnabled(ctx context.Context) ([]entity.DLPRule, error)
	ListAll(ctx context.Context) ([]entity.DLPRule, error)
	GetByID(ctx context.Context, id string) (entity.DLPRule, error)
	Create(ctx context.Context, rule entity.DLPRule) (entity.DLPRule, error)
	Update(ctx context.Context, rule entity.DLPRule) error
	Delete(ctx context.Context, id string) error
}

// AlertRepository manages Traffic-Light alerts, bruteforce checks, and flag_requests.
type AlertRepository interface {
	ListAlerts(ctx context.Context, severity, status string, limit int) ([]entity.SecurityAlert, error)
	UpdateAlertStatus(ctx context.Context, id, status, resolvedBy string) error
	CountRecentDenials(ctx context.Context, userID, docID string, since time.Time) (int, error)
	ListFlagRequests(ctx context.Context, assignedTo string) ([]entity.FlagRequest, error)
	CreateFlagRequest(ctx context.Context, req entity.FlagRequest) (entity.FlagRequest, error)
	ResolveFlagRequest(ctx context.Context, id, status, resolvedBy, comment string) error
}
