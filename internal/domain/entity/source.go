package entity

import "time"

// SourceType enumerates supported knowledge connectors.
type SourceType string

const (
	SourceYandexDisk SourceType = "yandex_disk"
	SourceGitHub     SourceType = "github"
	SourceUpload     SourceType = "upload"
	SourceDemoSeed   SourceType = "demo_seed"
)

// Source represents a configured knowledge source.
type Source struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Type            SourceType `json:"source_type"`
	ConfigEncrypted []byte     `json:"-"`
	SyncSchedule    string     `json:"sync_schedule,omitempty"`
	SyncStatus      string     `json:"sync_status"`
	SyncProgress    int        `json:"sync_progress"`
	LastSyncAt      *time.Time `json:"last_sync_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
	PurgeAfter      *time.Time `json:"purge_after,omitempty"`
	CreatedBy       string     `json:"created_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// SourceConfig holds decrypted connector parameters (never logged).
type SourceConfig struct {
	Token       string   `json:"token,omitempty"`
	Folders     []string `json:"folders,omitempty"`
	Owner       string   `json:"owner,omitempty"`
	Repo        string   `json:"repo,omitempty"`
	Branch      string   `json:"branch,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	Extensions  []string `json:"extensions,omitempty"`
}

// ConnectionInfo returns non-secret metadata from TestConnection.
type ConnectionInfo struct {
	ConnectedAs string `json:"connected_as"`
	Summary     string `json:"summary"`
}

// BrowseRequest selects a path/scope when exploring remote folders or repos.
type BrowseRequest struct {
	Path  string `json:"path,omitempty"`
	Owner string `json:"owner,omitempty"`
	Repo  string `json:"repo,omitempty"`
	Kind  string `json:"kind,omitempty"` // folder | repo | branch
}

// RemoteResource describes a browsable folder, repository, or branch.
type RemoteResource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	HasChild bool   `json:"has_child"`
}

// RemoteFileMeta describes a discovered remote document before download.
type RemoteFileMeta struct {
	ExternalID string    `json:"external_id"`
	Title      string    `json:"title"`
	MimeType   string    `json:"mime_type"`
	SourceURL  string    `json:"source_url"`
	RemoteHash string    `json:"remote_hash"`
	SizeBytes  int64     `json:"size_bytes"`
	ModifiedAt time.Time `json:"modified_at"`
}

// InventoryResult lists discovered remote files plus incremental sync cursor.
type InventoryResult struct {
	Files      []RemoteFileMeta `json:"files"`
	NextCursor string           `json:"next_cursor"`
	Complete   bool             `json:"complete"`
}

// SyncJob records a single connector sync execution.
type SyncJob struct {
	ID            string     `json:"id"`
	SourceID      string     `json:"source_id"`
	Status        string     `json:"status"`
	TriggerType   string     `json:"trigger_type"`
	DocsProcessed int        `json:"docs_processed"`
	DocsDeleted   int        `json:"docs_deleted"`
	ErrorSummary  string     `json:"error_summary,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}
