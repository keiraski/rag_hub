package entity

import "time"

// ACLRule defines a source- or document-level permission entry.
type ACLRule struct {
	ID           string    `json:"id"`
	SubjectType  string    `json:"subject_type"`  // role | user
	SubjectID    string    `json:"subject_id"`
	ResourceType string    `json:"resource_type"` // source | document
	ResourceID   string    `json:"resource_id"`
	Actions      []string  `json:"actions"`
	Effect       string    `json:"effect"` // allow | deny
	GrantedBy    string    `json:"granted_by,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// DLPAction defines how matched sensitive values are masked.
type DLPAction string

const (
	DLPActionMaskTail DLPAction = "mask_tail"
	DLPActionRedact   DLPAction = "redact"
	DLPActionLabel    DLPAction = "label"
	DLPActionHash     DLPAction = "hash"
)

// DLPScope defines whether a rule applies at ingestion scan, output, or both.
type DLPScope string

const (
	DLPScopeIngestion DLPScope = "ingestion"
	DLPScopeOutput    DLPScope = "output"
	DLPScopeBoth      DLPScope = "both"
)

// DLPRule configures a linear RE2 redaction rule.
type DLPRule struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	FlagCode            string    `json:"flag_code"`
	PatternRE2          string    `json:"pattern_re2"`
	RegexFlags          string    `json:"regex_flags"`
	Scope               DLPScope  `json:"scope"`
	Action              DLPAction `json:"action"`
	LabelText           string    `json:"label_text,omitempty"`
	IsGlobalSafetyNet   bool      `json:"is_global_safety_net"`
	SeverityIfUnflagged string    `json:"severity_if_unflagged"` // orange | red
	ValidateChecksum    bool      `json:"validate_checksum"`
	Priority            int       `json:"priority"`
	Exceptions          []string  `json:"exceptions"`
	OwnerScopeDocID     string    `json:"owner_scope_doc_id,omitempty"`
	IsEnabled           bool      `json:"is_enabled"`
	CreatedBy           string    `json:"created_by,omitempty"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// DLPMatch represents non-sensitive position metadata for a DLP hit.
type DLPMatch struct {
	RuleID        string    `json:"rule_id"`
	RuleName      string    `json:"rule_name"`
	FlagCode      string    `json:"flag_code"`
	ActionApplied DLPAction `json:"action_applied"`
	Start         int       `json:"start"`
	End           int       `json:"end"`
	WasDocFlagged bool      `json:"was_doc_flagged"`
	Severity      string    `json:"severity"` // green | orange | red
}

// DLPResult holds masked text and match summaries without raw secret values.
type DLPResult struct {
	SanitizedText string     `json:"sanitized_text"`
	Matches       []DLPMatch `json:"matches"`
	RuleCounts    map[string]int `json:"rule_counts,omitempty"`
	HasUnflagged  bool       `json:"has_unflagged"`
	MaxSeverity   string     `json:"max_severity"` // green | orange | red
}

// RegexWarning reports static or sample-based RE2 linter diagnostics.
type RegexWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// DLPTestResult is returned by stateless POST /v1/dlp/test.
type DLPTestResult struct {
	SanitizedText string         `json:"sanitized_text"`
	Matches       []DLPMatch     `json:"matches"`
	Warnings      []RegexWarning `json:"warnings"`
	Valid         bool           `json:"valid"`
	Error         string         `json:"error,omitempty"`
}

// InjectionMatch describes a detected prompt-injection probe in query text.
type InjectionMatch struct {
	RuleName string `json:"rule_name"`
	Category string `json:"category"`
}

// SecurityAlert represents a Traffic-Light incident (orange/red) in security_alerts.
type SecurityAlert struct {
	ID          string         `json:"id"`
	Severity    string         `json:"severity"` // green | orange | red
	Category    string         `json:"category"`
	FlagCode    string         `json:"flag_code,omitempty"`
	DocumentID  string         `json:"document_id,omitempty"`
	UserID      string         `json:"user_id,omitempty"`
	AgentID     string         `json:"agent_id,omitempty"`
	RequestID   string         `json:"request_id,omitempty"`
	Summary     string         `json:"summary"`
	Details     map[string]any `json:"details_json,omitempty"`
	Status      string         `json:"status"` // open | flag_requested | resolved | dismissed
	ResolvedBy  string         `json:"resolved_by,omitempty"`
	ResolvedAt  *time.Time     `json:"resolved_at,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
}

// FlagRequest models an IB officer request asking a document owner to add a sensitivity flag.
type FlagRequest struct {
	ID                string     `json:"id"`
	DocumentID        string     `json:"document_id"`
	RequestedFlag     string     `json:"requested_flag"`
	Reason            string     `json:"reason"`
	AlertID           string     `json:"alert_id,omitempty"`
	RequestedBy       string     `json:"requested_by"`
	AssignedTo        string     `json:"assigned_to"`
	Status            string     `json:"status"` // pending | applied | rejected
	ResolvedBy        string     `json:"resolved_by,omitempty"`
	ResolutionComment string     `json:"resolution_comment,omitempty"`
	ResolvedAt        *time.Time `json:"resolved_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}
