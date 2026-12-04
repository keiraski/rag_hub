package entity

import "time"

// DeniedDemandItem summarizes repeated denied access to a protected document.
type DeniedDemandItem struct {
	DocumentID  string `json:"document_id"`
	Title       string `json:"document_title"`
	DeniedCount int64  `json:"denied_count"`
	UniqueUsers int64  `json:"unique_users"`
}

// AgentRequestStat summarizes query volume per registered agent.
type AgentRequestStat struct {
	AgentName string `json:"agent_name"`
	Count     int64  `json:"count"`
}

// EndpointRequestStat summarizes query volume per REST or MCP endpoint.
type EndpointRequestStat struct {
	Endpoint string `json:"endpoint"`
	Count    int64  `json:"count"`
}

// DashboardSummary aggregates system health, latency percentiles, DLP, and alert KPIs.
type DashboardSummary struct {
	PeriodHours         int                   `json:"period_hours"`
	TotalRequests       int64                 `json:"total_requests"`
	AllowedRequests     int64                 `json:"allowed_requests"`
	PartialDenyRequests int64                 `json:"partial_deny_requests"`
	DeniedRequests      int64                 `json:"denied_requests"`
	FallbackRequests    int64                 `json:"fallback_requests"`
	NoAnswerCount       int64                 `json:"no_answer_count"`
	CitationsRate       float64               `json:"citations_rate"`
	NoAnswerRate        float64               `json:"no_answer_rate"`
	HelpfulCount        int64                 `json:"helpful_count"`
	UnhelpfulCount      int64                 `json:"unhelpful_count"`
	P50LatencyMS        float64               `json:"p50_latency_ms"`
	P95LatencyMS        float64               `json:"p95_latency_ms"`
	ActiveDocuments     int64                 `json:"active_documents"`
	DeletedDocuments    int64                 `json:"deleted_documents"`
	TotalChunks         int64                 `json:"total_chunks"`
	ActiveSources       int64                 `json:"active_sources"`
	DLPTotalMatches     int64                 `json:"dlp_total_matches"`
	DLPUnflaggedMatches int64                 `json:"dlp_unflagged_matches"`
	OpenAlerts          int64                 `json:"open_alerts"`
	OrangeAlerts        int64                 `json:"orange_alerts"`
	RedAlerts           int64                 `json:"red_alerts"`
	RequestsByAgent     []AgentRequestStat    `json:"requests_by_agent"`
	RequestsByEndpoint  []EndpointRequestStat `json:"requests_by_endpoint"`
}

// AuditDetail holds a single audit request with permitted usage events and DLP redaction counts.
type AuditDetail struct {
	Record      AuditRecord     `json:"record"`
	UsageEvents []DocUsageEvent `json:"usage_events"`
	DLPEvents   []DLPEvent      `json:"dlp_events"`
}

// DocumentStatItem summarizes permitted retrieval frequency and scores for an active document.
type DocumentStatItem struct {
	DocumentID   string    `json:"document_id"`
	Title        string    `json:"title"`
	SourceID     string    `json:"source_id"`
	SourceName   string    `json:"source_name"`
	HitCount     int64     `json:"hit_count"`
	RequestCount int64     `json:"request_count"`
	AvgScore     float64   `json:"avg_score"`
	LastUsedAt   time.Time `json:"last_used_at"`
}

// TopicStatItem summarizes popular retrieved entities and document tags.
type TopicStatItem struct {
	Topic        string `json:"topic"`
	Kind         string `json:"kind"` // entity | tag
	RequestCount int64  `json:"request_count"`
	Hits         int64  `json:"hits"`
}

// DeadKnowledgeItem represents an active document with zero permitted hits over a lookback period.
type DeadKnowledgeItem struct {
	DocumentID  string    `json:"document_id"`
	Title       string    `json:"title"`
	SourceID    string    `json:"source_id"`
	SourceName  string    `json:"source_name"`
	IndexStatus string    `json:"index_status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// KnowledgeGapItem aggregates redacted queries that resulted in no-answer or low relevance scores.
type KnowledgeGapItem struct {
	QueryText     string    `json:"query_text"`
	Occurrences   int64     `json:"occurrences"`
	NoAnswerCount int64     `json:"no_answer_count"`
	AvgTopScore   float64   `json:"avg_top_score"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}
