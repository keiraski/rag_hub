package entity

import "time"

// RetrieveRequest describes a hybrid knowledge search query.
type RetrieveRequest struct {
	Query       string    `json:"query"`
	SourceIDs   []string  `json:"source_ids,omitempty"`
	TopK        int       `json:"top_k"`
	UseGraph    bool      `json:"use_graph"`
	QueryVector []float32 `json:"-"`
	EmbedModel  string    `json:"-"`
	EmbedDim    int       `json:"-"`
	SeedLemmas  []string  `json:"-"`
}

// RetrieveHit represents a single masked fragment returned to an agent or LLM.
type RetrieveHit struct {
	ChunkID      string   `json:"chunk_id"`
	DocumentID   string   `json:"document_id"`
	DocumentName string   `json:"document_title"`
	SourceID     string   `json:"source_id"`
	SourceURL    string   `json:"source_url,omitempty"`
	VersionNum   int      `json:"version_num"`
	PageNumber   *int     `json:"page_number,omitempty"`
	SectionPath  string   `json:"section_path"`
	Text         string   `json:"text"`
	Score        float32  `json:"score"`
	Channels     []string `json:"channels"`
	MaskedFlags  []string `json:"masked_flags,omitempty"`
}

// GraphNode represents a visible entity in the knowledge graph.
type GraphNode struct {
	ID            string `json:"id"`
	EntityType    string `json:"entity_type"`
	CanonicalName string `json:"canonical_name"`
}

// GraphEdge represents a provenance-verified relation between entities.
type GraphEdge struct {
	FromEntityID string  `json:"from_entity_id"`
	ToEntityID   string  `json:"to_entity_id"`
	RelationType string  `json:"relation_type"`
	DocumentID   string  `json:"document_id"`
	Weight       float32 `json:"weight"`
}

// GraphExploreRequest requests a 1-2 hop subgraph around an entity or document.
type GraphExploreRequest struct {
	EntityName string `json:"entity_name,omitempty"`
	DocumentID string `json:"document_id,omitempty"`
	Hops       int    `json:"hops"`
}

// GraphSubgraph holds ACL-filtered nodes and edges.
type GraphSubgraph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// RetrieveResult contains masked search hits, graph context, and telemetry metadata.
type RetrieveResult struct {
	RequestID      string         `json:"request_id"`
	PolicyDecision string         `json:"policy_decision"`
	Strategy       string         `json:"strategy"` // tri_hybrid | bm25_graph_fallback
	RerankApplied  bool           `json:"rerank_applied"`
	TopScore       float32        `json:"top_score"`
	IsNoAnswer     bool           `json:"is_no_answer"`
	Hits           []RetrieveHit  `json:"hits"`
	Graph          GraphSubgraph  `json:"graph"`
	SpansMS        map[string]int `json:"spans_ms"`
	UsageEvents    []DocUsageEvent `json:"-"`
	DLPEvents      []DLPEvent     `json:"-"`
}

// GenerateOptions configures optional LLM generation.
type GenerateOptions struct {
	MaxTokens   int     `json:"max_tokens,omitempty"`
	Temperature float32 `json:"temperature,omitempty"`
	JSONMode    bool    `json:"json_mode,omitempty"`
}

// LLMOutput captures generated text and token usage telemetry.
type LLMOutput struct {
	Text         string `json:"text"`
	Model        string `json:"model"`
	TokensIn     int    `json:"tokens_in"`
	TokensOut    int    `json:"tokens_out"`
	FallbackUsed bool   `json:"fallback_used"`
}

// AuditRecord captures one REST or MCP query lifecycle without raw PII.
type AuditRecord struct {
	ID                string         `json:"id"`
	TraceID           string         `json:"trace_id"`
	AgentID           string         `json:"agent_id,omitempty"`
	UserID            string         `json:"user_id,omitempty"`
	DocumentID        string         `json:"document_id,omitempty"`
	ClientID          string         `json:"client_id,omitempty"`
	RoleSnapshot      []string       `json:"role_snapshot"`
	Endpoint          string         `json:"endpoint"`
	QueryTextRedacted string         `json:"query_text_redacted,omitempty"`
	PolicyDecision    string         `json:"policy_decision"`
	PolicyRuleID      string         `json:"policy_rule_id,omitempty"`
	DenyReason        string         `json:"deny_reason,omitempty"`
	RetrievalStrategy string         `json:"retrieval_strategy,omitempty"`
	RerankApplied     bool           `json:"rerank_applied"`
	ChunksReturned    int            `json:"chunks_returned"`
	CitationsCount    int            `json:"citations_count"`
	TopScore          *float32       `json:"top_score,omitempty"`
	IsNoAnswer        bool           `json:"is_no_answer"`
	LLMModel          string         `json:"llm_model,omitempty"`
	TokensIn          int            `json:"tokens_in"`
	TokensOut         int            `json:"tokens_out"`
	TotalDurationMS   int            `json:"total_duration_ms"`
	SpansMS           map[string]int `json:"spans_ms"`
	Feedback          string         `json:"feedback,omitempty"`
	FeedbackComment   string         `json:"feedback_comment,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
}

// DocUsageEvent tracks allowed document hits and denied-demand telemetry.
type DocUsageEvent struct {
	RequestID             string   `json:"request_id"`
	DocumentID            string   `json:"document_id"`
	DocumentTitleSnapshot string   `json:"document_title_snapshot"`
	SourceID              string   `json:"source_id,omitempty"`
	ChunkID               string   `json:"chunk_id,omitempty"`
	Channel               string   `json:"channel,omitempty"`
	RankPos               *int     `json:"rank_pos,omitempty"`
	Score                 *float32 `json:"score,omitempty"`
	WasPermitted          bool     `json:"was_permitted"`
}

// DLPEvent logs masked match counts without ever recording matched secret values.
type DLPEvent struct {
	RequestID     string `json:"request_id,omitempty"`
	DocumentID    string `json:"document_id,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	RuleName      string `json:"rule_name"`
	FlagCode      string `json:"flag_code"`
	Stage         string `json:"stage"` // ingestion_scan | retrieval_output | query_log
	ActionApplied string `json:"action_applied"`
	Location      string `json:"location"` // chunk_text | metadata | citation | query_log | feedback
	MatchesCount  int    `json:"matches_count"`
	WasDocFlagged bool   `json:"was_doc_flagged"`
}

// PurgeResult summarizes one RetentionJob execution.
type PurgeResult struct {
	PurgedDocuments int `json:"purged_documents"`
	PurgedSources   int `json:"purged_sources"`
	PrunedEntities  int `json:"pruned_entities"`
	PrunedACLs      int `json:"pruned_acls"`
}
