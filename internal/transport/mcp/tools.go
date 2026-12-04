package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/retrieval"
	"rag-hub/internal/security/alerts"
	"rag-hub/pkg/logger"
)

type toolListResult struct {
	Tools []toolDefinition `json:"tools"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type callToolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "list_sources",
			Description: "List active knowledge sources accessible to the current user and agent scope.",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			Name:        "search_knowledge",
			Description: "Run Tri-Hybrid retrieval (BM25 + pgvector + Provenance Graph) with RBAC pre-filtering and on-the-fly DLP masking.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":      map[string]any{"type": "string", "description": "Search query text"},
					"source_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"top_k":      map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
					"use_graph":  map[string]any{"type": "boolean"},
				},
				"required":             []string{"query"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "explore_entity_graph",
			Description: "Explore 1-2 hop entity relations strictly within documents permitted to the user and agent.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"entity_name": map[string]any{"type": "string"},
					"document_id": map[string]any{"type": "string"},
					"hops":        map[string]any{"type": "integer", "minimum": 1, "maximum": 2},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "get_document_section",
			Description: "Retrieve a DLP-masked document, historical version, or physical page when permitted by RBAC.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"document_id": map[string]any{"type": "string", "description": "Document UUID"},
					"version":     map[string]any{"type": "integer", "minimum": 1},
					"page":        map[string]any{"type": "integer", "minimum": 1},
				},
				"required":             []string{"document_id"},
				"additionalProperties": false,
			},
		},
	}
}

func (h *Handler) handleToolCall(w http.ResponseWriter, r *http.Request, actor entity.ActingUser, req rpcRequest, _ string) {
	var params callToolParams
	if len(req.Params) == 0 || json.Unmarshal(req.Params, &params) != nil || strings.TrimSpace(params.Name) == "" {
		writeRPCError(w, http.StatusOK, req.ID, -32602, "Invalid tools/call parameters")
		return
	}

	ctx := r.Context()
	switch params.Name {
	case "list_sources":
		h.callListSources(ctx, w, actor, req.ID)
	case "search_knowledge":
		h.callSearchKnowledge(ctx, w, actor, req.ID, params.Arguments)
	case "explore_entity_graph":
		h.callExploreEntityGraph(ctx, w, actor, req.ID, params.Arguments)
	case "get_document_section":
		h.callGetDocumentSection(ctx, w, actor, req.ID, params.Arguments)
	default:
		writeRPCError(w, http.StatusOK, req.ID, -32602, "Unknown tool: "+params.Name)
	}
}

func (h *Handler) callListSources(ctx context.Context, w http.ResponseWriter, actor entity.ActingUser, id json.RawMessage) {
	if h.deps.Policy == nil || h.deps.Sources == nil {
		writeToolError(w, id, "source listing dependencies unavailable")
		return
	}
	start := time.Now()
	allowedIDs, err := h.deps.Policy.ResolveAllowedSources(ctx, actor, "read")
	if err != nil {
		writeToolError(w, id, "failed to evaluate source permissions")
		return
	}
	sources, err := h.deps.Sources.ListActive(ctx)
	if err != nil {
		writeToolError(w, id, "failed to list sources")
		return
	}

	allowedSet := make(map[string]struct{}, len(allowedIDs))
	for _, sid := range allowedIDs {
		allowedSet[sid] = struct{}{}
	}
	type sourceSummary struct {
		ID         string     `json:"id"`
		Name       string     `json:"name"`
		SourceType string     `json:"source_type"`
		SyncStatus string     `json:"sync_status"`
		LastSyncAt *time.Time `json:"last_sync_at,omitempty"`
	}
	items := make([]sourceSummary, 0, len(allowedIDs))
	for _, src := range sources {
		if src.DeletedAt != nil {
			continue
		}
		if _, ok := allowedSet[src.ID]; !ok {
			continue
		}
		items = append(items, sourceSummary{
			ID:         src.ID,
			Name:       src.Name,
			SourceType: string(src.Type),
			SyncStatus: src.SyncStatus,
			LastSyncAt: src.LastSyncAt,
		})
	}
	h.recordMCPAudit(ctx, actor, "mcp:list_sources", "", "allow", "", len(items) == 0, start)
	writeToolJSON(w, id, map[string]any{"items": items})
}

func (h *Handler) callSearchKnowledge(ctx context.Context, w http.ResponseWriter, actor entity.ActingUser, id json.RawMessage, rawArgs json.RawMessage) {
	if h.deps.Retrieval == nil {
		writeToolError(w, id, "retrieval service unavailable")
		return
	}
	var args struct {
		Query     string   `json:"query"`
		SourceIDs []string `json:"source_ids"`
		TopK      int      `json:"top_k"`
		UseGraph  *bool    `json:"use_graph"`
	}
	if len(rawArgs) > 0 && json.Unmarshal(rawArgs, &args) != nil {
		writeToolError(w, id, "invalid search_knowledge arguments")
		return
	}
	if strings.TrimSpace(args.Query) == "" {
		writeToolError(w, id, "query is required")
		return
	}
	useGraph := true
	if args.UseGraph != nil {
		useGraph = *args.UseGraph
	}
	res, err := h.deps.Retrieval.Search(ctx, actor, "mcp:search_knowledge", entity.RetrieveRequest{
		Query:     args.Query,
		SourceIDs: args.SourceIDs,
		TopK:      args.TopK,
		UseGraph:  useGraph,
	})
	if err != nil {
		if errors.Is(err, retrieval.ErrAdminContentIsolation) {
			writeRPCError(w, http.StatusForbidden, id, -32000, "admin_content_isolation")
			return
		}
		writeToolError(w, id, err.Error())
		return
	}
	writeToolJSON(w, id, res)
}

func (h *Handler) callExploreEntityGraph(ctx context.Context, w http.ResponseWriter, actor entity.ActingUser, id json.RawMessage, rawArgs json.RawMessage) {
	if h.deps.Retrieval == nil {
		writeToolError(w, id, "retrieval service unavailable")
		return
	}
	var args entity.GraphExploreRequest
	if len(rawArgs) > 0 && json.Unmarshal(rawArgs, &args) != nil {
		writeToolError(w, id, "invalid explore_entity_graph arguments")
		return
	}
	if strings.TrimSpace(args.EntityName) == "" && strings.TrimSpace(args.DocumentID) == "" {
		writeToolError(w, id, "entity_name or document_id is required")
		return
	}
	if args.DocumentID != "" {
		if _, err := uuid.Parse(args.DocumentID); err != nil {
			writeToolError(w, id, "document_id must be a valid UUID")
			return
		}
	}
	sub, err := h.deps.Retrieval.ExploreGraphForActor(ctx, actor, "mcp:explore_entity_graph", args)
	if err != nil {
		if errors.Is(err, retrieval.ErrAdminContentIsolation) {
			writeRPCError(w, http.StatusForbidden, id, -32000, "admin_content_isolation")
			return
		}
		writeToolError(w, id, err.Error())
		return
	}
	writeToolJSON(w, id, sub)
}

func (h *Handler) callGetDocumentSection(ctx context.Context, w http.ResponseWriter, actor entity.ActingUser, id json.RawMessage, rawArgs json.RawMessage) {
	if h.deps.Policy == nil || h.deps.Documents == nil || h.deps.DLPRepo == nil || h.deps.DLP == nil {
		writeToolError(w, id, "document service dependencies unavailable")
		return
	}
	var args struct {
		DocumentID string `json:"document_id"`
		Version    int    `json:"version"`
		Page       int    `json:"page"`
	}
	if len(rawArgs) > 0 && json.Unmarshal(rawArgs, &args) != nil {
		writeToolError(w, id, "invalid get_document_section arguments")
		return
	}
	if _, err := uuid.Parse(strings.TrimSpace(args.DocumentID)); err != nil {
		writeToolError(w, id, "document_id must be a valid UUID")
		return
	}

	start := time.Now()
	dec, err := h.deps.Policy.CheckDocumentAccess(ctx, actor, args.DocumentID, "read")
	if err != nil {
		writeToolError(w, id, "failed to check document access")
		return
	}
	if dec.AdminIsolated {
		reqID := h.recordMCPAudit(ctx, actor, "mcp:get_document_section", args.DocumentID, "deny", "admin_content_isolation", true, start)
		h.recordDeniedAlert(ctx, actor, args.DocumentID, reqID, "admin_content_isolation", true)
		writeRPCError(w, http.StatusForbidden, id, -32000, "admin_content_isolation")
		return
	}
	if !dec.Allowed {
		if dec.DenyReason == "document_not_found" {
			writeToolError(w, id, "document_not_found")
			return
		}
		reqID := h.recordMCPAudit(ctx, actor, "mcp:get_document_section", args.DocumentID, "deny", dec.DenyReason, true, start)
		h.recordDeniedUsage(ctx, reqID, args.DocumentID)
		h.recordDeniedAlert(ctx, actor, args.DocumentID, reqID, dec.DenyReason, false)
		writeToolError(w, id, "access denied to document")
		return
	}

	doc, err := h.deps.Documents.GetByID(ctx, args.DocumentID)
	if err != nil || doc.DeletedAt != nil {
		writeToolError(w, id, "document_not_found")
		return
	}
	versionNum := args.Version
	if versionNum <= 0 {
		versionNum = doc.CurrentVersion
	}
	ver, err := h.deps.Documents.GetVersion(ctx, args.DocumentID, versionNum)
	if err != nil {
		writeToolError(w, id, "document version not found")
		return
	}

	content, pageNum, totalPages, ok := extractPageContent(ver, args.Page)
	if !ok {
		writeToolError(w, id, "document page not found")
		return
	}

	rules, err := h.deps.DLPRepo.ListEnabled(ctx)
	if err != nil {
		writeToolError(w, id, "failed to load DLP rules")
		return
	}
	outputRules := filterOutputRules(rules)
	contentRes, err := h.deps.DLP.Sanitize(ctx, content, doc.ID, doc.SensitivityFlags, outputRules)
	if err != nil {
		writeToolError(w, id, "failed to sanitize document content")
		return
	}
	titleRes, err := h.deps.DLP.Sanitize(ctx, doc.Title, doc.ID, doc.SensitivityFlags, outputRules)
	if err != nil {
		writeToolError(w, id, "failed to sanitize document title")
		return
	}

	reqID := h.recordMCPAudit(ctx, actor, "mcp:get_document_section", doc.ID, "allow", "", false, start)
	h.recordDocumentUsageAndDLP(ctx, reqID, doc, titleRes.SanitizedText, contentRes.Matches, titleRes.Matches)

	writeToolJSON(w, id, map[string]any{
		"request_id":   reqID,
		"document_id":  doc.ID,
		"title":        titleRes.SanitizedText,
		"source_id":    doc.SourceID,
		"version_num":  ver.VersionNum,
		"page":         pageNum,
		"total_pages":  totalPages,
		"content":      contentRes.SanitizedText,
		"masked_flags": collectMatchFlags(contentRes.Matches, titleRes.Matches),
	})
}

func extractPageContent(ver entity.DocumentVersion, requestedPage int) (string, int, int, bool) {
	totalPages := len(ver.Pages)
	if totalPages == 0 {
		totalPages = 1
	}
	if requestedPage <= 0 {
		return ver.RawContent, 0, totalPages, true
	}
	if len(ver.Pages) == 0 {
		if requestedPage == 1 {
			return ver.RawContent, 1, 1, true
		}
		return "", 0, totalPages, false
	}
	runes := []rune(ver.RawContent)
	for _, p := range ver.Pages {
		if p.Page != requestedPage {
			continue
		}
		start := max(0, p.CharStart)
		end := min(len(runes), p.CharEnd)
		if start > end {
			start = end
		}
		return string(runes[start:end]), requestedPage, totalPages, true
	}
	return "", 0, totalPages, false
}

func filterOutputRules(rules []entity.DLPRule) []entity.DLPRule {
	out := make([]entity.DLPRule, 0, len(rules))
	for _, r := range rules {
		if r.IsEnabled && (r.Scope == entity.DLPScopeOutput || r.Scope == entity.DLPScopeBoth) {
			out = append(out, r)
		}
	}
	return out
}

func collectMatchFlags(groups ...[]entity.DLPMatch) []string {
	var flags []string
	for _, g := range groups {
		for _, m := range g {
			if m.FlagCode != "" && !slices.Contains(flags, m.FlagCode) {
				flags = append(flags, m.FlagCode)
			}
		}
	}
	if flags == nil {
		return []string{}
	}
	return flags
}

func (h *Handler) recordMCPAudit(
	ctx context.Context,
	actor entity.ActingUser,
	endpoint, docID, decision, denyReason string,
	isNoAnswer bool,
	start time.Time,
) string {
	reqID := uuid.NewString()
	if h.deps.Audit == nil {
		return reqID
	}
	traceID := logger.TraceIDFromContext(ctx)
	if _, err := uuid.Parse(traceID); err != nil {
		traceID = uuid.NewString()
	}
	roles := actor.Roles
	if roles == nil {
		roles = []string{}
	}
	chunksReturned, citations := 0, 0
	if decision == "allow" && docID != "" {
		chunksReturned, citations = 1, 1
	}
	rec := entity.AuditRecord{
		ID:              reqID,
		TraceID:         traceID,
		AgentID:         actor.AgentID,
		UserID:          actor.UserID,
		DocumentID:      docID,
		ClientID:        actor.ClientID,
		RoleSnapshot:    roles,
		Endpoint:        endpoint,
		PolicyDecision:  decision,
		DenyReason:      denyReason,
		ChunksReturned:  chunksReturned,
		CitationsCount:  citations,
		IsNoAnswer:      isNoAnswer,
		TotalDurationMS: int(time.Since(start).Milliseconds()),
		SpansMS:         map[string]int{},
	}
	if err := h.deps.Audit.RecordRequest(ctx, rec); err != nil {
		logger.FromContext(ctx, h.deps.Logger).WarnContext(ctx, "mcp: RecordRequest failed", slog.Any("error", err))
	}
	return reqID
}

func (h *Handler) recordDeniedUsage(ctx context.Context, reqID, docID string) {
	if h.deps.Audit == nil || h.deps.Documents == nil {
		return
	}
	title := docID
	if doc, err := h.deps.Documents.GetByID(ctx, docID); err == nil && doc.Title != "" {
		title = doc.Title
	}
	_ = h.deps.Audit.RecordUsage(ctx, []entity.DocUsageEvent{{
		RequestID:             reqID,
		DocumentID:            docID,
		DocumentTitleSnapshot: title,
		WasPermitted:          false,
	}})
}

func (h *Handler) recordDeniedAlert(ctx context.Context, actor entity.ActingUser, docID, reqID, reason string, adminIsolated bool) {
	if h.deps.Alerts == nil {
		return
	}
	if _, err := h.deps.Alerts.RecordAccessDenial(ctx, actor, docID, reqID, reason, adminIsolated); err != nil {
		logger.FromContext(ctx, h.deps.Logger).WarnContext(ctx, "mcp: RecordAccessDenial failed", slog.Any("error", err))
	}
}

func (h *Handler) recordDocumentUsageAndDLP(
	ctx context.Context,
	reqID string,
	doc entity.Document,
	sanitizedTitle string,
	contentMatches, titleMatches []entity.DLPMatch,
) {
	if h.deps.Audit == nil {
		return
	}
	_ = h.deps.Audit.RecordUsage(ctx, []entity.DocUsageEvent{{
		RequestID:             reqID,
		DocumentID:            doc.ID,
		DocumentTitleSnapshot: sanitizedTitle,
		SourceID:              doc.SourceID,
		WasPermitted:          true,
	}})
	var events []entity.DLPEvent
	if len(contentMatches) > 0 {
		events = append(events, alerts.BuildDLPEvents(reqID, doc.ID, "retrieval_output", "chunk_text", contentMatches)...)
	}
	if len(titleMatches) > 0 {
		events = append(events, alerts.BuildDLPEvents(reqID, doc.ID, "retrieval_output", "metadata", titleMatches)...)
	}
	if len(events) > 0 {
		_ = h.deps.Audit.RecordDLPEvents(ctx, events)
		for _, ev := range events {
			if !ev.WasDocFlagged {
				_ = h.deps.Audit.CreateOrDeduplicateAlert(ctx, entity.SecurityAlert{
					Severity:   "red",
					Category:   "unflagged_secret",
					DocumentID: doc.ID,
					RequestID:  reqID,
					FlagCode:   ev.FlagCode,
					Summary:    fmt.Sprintf("Unflagged %s detected in %s via MCP", ev.FlagCode, sanitizedTitle),
					Details:    map[string]any{"matches_count": ev.MatchesCount, "rule_name": ev.RuleName},
				})
			}
		}
	}
}

func writeToolJSON(w http.ResponseWriter, id json.RawMessage, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		writeToolError(w, id, "failed to encode tool result")
		return
	}
	writeRPCResult(w, http.StatusOK, id, callToolResult{
		Content: []toolContent{{Type: "text", Text: string(raw)}},
	})
}

func writeToolError(w http.ResponseWriter, id json.RawMessage, msg string) {
	writeRPCResult(w, http.StatusOK, id, callToolResult{
		Content: []toolContent{{Type: "text", Text: msg}},
		IsError: true,
	})
}
