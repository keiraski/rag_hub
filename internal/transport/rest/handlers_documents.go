package rest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/ingestion"
	"rag-hub/internal/security/alerts"
	"rag-hub/pkg/logger"
)

const maxUploadBytes = 32 << 20 // 32 MiB

// DocumentIngester ingests uploaded documents into the knowledge catalog.
type DocumentIngester interface {
	IngestDocument(ctx context.Context, in ingestion.IngestInput) (ingestion.IngestOutcome, error)
}

// DocumentHandlers serves catalog, versioning, chunk/graph inspection, upload, and soft-delete endpoints.
type DocumentHandlers struct {
	docs          ports.DocumentRepository
	sources       ports.SourceRepository
	policy        ports.PolicyEngine
	dlpRepo       ports.DLPRepository
	dlpEngine     ports.DLPEngine
	audit         ports.AuditRecorder
	alertSvc      *alerts.Service
	ingester      DocumentIngester
	retentionDays int
	log           *slog.Logger
}

// NewDocumentHandlers constructs DocumentHandlers.
func NewDocumentHandlers(
	docs ports.DocumentRepository,
	sources ports.SourceRepository,
	policy ports.PolicyEngine,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	audit ports.AuditRecorder,
	alertSvc *alerts.Service,
	ingester DocumentIngester,
	retentionDays int,
	log *slog.Logger,
) *DocumentHandlers {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	return &DocumentHandlers{
		docs:          docs,
		sources:       sources,
		policy:        policy,
		dlpRepo:       dlpRepo,
		dlpEngine:     dlpEngine,
		audit:         audit,
		alertSvc:      alertSvc,
		ingester:      ingester,
		retentionDays: retentionDays,
		log:           log,
	}
}

func (h *DocumentHandlers) ListDocuments(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	items, err := h.docs.ListMetadata(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "documents_list_failed", err.Error())
		return
	}
	if !hasCatalogAdminRole(actor.Roles) {
		dec, err := h.policy.ResolveAllowedDocuments(r.Context(), actor, nil, "read")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "documents_policy_failed", err.Error())
			return
		}
		allowed := make(map[string]struct{}, len(dec.AllowedDocIDs))
		for _, id := range dec.AllowedDocIDs {
			allowed[id] = struct{}{}
		}
		filtered := make([]entity.Document, 0, len(dec.AllowedDocIDs))
		for _, d := range items {
			if _, ok := allowed[d.ID]; ok {
				filtered = append(filtered, d)
			}
		}
		items = filtered
	}
	if items == nil {
		items = []entity.Document{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *DocumentHandlers) ListTrash(w http.ResponseWriter, r *http.Request) {
	items, err := h.docs.ListMetadata(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "documents_trash_failed", err.Error())
		return
	}
	if items == nil {
		items = []entity.Document{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *DocumentHandlers) GetDocument(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	docID := r.PathValue("id")
	if _, err := uuid.Parse(docID); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid document id")
		return
	}

	versionNum, pageNum, ok := parseVersionAndPageQuery(w, r)
	if !ok {
		return
	}

	start := time.Now()
	if !h.authorizeDocRead(r.Context(), w, actor, docID, "/v1/documents/{id}", start) {
		return
	}

	doc, err := h.docs.GetByID(r.Context(), docID)
	if err != nil || doc.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "document_not_found", "document not found")
		return
	}
	if versionNum <= 0 {
		versionNum = doc.CurrentVersion
	}
	ver, err := h.docs.GetVersion(r.Context(), docID, versionNum)
	if err != nil {
		writeError(w, http.StatusNotFound, "version_not_found", "document version not found")
		return
	}

	content, resolvedPage, totalPages, foundPage := sliceVersionPage(ver, pageNum)
	if !foundPage {
		writeError(w, http.StatusNotFound, "page_not_found", "document page not found")
		return
	}

	outRules, err := h.loadOutputRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_unavailable", err.Error())
		return
	}
	contentRes, err := h.dlpEngine.Sanitize(r.Context(), content, doc.ID, doc.SensitivityFlags, outRules)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_sanitize_failed", err.Error())
		return
	}
	titleRes, err := h.dlpEngine.Sanitize(r.Context(), doc.Title, doc.ID, doc.SensitivityFlags, outRules)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_sanitize_failed", err.Error())
		return
	}

	reqID := h.recordDocAudit(r.Context(), actor, "/v1/documents/{id}", doc.ID, "allow", "", false, start)
	h.recordDocUsageAndDLP(r.Context(), reqID, doc, titleRes.SanitizedText, contentRes.Matches, titleRes.Matches)

	writeJSON(w, http.StatusOK, map[string]any{
		"request_id":        reqID,
		"id":                doc.ID,
		"source_id":         doc.SourceID,
		"title":             titleRes.SanitizedText,
		"mime_type":         doc.MimeType,
		"source_url":        doc.SourceURL,
		"owner_id":          doc.OwnerID,
		"version_num":       ver.VersionNum,
		"page":              resolvedPage,
		"total_pages":       totalPages,
		"content":           contentRes.SanitizedText,
		"sensitivity_flags": nonNilStrs(doc.SensitivityFlags),
		"tags":              nonNilStrs(doc.Tags),
		"masked_flags":      collectDLPFlags(contentRes.Matches, titleRes.Matches),
	})
}

func (h *DocumentHandlers) ListVersions(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	docID := r.PathValue("id")
	if _, err := uuid.Parse(docID); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid document id")
		return
	}
	if !h.authorizeDocRead(r.Context(), w, actor, docID, "/v1/documents/{id}/versions", time.Now()) {
		return
	}
	items, err := h.docs.ListVersions(r.Context(), docID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "versions_list_failed", err.Error())
		return
	}
	if items == nil {
		items = []entity.DocumentVersion{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *DocumentHandlers) GetChunks(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	docID := r.PathValue("id")
	if _, err := uuid.Parse(docID); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid document id")
		return
	}
	if !h.authorizeDocRead(r.Context(), w, actor, docID, "/v1/documents/{id}/chunks", time.Now()) {
		return
	}
	doc, err := h.docs.GetByID(r.Context(), docID)
	if err != nil || doc.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "document_not_found", "document not found")
		return
	}
	chunks, err := h.docs.GetChunksByDocument(r.Context(), docID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chunks_list_failed", err.Error())
		return
	}
	outRules, err := h.loadOutputRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_unavailable", err.Error())
		return
	}
	for i := range chunks {
		txtRes, err := h.dlpEngine.Sanitize(r.Context(), chunks[i].ContentText, doc.ID, doc.SensitivityFlags, outRules)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "dlp_sanitize_failed", err.Error())
			return
		}
		secRes, err := h.dlpEngine.Sanitize(r.Context(), chunks[i].SectionPath, doc.ID, doc.SensitivityFlags, outRules)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "dlp_sanitize_failed", err.Error())
			return
		}
		chunks[i].ContentText = txtRes.SanitizedText
		chunks[i].SectionPath = secRes.SanitizedText
		chunks[i].SearchText = ""
		chunks[i].Embedding = nil
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": chunks})
}

func (h *DocumentHandlers) GetDocumentGraph(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	docID := r.PathValue("id")
	if _, err := uuid.Parse(docID); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid document id")
		return
	}
	if !h.authorizeDocRead(r.Context(), w, actor, docID, "/v1/documents/{id}/graph", time.Now()) {
		return
	}
	sub, err := h.docs.GetGraphByDocument(r.Context(), docID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "document_graph_failed", err.Error())
		return
	}
	sanitized, err := h.sanitizeNodes(r.Context(), sub)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_sanitize_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sanitized)
}

func (h *DocumentHandlers) ListEntities(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	dec, err := h.policy.ResolveAllowedDocuments(r.Context(), actor, nil, "search")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "entities_policy_failed", err.Error())
		return
	}
	if dec.AdminIsolated {
		writeError(w, http.StatusForbidden, "admin_content_isolation", "admin and security_officer cannot access content entities")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := parseIntQuery(r, "limit", 100)
	nodes, err := h.docs.ListEntities(r.Context(), dec.AllowedDocIDs, q, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "entities_list_failed", err.Error())
		return
	}
	sub, err := h.sanitizeNodes(r.Context(), entity.GraphSubgraph{Nodes: nodes})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_sanitize_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": sub.Nodes})
}

func (h *DocumentHandlers) UploadDocument(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	if h.ingester == nil {
		writeError(w, http.StatusServiceUnavailable, "ingestion_unavailable", "ingestion orchestrator is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := r.ParseMultipartForm(maxUploadBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_multipart", err.Error())
		return
	}

	sourceID := strings.TrimSpace(r.FormValue("source_id"))
	if _, err := uuid.Parse(sourceID); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "valid source_id is required")
		return
	}
	src, err := h.sources.GetByID(r.Context(), sourceID)
	if err != nil || src.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "source not found")
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "file field is required")
		return
	}
	defer file.Close()

	if !isSupportedUploadExt(header.Filename) {
		writeError(w, http.StatusBadRequest, "unsupported_file_type", "supported formats: pdf, docx, md, txt, html")
		return
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "file_read_failed", err.Error())
		return
	}
	if len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "validation_error", "uploaded file must not be empty")
		return
	}

	title := strings.TrimSpace(r.FormValue("title"))
	if title == "" {
		title = header.Filename
	}
	externalID := strings.TrimSpace(r.FormValue("external_id"))
	if externalID == "" {
		externalID = header.Filename
	}
	mimeType := strings.TrimSpace(header.Header.Get("Content-Type"))
	if mimeType == "" || mimeType == "application/octet-stream" {
		mimeType = mimeFromFilename(header.Filename)
	}
	flags := parseFormFlags(r.MultipartForm.Value["sensitivity_flags"])

	outcome, err := h.ingester.IngestDocument(r.Context(), ingestion.IngestInput{
		SourceID:         sourceID,
		ExternalID:       externalID,
		Title:            title,
		MimeType:         mimeType,
		OwnerID:          actor.UserID,
		SensitivityFlags: flags,
		Content:          bytes.NewReader(raw),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "upload_ingest_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, outcome.Document)
}

func (h *DocumentHandlers) DeleteDocument(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	docID := r.PathValue("id")
	if _, err := uuid.Parse(docID); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid document id")
		return
	}
	doc, err := h.docs.GetByID(r.Context(), docID)
	if err != nil || doc.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "document_not_found", "document not found")
		return
	}
	if !slices.Contains(actor.Roles, "platform_admin") && doc.OwnerID != actor.UserID {
		writeError(w, http.StatusForbidden, "forbidden", "only document owner or platform_admin can delete document")
		return
	}
	if err := h.docs.SoftDelete(r.Context(), docID, h.retentionDays); err != nil {
		writeError(w, http.StatusInternalServerError, "document_delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": docID, "status": "deleted"})
}

func (h *DocumentHandlers) RestoreDocument(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	docID := r.PathValue("id")
	if _, err := uuid.Parse(docID); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid document id")
		return
	}
	doc, err := h.docs.GetByID(r.Context(), docID)
	if err != nil {
		writeError(w, http.StatusNotFound, "document_not_found", "document not found")
		return
	}
	if !slices.Contains(actor.Roles, "platform_admin") && doc.OwnerID != actor.UserID {
		writeError(w, http.StatusForbidden, "forbidden", "only document owner or platform_admin can restore document")
		return
	}
	if err := h.docs.Restore(r.Context(), docID); err != nil {
		writeError(w, http.StatusInternalServerError, "document_restore_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": docID, "status": "restored"})
}

func (h *DocumentHandlers) authorizeDocRead(
	ctx context.Context,
	w http.ResponseWriter,
	actor entity.ActingUser,
	docID string,
	endpoint string,
	start time.Time,
) bool {
	dec, err := h.policy.CheckDocumentAccess(ctx, actor, docID, "read")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "policy_check_failed", err.Error())
		return false
	}
	if dec.AdminIsolated {
		reqID := h.recordDocAudit(ctx, actor, endpoint, docID, "deny", "admin_content_isolation", true, start)
		if h.alertSvc != nil {
			_, _ = h.alertSvc.RecordAccessDenial(ctx, actor, docID, reqID, "admin_content_isolation", true)
		}
		writeError(w, http.StatusForbidden, "admin_content_isolation", "admin and security_officer roles cannot read document content")
		return false
	}
	if !dec.Allowed {
		if dec.DenyReason == "document_not_found" {
			writeError(w, http.StatusNotFound, "document_not_found", "document not found")
			return false
		}
		reqID := h.recordDocAudit(ctx, actor, endpoint, docID, "deny", dec.DenyReason, true, start)
		h.recordDeniedDocUsage(ctx, reqID, docID)
		if h.alertSvc != nil {
			_, _ = h.alertSvc.RecordAccessDenial(ctx, actor, docID, reqID, dec.DenyReason, false)
		}
		writeError(w, http.StatusForbidden, "forbidden", "access denied to document")
		return false
	}
	return true
}

func (h *DocumentHandlers) loadOutputRules(ctx context.Context) ([]entity.DLPRule, error) {
	if h.dlpRepo == nil || h.dlpEngine == nil {
		return nil, fmt.Errorf("dlp repository or engine not configured")
	}
	rules, err := h.dlpRepo.ListEnabled(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]entity.DLPRule, 0, len(rules))
	for _, r := range rules {
		if r.IsEnabled && (r.Scope == entity.DLPScopeOutput || r.Scope == entity.DLPScopeBoth) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (h *DocumentHandlers) sanitizeNodes(ctx context.Context, sub entity.GraphSubgraph) (entity.GraphSubgraph, error) {
	if sub.Nodes == nil {
		sub.Nodes = []entity.GraphNode{}
	}
	if sub.Edges == nil {
		sub.Edges = []entity.GraphEdge{}
	}
	if len(sub.Nodes) == 0 {
		return sub, nil
	}
	outRules, err := h.loadOutputRules(ctx)
	if err != nil {
		return sub, err
	}
	for i := range sub.Nodes {
		res, err := h.dlpEngine.SanitizeQuery(ctx, sub.Nodes[i].CanonicalName, outRules)
		if err != nil {
			return sub, err
		}
		sub.Nodes[i].CanonicalName = res.SanitizedText
	}
	return sub, nil
}

func (h *DocumentHandlers) recordDocAudit(
	ctx context.Context,
	actor entity.ActingUser,
	endpoint, docID, decision, denyReason string,
	isNoAnswer bool,
	start time.Time,
) string {
	reqID := uuid.NewString()
	if h.audit == nil {
		return reqID
	}
	traceID := logger.TraceIDFromContext(ctx)
	if _, err := uuid.Parse(traceID); err != nil {
		traceID = uuid.NewString()
	}
	chunks, citations := 0, 0
	if decision == "allow" {
		chunks, citations = 1, 1
	}
	err := h.audit.RecordRequest(ctx, entity.AuditRecord{
		ID: reqID, TraceID: traceID, AgentID: actor.AgentID, UserID: actor.UserID, DocumentID: docID,
		ClientID: actor.ClientID, RoleSnapshot: nonNilStrs(actor.Roles), Endpoint: endpoint,
		PolicyDecision: decision, DenyReason: denyReason, ChunksReturned: chunks, CitationsCount: citations,
		IsNoAnswer: isNoAnswer, TotalDurationMS: int(time.Since(start).Milliseconds()), SpansMS: map[string]int{},
	})
	if err != nil {
		logger.FromContext(ctx, h.log).WarnContext(ctx, "rest: RecordRequest failed", slog.Any("error", err))
	}
	return reqID
}

func (h *DocumentHandlers) recordDeniedDocUsage(ctx context.Context, reqID, docID string) {
	if h.audit == nil {
		return
	}
	title := docID
	if doc, err := h.docs.GetByID(ctx, docID); err == nil && doc.Title != "" {
		title = doc.Title
	}
	_ = h.audit.RecordUsage(ctx, []entity.DocUsageEvent{{
		RequestID: reqID, DocumentID: docID, DocumentTitleSnapshot: title, WasPermitted: false,
	}})
}

func (h *DocumentHandlers) recordDocUsageAndDLP(
	ctx context.Context,
	reqID string,
	doc entity.Document,
	sanitizedTitle string,
	contentMatches, titleMatches []entity.DLPMatch,
) {
	if h.audit == nil {
		return
	}
	_ = h.audit.RecordUsage(ctx, []entity.DocUsageEvent{{
		RequestID: reqID, DocumentID: doc.ID, DocumentTitleSnapshot: sanitizedTitle, SourceID: doc.SourceID, WasPermitted: true,
	}})
	var events []entity.DLPEvent
	if len(contentMatches) > 0 {
		events = append(events, alerts.BuildDLPEvents(reqID, doc.ID, "retrieval_output", "chunk_text", contentMatches)...)
	}
	if len(titleMatches) > 0 {
		events = append(events, alerts.BuildDLPEvents(reqID, doc.ID, "retrieval_output", "metadata", titleMatches)...)
	}
	if len(events) > 0 {
		_ = h.audit.RecordDLPEvents(ctx, events)
		for _, ev := range events {
			if !ev.WasDocFlagged {
				_ = h.audit.CreateOrDeduplicateAlert(ctx, entity.SecurityAlert{
					Severity: "red", Category: "unflagged_secret", DocumentID: doc.ID, RequestID: reqID,
					FlagCode: ev.FlagCode, Summary: fmt.Sprintf("Unflagged %s detected in %s", ev.FlagCode, sanitizedTitle),
					Details: map[string]any{"matches_count": ev.MatchesCount, "rule_name": ev.RuleName},
				})
			}
		}
	}
}

func parseVersionAndPageQuery(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	var ver, page int
	if raw := strings.TrimSpace(r.URL.Query().Get("version")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "validation_error", "version must be a positive integer")
			return 0, 0, false
		}
		ver = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || p <= 0 {
			writeError(w, http.StatusBadRequest, "validation_error", "page must be a positive integer")
			return 0, 0, false
		}
		page = p
	}
	return ver, page, true
}

func sliceVersionPage(ver entity.DocumentVersion, pageNum int) (string, int, int, bool) {
	totalPages := len(ver.Pages)
	if totalPages == 0 {
		totalPages = 1
	}
	if pageNum <= 0 {
		return ver.RawContent, 0, totalPages, true
	}
	if len(ver.Pages) == 0 {
		if pageNum == 1 {
			return ver.RawContent, 1, 1, true
		}
		return "", 0, totalPages, false
	}
	runes := []rune(ver.RawContent)
	for _, p := range ver.Pages {
		if p.Page != pageNum {
			continue
		}
		start := max(0, p.CharStart)
		end := min(len(runes), p.CharEnd)
		if start > end {
			start = end
		}
		return string(runes[start:end]), pageNum, totalPages, true
	}
	return "", 0, totalPages, false
}

func collectDLPFlags(groups ...[]entity.DLPMatch) []string {
	var out []string
	for _, g := range groups {
		for _, m := range g {
			if m.FlagCode != "" && !slices.Contains(out, m.FlagCode) {
				out = append(out, m.FlagCode)
			}
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func hasCatalogAdminRole(roles []string) bool {
	return slices.Contains(roles, "platform_admin") || slices.Contains(roles, "security_officer") || slices.Contains(roles, "knowledge_owner")
}

func nonNilStrs(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func isSupportedUploadExt(filename string) bool {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".pdf", ".docx", ".md", ".markdown", ".txt", ".html", ".htm":
		return true
	default:
		return false
	}
}

func mimeFromFilename(filename string) string {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".pdf":
		return "application/pdf"
	case ".docx":
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	case ".html", ".htm":
		return "text/html"
	case ".md", ".markdown":
		return "text/markdown"
	default:
		return "text/plain"
	}
}

func parseFormFlags(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" && !slices.Contains(out, trimmed) {
				out = append(out, trimmed)
			}
		}
	}
	return out
}
