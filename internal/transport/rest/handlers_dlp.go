package rest

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/security/alerts"
	"rag-hub/internal/storage/postgres"
)

// DLPStatReader fetches per-rule redaction counts.
type DLPStatReader interface {
	GetRuleStats(ctx context.Context, hours int) ([]postgres.DLPRuleStat, error)
}

// DLPHandlers serves DLP rule management, stats, and stateless regex testing.
type DLPHandlers struct {
	repo   ports.DLPRepository
	stats  DLPStatReader
	docs   ports.DocumentRepository
	engine ports.DLPEngine
	alerts *alerts.Service
}

// NewDLPHandlers constructs DLPHandlers.
func NewDLPHandlers(
	repo ports.DLPRepository,
	stats DLPStatReader,
	docs ports.DocumentRepository,
	engine ports.DLPEngine,
	alertSvc *alerts.Service,
) *DLPHandlers {
	return &DLPHandlers{
		repo:   repo,
		stats:  stats,
		docs:   docs,
		engine: engine,
		alerts: alertSvc,
	}
}

func (h *DLPHandlers) ListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := h.repo.ListAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rules})
}

type dlpRuleInput struct {
	Name                string           `json:"name"`
	FlagCode            string           `json:"flag_code"`
	PatternRE2          string           `json:"pattern_re2"`
	RegexFlags          string           `json:"regex_flags"`
	Scope               entity.DLPScope  `json:"scope"`
	Action              entity.DLPAction `json:"action"`
	LabelText           string           `json:"label_text"`
	IsGlobalSafetyNet   *bool            `json:"is_global_safety_net"`
	SeverityIfUnflagged string           `json:"severity_if_unflagged"`
	ValidateChecksum    bool             `json:"validate_checksum"`
	Priority            int              `json:"priority"`
	Exceptions          []string         `json:"exceptions"`
	OwnerScopeDocID     string           `json:"owner_scope_doc_id"`
	IsEnabled           *bool            `json:"is_enabled"`
}

func (h *DLPHandlers) CreateRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req dlpRuleInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if errMsg := validateDLPRuleInput(req); errMsg != "" {
		writeError(w, http.StatusBadRequest, "validation_error", errMsg)
		return
	}
	if !h.canManageDLPRule(r.Context(), actor, req.OwnerScopeDocID) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions for this DLP rule scope")
		return
	}
	isGlobal := true
	if req.IsGlobalSafetyNet != nil {
		isGlobal = *req.IsGlobalSafetyNet
	}
	if req.OwnerScopeDocID != "" {
		isGlobal = false
	}
	enabled := true
	if req.IsEnabled != nil {
		enabled = *req.IsEnabled
	}
	if req.Priority <= 0 {
		req.Priority = 100
	}
	created, err := h.repo.Create(r.Context(), entity.DLPRule{
		Name:                strings.TrimSpace(req.Name),
		FlagCode:            strings.TrimSpace(req.FlagCode),
		PatternRE2:          req.PatternRE2,
		RegexFlags:          req.RegexFlags,
		Scope:               req.Scope,
		Action:              req.Action,
		LabelText:           req.LabelText,
		IsGlobalSafetyNet:   isGlobal,
		SeverityIfUnflagged: req.SeverityIfUnflagged,
		ValidateChecksum:    req.ValidateChecksum,
		Priority:            req.Priority,
		Exceptions:          req.Exceptions,
		OwnerScopeDocID:     req.OwnerScopeDocID,
		IsEnabled:           enabled,
		CreatedBy:           actor.UserID,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "dlp_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (h *DLPHandlers) PatchRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	id := r.PathValue("id")
	existing, err := h.repo.GetByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "dlp_not_found", "DLP rule not found")
		return
	}
	if !h.canManageDLPRule(r.Context(), actor, existing.OwnerScopeDocID) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions to modify this DLP rule")
		return
	}
	var req dlpRuleInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	updated := mergeDLPRule(existing, req)
	if errMsg := validateDLPRuleFields(updated); errMsg != "" {
		writeError(w, http.StatusBadRequest, "validation_error", errMsg)
		return
	}
	if err := h.repo.Update(r.Context(), updated); err != nil {
		writeError(w, http.StatusBadRequest, "dlp_update_failed", err.Error())
		return
	}
	if h.alerts != nil && isDLPRuleWeakened(existing, updated) {
		_ = h.alerts.RecordFlagWeakening(r.Context(), actor.UserID, existing.OwnerScopeDocID, existing.FlagCode, "DLP rule disabled or weakened: "+existing.Name)
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *DLPHandlers) DeleteRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	id := r.PathValue("id")
	existing, err := h.repo.GetByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "dlp_not_found", "DLP rule not found")
		return
	}
	if !h.canManageDLPRule(r.Context(), actor, existing.OwnerScopeDocID) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions to delete this DLP rule")
		return
	}
	if err := h.repo.Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "dlp_delete_failed", err.Error())
		return
	}
	if h.alerts != nil && existing.IsEnabled {
		_ = h.alerts.RecordFlagWeakening(r.Context(), actor.UserID, existing.OwnerScopeDocID, existing.FlagCode, "DLP rule deleted: "+existing.Name)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *DLPHandlers) Stats(w http.ResponseWriter, r *http.Request) {
	if h.stats == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	hours := parseIntQuery(r, "hours", 24)
	items, err := h.stats.GetRuleStats(r.Context(), hours)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_stats_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "period_hours": hours})
}

type dlpTestRequest struct {
	SampleText string         `json:"sample_text"`
	Rule       entity.DLPRule `json:"rule"`
}

// Test executes strictly stateless in-memory DLP evaluation + RE2 linting without persisting sample text.
func (h *DLPHandlers) Test(w http.ResponseWriter, r *http.Request) {
	var req dlpTestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	res, err := h.engine.TestSample(req.SampleText, req.Rule)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dlp_test_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *DLPHandlers) canManageDLPRule(ctx context.Context, actor entity.ActingUser, ownerDocID string) bool {
	if slices.Contains(actor.Roles, "security_officer") {
		return true
	}
	if ownerDocID != "" && slices.Contains(actor.Roles, "knowledge_owner") && h.docs != nil {
		doc, err := h.docs.GetByID(ctx, ownerDocID)
		return err == nil && doc.OwnerID == actor.UserID
	}
	return false
}

func validateDLPRuleInput(req dlpRuleInput) string {
	return validateDLPRuleFields(entity.DLPRule{
		Name:       req.Name,
		FlagCode:   req.FlagCode,
		PatternRE2: req.PatternRE2,
		Action:     req.Action,
		LabelText:  req.LabelText,
	})
}

func validateDLPRuleFields(rule entity.DLPRule) string {
	if strings.TrimSpace(rule.Name) == "" || strings.TrimSpace(rule.FlagCode) == "" || strings.TrimSpace(rule.PatternRE2) == "" {
		return "name, flag_code, and pattern_re2 are required"
	}
	if _, err := regexp.Compile(rule.PatternRE2); err != nil {
		return "invalid RE2 pattern: " + err.Error()
	}
	if rule.Action == entity.DLPActionLabel && strings.TrimSpace(rule.LabelText) == "" {
		return "label_text is required when action is label"
	}
	return ""
}

func mergeDLPRule(existing entity.DLPRule, req dlpRuleInput) entity.DLPRule {
	out := existing
	if req.Name != "" {
		out.Name = strings.TrimSpace(req.Name)
	}
	if req.FlagCode != "" {
		out.FlagCode = strings.TrimSpace(req.FlagCode)
	}
	if req.PatternRE2 != "" {
		out.PatternRE2 = req.PatternRE2
	}
	if req.RegexFlags != "" {
		out.RegexFlags = req.RegexFlags
	}
	if req.Scope != "" {
		out.Scope = req.Scope
	}
	if req.Action != "" {
		out.Action = req.Action
	}
	if req.LabelText != "" {
		out.LabelText = req.LabelText
	}
	if req.IsGlobalSafetyNet != nil && existing.OwnerScopeDocID == "" {
		out.IsGlobalSafetyNet = *req.IsGlobalSafetyNet
	}
	if req.SeverityIfUnflagged != "" {
		out.SeverityIfUnflagged = req.SeverityIfUnflagged
	}
	if req.Priority > 0 {
		out.Priority = req.Priority
	}
	if req.Exceptions != nil {
		out.Exceptions = req.Exceptions
	}
	if req.IsEnabled != nil {
		out.IsEnabled = *req.IsEnabled
	}
	out.ValidateChecksum = req.ValidateChecksum
	return out
}

func isDLPRuleWeakened(prev, next entity.DLPRule) bool {
	if prev.IsEnabled && !next.IsEnabled {
		return true
	}
	if prev.IsGlobalSafetyNet && !next.IsGlobalSafetyNet {
		return true
	}
	return prev.PatternRE2 != next.PatternRE2
}
