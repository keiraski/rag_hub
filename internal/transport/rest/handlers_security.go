package rest

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"rag-hub/internal/domain/ports"
	"rag-hub/internal/security/alerts"
	"rag-hub/internal/storage/postgres"
)

// SecurityReportReader provides Traffic-Light reports and Denied Demand metrics.
type SecurityReportReader interface {
	GetTrafficLightReport(ctx context.Context, hours int) (postgres.TrafficLightReport, error)
}

// DeniedDemandReader reads denied document demand strictly for security_officer.
type DeniedDemandReader interface {
	GetDeniedDemand(ctx context.Context, hours, limit int) ([]postgres.DeniedDemandItem, error)
}

// SecurityHandlers exposes Traffic-Light alerts, flag_requests, document flag updates, and Denied Demand.
type SecurityHandlers struct {
	alertRepo    ports.AlertRepository
	alertSvc     *alerts.Service
	docs         ports.DocumentRepository
	reportReader SecurityReportReader
	deniedReader DeniedDemandReader
}

// NewSecurityHandlers constructs SecurityHandlers.
func NewSecurityHandlers(
	alertRepo ports.AlertRepository,
	alertSvc *alerts.Service,
	docs ports.DocumentRepository,
	reportReader SecurityReportReader,
	deniedReader DeniedDemandReader,
) *SecurityHandlers {
	return &SecurityHandlers{
		alertRepo:    alertRepo,
		alertSvc:     alertSvc,
		docs:         docs,
		reportReader: reportReader,
		deniedReader: deniedReader,
	}
}

func (h *SecurityHandlers) Report(w http.ResponseWriter, r *http.Request) {
	hours := parseIntQuery(r, "hours", 24)
	if h.reportReader == nil {
		writeJSON(w, http.StatusOK, postgres.TrafficLightReport{PeriodHours: hours, GreenBreakdown: map[string]int64{}})
		return
	}
	rep, err := h.reportReader.GetTrafficLightReport(r.Context(), hours)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "security_report_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (h *SecurityHandlers) ListAlerts(w http.ResponseWriter, r *http.Request) {
	sev := strings.TrimSpace(r.URL.Query().Get("severity"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := parseIntQuery(r, "limit", 100)
	items, err := h.alertRepo.ListAlerts(r.Context(), sev, status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "alerts_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type patchAlertRequest struct {
	Status string `json:"status"`
}

func (h *SecurityHandlers) PatchAlert(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	id := r.PathValue("id")
	var req patchAlertRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	switch req.Status {
	case "open", "flag_requested", "resolved", "dismissed":
	default:
		writeError(w, http.StatusBadRequest, "validation_error", "invalid alert status")
		return
	}
	if err := h.alertRepo.UpdateAlertStatus(r.Context(), id, req.Status, actor.UserID); err != nil {
		writeError(w, http.StatusNotFound, "alert_update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": req.Status})
}

func (h *SecurityHandlers) ListFlagRequests(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	assignedTo := actor.UserID
	if slices.Contains(actor.Roles, "security_officer") {
		assignedTo = strings.TrimSpace(r.URL.Query().Get("assigned_to"))
	}
	items, err := h.alertRepo.ListFlagRequests(r.Context(), assignedTo)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "flag_requests_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type createFlagReqPayload struct {
	DocumentID    string `json:"document_id"`
	RequestedFlag string `json:"requested_flag"`
	Reason        string `json:"reason"`
	AlertID       string `json:"alert_id,omitempty"`
}

func (h *SecurityHandlers) CreateFlagRequest(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req createFlagReqPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.DocumentID) == "" || strings.TrimSpace(req.RequestedFlag) == "" || strings.TrimSpace(req.Reason) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "document_id, requested_flag, and reason are required")
		return
	}
	created, err := h.alertSvc.RequestFlag(r.Context(), actor.UserID, req.DocumentID, req.RequestedFlag, req.Reason, req.AlertID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "flag_request_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

type resolveFlagReqPayload struct {
	Status  string `json:"status"`
	Comment string `json:"comment"`
}

func (h *SecurityHandlers) PatchFlagRequest(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	id := r.PathValue("id")
	var req resolveFlagReqPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	reqs, err := h.alertRepo.ListFlagRequests(r.Context(), "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "flag_request_lookup_failed", err.Error())
		return
	}
	assignedTo := ""
	found := false
	for _, fr := range reqs {
		if fr.ID == id {
			assignedTo = fr.AssignedTo
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "flag_request_not_found", "flag request not found")
		return
	}
	if assignedTo != actor.UserID {
		writeError(w, http.StatusForbidden, "forbidden", "only the assigned document owner can resolve this flag request")
		return
	}
	if err := h.alertSvc.ResolveFlagRequest(r.Context(), actor, id, req.Status, req.Comment); err != nil {
		writeError(w, http.StatusBadRequest, "flag_request_resolve_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": req.Status})
}

func (h *SecurityHandlers) DeniedDemand(w http.ResponseWriter, r *http.Request) {
	hours := parseIntQuery(r, "hours", 24)
	limit := parseIntQuery(r, "limit", 20)
	if h.deniedReader == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}, "period_hours": hours})
		return
	}
	items, err := h.deniedReader.GetDeniedDemand(r.Context(), hours, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "denied_demand_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "period_hours": hours})
}

type patchDocFlagsRequest struct {
	SensitivityFlags []string `json:"sensitivity_flags"`
}

func (h *SecurityHandlers) PatchDocumentFlags(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	docID := r.PathValue("id")
	doc, err := h.docs.GetByID(r.Context(), docID)
	if err != nil || doc.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "document_not_found", "document not found")
		return
	}
	if !slices.Contains(actor.Roles, "platform_admin") && doc.OwnerID != actor.UserID {
		writeError(w, http.StatusForbidden, "forbidden", "only document owner or platform_admin can change flags")
		return
	}
	var req patchDocFlagsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := h.docs.UpdateFlags(r.Context(), docID, req.SensitivityFlags); err != nil {
		writeError(w, http.StatusInternalServerError, "flags_update_failed", err.Error())
		return
	}
	for _, oldFlag := range doc.SensitivityFlags {
		if !slices.Contains(req.SensitivityFlags, oldFlag) && h.alertSvc != nil {
			_ = h.alertSvc.RecordFlagWeakening(r.Context(), actor.UserID, docID, oldFlag, "sensitivity flag removed: "+oldFlag)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": docID, "sensitivity_flags": req.SensitivityFlags})
}
