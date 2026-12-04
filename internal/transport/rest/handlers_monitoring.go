package rest

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rag-hub/internal/domain/ports"
)

// MonitoringHandlers serves KPI dashboards, audit trails, analytics, and SSE live feed.
type MonitoringHandlers struct {
	repo ports.MonitoringRepository
	hub  ports.EventStreamHub
}

// NewMonitoringHandlers constructs MonitoringHandlers.
func NewMonitoringHandlers(repo ports.MonitoringRepository, hub ports.EventStreamHub) *MonitoringHandlers {
	return &MonitoringHandlers{repo: repo, hub: hub}
}

func (h *MonitoringHandlers) Dashboard(w http.ResponseWriter, r *http.Request) {
	hours := parseIntQuery(r, "hours", 24)
	sum, err := h.repo.GetDashboardSummary(r.Context(), hours)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dashboard_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (h *MonitoringHandlers) ListAudit(w http.ResponseWriter, r *http.Request) {
	limit := parseIntQuery(r, "limit", 50)
	offset := parseNonNegativeQuery(r, "offset", 0)
	items, err := h.repo.ListAuditRecords(r.Context(), limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "limit": limit, "offset": offset})
}

func (h *MonitoringHandlers) GetAuditDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "audit_not_found", "invalid audit request id")
		return
	}
	detail, err := h.repo.GetAuditDetail(r.Context(), id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "audit_not_found", "audit record not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "audit_detail_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (h *MonitoringHandlers) DocumentStats(w http.ResponseWriter, r *http.Request) {
	hours := parseIntQuery(r, "hours", 24)
	limit := parseIntQuery(r, "limit", 50)
	items, err := h.repo.GetDocumentStats(r.Context(), hours, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "document_stats_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "period_hours": hours})
}

func (h *MonitoringHandlers) Topics(w http.ResponseWriter, r *http.Request) {
	hours := parseIntQuery(r, "hours", 24)
	limit := parseIntQuery(r, "limit", 50)
	items, err := h.repo.GetTopics(r.Context(), hours, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "topics_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "period_hours": hours})
}

func (h *MonitoringHandlers) DeadKnowledge(w http.ResponseWriter, r *http.Request) {
	days := parseIntQuery(r, "days", 30)
	limit := parseIntQuery(r, "limit", 50)
	items, err := h.repo.GetDeadKnowledge(r.Context(), days, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dead_knowledge_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "days": days})
}

func (h *MonitoringHandlers) KnowledgeGaps(w http.ResponseWriter, r *http.Request) {
	hours := parseIntQuery(r, "hours", 24)
	limit := parseIntQuery(r, "limit", 50)
	items, err := h.repo.GetKnowledgeGaps(r.Context(), hours, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "knowledge_gaps_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "period_hours": hours})
}

func (h *MonitoringHandlers) Stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "streaming is not supported")
		return
	}
	if h.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "stream_unavailable", "event stream hub is not configured")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	ch, unsub := h.hub.Subscribe(r.Context())
	defer unsub()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			_, _ = fmt.Fprintf(w, "event: stream\ndata: %s\n\n", msg)
			flusher.Flush()
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func parseNonNegativeQuery(r *http.Request, key string, fallback int) int {
	v := parseIntQuery(r, key, -1)
	if v < 0 {
		return fallback
	}
	return v
}
