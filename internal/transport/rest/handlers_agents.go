package rest

import (
	"net/http"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/crypto"
)

// AgentHandlers manages external AI agent principals and API keys.
type AgentHandlers struct {
	agents ports.AgentRepository
}

// NewAgentHandlers constructs AgentHandlers.
func NewAgentHandlers(agents ports.AgentRepository) *AgentHandlers {
	return &AgentHandlers{agents: agents}
}

func (h *AgentHandlers) ListAgents(w http.ResponseWriter, r *http.Request) {
	items, err := h.agents.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "agents_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type createAgentRequest struct {
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	AllowedSourceIDs []string `json:"allowed_source_ids"`
}

func (h *AgentHandlers) CreateAgent(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req createAgentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "agent name is required")
		return
	}
	rawKey, prefix, hash, err := crypto.GenerateAPIKey("rh_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key_gen_failed", err.Error())
		return
	}
	created, err := h.agents.Create(r.Context(), entity.Agent{
		Name:             strings.TrimSpace(req.Name),
		Description:      strings.TrimSpace(req.Description),
		APIKeyPrefix:     prefix,
		APIKeyHash:       hash,
		AllowedSourceIDs: req.AllowedSourceIDs,
		IsActive:         true,
		CreatedBy:        actor.UserID,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "agent_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":   created,
		"api_key": rawKey,
	})
}

type patchAgentRequest struct {
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	AllowedSourceIDs []string `json:"allowed_source_ids"`
	IsActive         *bool    `json:"is_active"`
}

func (h *AgentHandlers) PatchAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req patchAgentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	err := h.agents.Update(r.Context(), entity.Agent{
		ID:               id,
		Name:             strings.TrimSpace(req.Name),
		Description:      strings.TrimSpace(req.Description),
		AllowedSourceIDs: req.AllowedSourceIDs,
		IsActive:         active,
	})
	if err != nil {
		writeError(w, http.StatusNotFound, "agent_update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *AgentHandlers) DeleteAgent(w http.ResponseWriter, r *http.Request) {
	if err := h.agents.Delete(r.Context(), r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, "agent_delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *AgentHandlers) RotateKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rawKey, prefix, hash, err := crypto.GenerateAPIKey("rh_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key_gen_failed", err.Error())
		return
	}
	if err := h.agents.RotateKey(r.Context(), id, prefix, hash); err != nil {
		writeError(w, http.StatusNotFound, "agent_rotate_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":             id,
		"api_key_prefix": prefix,
		"api_key":        rawKey,
	})
}
