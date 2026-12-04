package rest

import (
	"context"
	"net/http"
	"slices"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

// ACLHandlers manages 2-level RBAC rules, matrix inspection, and access simulation.
type ACLHandlers struct {
	acls    ports.ACLRepository
	users   ports.UserRepository
	sources ports.SourceRepository
	docs    ports.DocumentRepository
	agents  ports.AgentRepository
	policy  ports.PolicyEngine
}

// NewACLHandlers constructs ACLHandlers.
func NewACLHandlers(
	acls ports.ACLRepository,
	users ports.UserRepository,
	sources ports.SourceRepository,
	docs ports.DocumentRepository,
	agents ports.AgentRepository,
	policy ports.PolicyEngine,
) *ACLHandlers {
	return &ACLHandlers{
		acls:    acls,
		users:   users,
		sources: sources,
		docs:    docs,
		agents:  agents,
		policy:  policy,
	}
}

func (h *ACLHandlers) Matrix(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rules, err := h.acls.ListAll(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "acl_list_failed", err.Error())
		return
	}
	roles, _ := h.users.ListRoles(ctx)
	users, _ := h.users.List(ctx)
	sources, _ := h.sources.ListActive(ctx)
	docs, _ := h.docs.ListMetadata(ctx, false)
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":     rules,
		"roles":     roles,
		"users":     users,
		"sources":   sources,
		"documents": docs,
	})
}

func (h *ACLHandlers) ListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := h.acls.ListAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "acl_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rules})
}

type aclRuleRequest struct {
	SubjectType  string   `json:"subject_type"`
	SubjectID    string   `json:"subject_id"`
	ResourceType string   `json:"resource_type"`
	ResourceID   string   `json:"resource_id"`
	Actions      []string `json:"actions"`
	Effect       string   `json:"effect"`
}

func (h *ACLHandlers) CreateRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req aclRuleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Effect == "" {
		req.Effect = "allow"
	}
	if len(req.Actions) == 0 || (req.Effect != "allow" && req.Effect != "deny") {
		writeError(w, http.StatusBadRequest, "validation_error", "actions and valid effect (allow|deny) are required")
		return
	}
	if !h.canManageACL(r.Context(), actor, req.ResourceType, req.ResourceID, req.Effect) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions to manage this ACL rule")
		return
	}
	created, err := h.acls.Create(r.Context(), entity.ACLRule{
		SubjectType:  req.SubjectType,
		SubjectID:    req.SubjectID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		Actions:      req.Actions,
		Effect:       req.Effect,
		GrantedBy:    actor.UserID,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "acl_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

type patchACLRequest struct {
	Actions []string `json:"actions"`
	Effect  string   `json:"effect"`
}

func (h *ACLHandlers) PatchRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	id := r.PathValue("id")
	existing, ok := h.findRuleByID(r.Context(), id)
	if !ok {
		writeError(w, http.StatusNotFound, "acl_not_found", "ACL rule not found")
		return
	}
	var req patchACLRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	effect := req.Effect
	if effect == "" {
		effect = existing.Effect
	}
	if !h.canManageACL(r.Context(), actor, existing.ResourceType, existing.ResourceID, effect) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions to update this ACL rule")
		return
	}
	existing.Actions = req.Actions
	existing.Effect = effect
	if err := h.acls.Update(r.Context(), existing); err != nil {
		writeError(w, http.StatusBadRequest, "acl_update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, existing)
}

func (h *ACLHandlers) DeleteRule(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	id := r.PathValue("id")
	existing, ok := h.findRuleByID(r.Context(), id)
	if !ok {
		writeError(w, http.StatusNotFound, "acl_not_found", "ACL rule not found")
		return
	}
	if !h.canManageACL(r.Context(), actor, existing.ResourceType, existing.ResourceID, existing.Effect) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions to delete this ACL rule")
		return
	}
	if err := h.acls.Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "acl_delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type aclCheckRequest struct {
	UserID     string   `json:"user_id"`
	AgentID    string   `json:"agent_id,omitempty"`
	DocumentID string   `json:"document_id,omitempty"`
	SourceIDs  []string `json:"source_ids,omitempty"`
	Action     string   `json:"action"`
}

func (h *ACLHandlers) CheckAccess(w http.ResponseWriter, r *http.Request) {
	var req aclCheckRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.UserID == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "user_id is required")
		return
	}
	if req.Action == "" {
		req.Action = "search"
	}
	user, err := h.users.GetByID(r.Context(), req.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	simActor := entity.ActingUser{
		UserID:   user.ID,
		Roles:    user.Roles,
		IsActive: user.IsActive,
		AuthType: entity.AuthTypeJWT,
	}
	if req.AgentID != "" && h.agents != nil {
		if ag, ok := h.findAgentByID(r.Context(), req.AgentID); ok {
			simActor.AuthType = entity.AuthTypeAPIKey
			simActor.AgentID = ag.ID
			simActor.AgentSourceIDs = ag.AllowedSourceIDs
		}
	}
	var dec entity.AccessDecision
	if req.DocumentID != "" {
		dec, err = h.policy.CheckDocumentAccess(r.Context(), simActor, req.DocumentID, req.Action)
	} else {
		dec, err = h.policy.ResolveAllowedDocuments(r.Context(), simActor, req.SourceIDs, req.Action)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "acl_check_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dec)
}

func (h *ACLHandlers) canManageACL(ctx context.Context, actor entity.ActingUser, resType, resID, effect string) bool {
	if slices.Contains(actor.Roles, "platform_admin") {
		return true
	}
	if slices.Contains(actor.Roles, "security_officer") && effect == "deny" {
		return true
	}
	if slices.Contains(actor.Roles, "knowledge_owner") && resType == "document" && h.docs != nil {
		doc, err := h.docs.GetByID(ctx, resID)
		return err == nil && doc.OwnerID == actor.UserID
	}
	return false
}

func (h *ACLHandlers) findRuleByID(ctx context.Context, id string) (entity.ACLRule, bool) {
	rules, err := h.acls.ListAll(ctx)
	if err != nil {
		return entity.ACLRule{}, false
	}
	for _, rule := range rules {
		if rule.ID == id {
			return rule, true
		}
	}
	return entity.ACLRule{}, false
}

func (h *ACLHandlers) findAgentByID(ctx context.Context, id string) (entity.Agent, bool) {
	items, err := h.agents.List(ctx)
	if err != nil {
		return entity.Agent{}, false
	}
	for _, ag := range items {
		if ag.ID == id {
			return ag, true
		}
	}
	return entity.Agent{}, false
}
