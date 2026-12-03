package rbac

import (
	"context"
	"fmt"
	"slices"

	"rag-hub/internal/domain/entity"
)

// SourceStore reads active sources for policy evaluation.
type SourceStore interface {
	ListActive(ctx context.Context) ([]entity.Source, error)
}

// DocumentStore reads non-deleted document metadata for policy evaluation.
type DocumentStore interface {
	ListMetadata(ctx context.Context, includeDeletedOnly bool) ([]entity.Document, error)
	GetByID(ctx context.Context, id string) (entity.Document, error)
}

// ACLStore reads ACL rules applicable to a user and their roles.
type ACLStore interface {
	ListForSubject(ctx context.Context, userID string, roleIDs []string) ([]entity.ACLRule, error)
}

// Engine implements deterministic deny-by-default RBAC with User ∩ AgentScope and admin isolation.
type Engine struct {
	sources SourceStore
	docs    DocumentStore
	acls    ACLStore
}

// NewEngine creates an RBAC policy engine backed by source, document, and ACL repositories.
func NewEngine(sources SourceStore, docs DocumentStore, acls ACLStore) *Engine {
	return &Engine{sources: sources, docs: docs, acls: acls}
}

// ResolveAllowedSources returns source IDs permitted for the actor and action.
func (e *Engine) ResolveAllowedSources(ctx context.Context, actor entity.ActingUser, action string) ([]string, error) {
	if !actor.IsActive || actor.UserID == "" {
		return nil, nil
	}
	if isContentAction(action) && isAdminIsolated(actor.Roles) {
		return nil, nil
	}
	sources, err := e.sources.ListActive(ctx)
	if err != nil {
		return nil, fmt.Errorf("rbac.ResolveAllowedSources: %w", err)
	}
	rules, err := e.acls.ListForSubject(ctx, actor.UserID, actor.Roles)
	if err != nil {
		return nil, fmt.Errorf("rbac.ResolveAllowedSources: %w", err)
	}
	agentScope := makeAgentScope(actor)
	var allowed []string
	for _, src := range sources {
		if len(agentScope) > 0 && !agentScope[src.ID] {
			continue
		}
		if evalResource(rules, "source", src.ID, action) == "allow" {
			allowed = append(allowed, src.ID)
		}
	}
	return allowed, nil
}

// ResolveAllowedDocuments calculates the pre-filter document ID list for search and retrieval.
func (e *Engine) ResolveAllowedDocuments(ctx context.Context, actor entity.ActingUser, sourceIDs []string, action string) (entity.AccessDecision, error) {
	if !actor.IsActive || actor.UserID == "" {
		return entity.AccessDecision{PolicyDecision: "deny", DenyReason: "inactive_or_anonymous"}, nil
	}
	if isContentAction(action) && isAdminIsolated(actor.Roles) {
		return entity.AccessDecision{
			PolicyDecision: "deny",
			DenyReason:     "admin_content_isolation",
			AdminIsolated:  true,
		}, nil
	}
	docs, err := e.docs.ListMetadata(ctx, false)
	if err != nil {
		return entity.AccessDecision{}, fmt.Errorf("rbac.ResolveAllowedDocuments: %w", err)
	}
	rules, err := e.acls.ListForSubject(ctx, actor.UserID, actor.Roles)
	if err != nil {
		return entity.AccessDecision{}, fmt.Errorf("rbac.ResolveAllowedDocuments: %w", err)
	}
	sourceFilter := toSet(sourceIDs)
	agentScope := makeAgentScope(actor)
	decision := entity.AccessDecision{PolicyDecision: "deny"}
	for _, doc := range docs {
		if doc.DeletedAt != nil {
			continue
		}
		if len(sourceFilter) > 0 && !sourceFilter[doc.SourceID] {
			continue
		}
		if len(agentScope) > 0 && !agentScope[doc.SourceID] {
			decision.DeniedDocIDs = append(decision.DeniedDocIDs, doc.ID)
			continue
		}
		if e.isDocAllowed(actor, doc, rules, action) {
			decision.AllowedDocIDs = append(decision.AllowedDocIDs, doc.ID)
		} else {
			decision.DeniedDocIDs = append(decision.DeniedDocIDs, doc.ID)
		}
	}
	decision.Allowed = len(decision.AllowedDocIDs) > 0
	if decision.Allowed && len(decision.DeniedDocIDs) > 0 {
		decision.PolicyDecision = "partial_deny"
	} else if decision.Allowed {
		decision.PolicyDecision = "allow"
	} else {
		decision.DenyReason = "rbac_no_permitted_documents"
	}
	return decision, nil
}

// CheckDocumentAccess verifies single-document read or management access.
func (e *Engine) CheckDocumentAccess(ctx context.Context, actor entity.ActingUser, docID string, action string) (entity.AccessDecision, error) {
	if !actor.IsActive || actor.UserID == "" {
		return entity.AccessDecision{PolicyDecision: "deny", DenyReason: "inactive_or_anonymous"}, nil
	}
	if isContentAction(action) && isAdminIsolated(actor.Roles) {
		return entity.AccessDecision{
			PolicyDecision: "deny",
			DenyReason:     "admin_content_isolation",
			AdminIsolated:  true,
		}, nil
	}
	doc, err := e.docs.GetByID(ctx, docID)
	if err != nil || doc.DeletedAt != nil {
		return entity.AccessDecision{PolicyDecision: "deny", DenyReason: "document_not_found"}, nil
	}
	agentScope := makeAgentScope(actor)
	if len(agentScope) > 0 && !agentScope[doc.SourceID] {
		return entity.AccessDecision{
			PolicyDecision: "deny",
			DeniedDocIDs:   []string{doc.ID},
			DenyReason:     "agent_scope_denied",
		}, nil
	}
	rules, err := e.acls.ListForSubject(ctx, actor.UserID, actor.Roles)
	if err != nil {
		return entity.AccessDecision{}, fmt.Errorf("rbac.CheckDocumentAccess: %w", err)
	}
	if e.isDocAllowed(actor, doc, rules, action) {
		return entity.AccessDecision{
			Allowed:        true,
			PolicyDecision: "allow",
			AllowedDocIDs:  []string{doc.ID},
		}, nil
	}
	return entity.AccessDecision{
		PolicyDecision: "deny",
		DeniedDocIDs:   []string{doc.ID},
		DenyReason:     "rbac_explicit_or_default_deny",
	}, nil
}

func (e *Engine) isDocAllowed(actor entity.ActingUser, doc entity.Document, rules []entity.ACLRule, action string) bool {
	srcVerdict := evalResource(rules, "source", doc.SourceID, action)
	docVerdict := evalResource(rules, "document", doc.ID, action)
	if srcVerdict == "deny" || docVerdict == "deny" {
		return false
	}
	if docVerdict == "allow" || srcVerdict == "allow" {
		return true
	}
	return doc.OwnerID != "" && doc.OwnerID == actor.UserID && !isAdminIsolated(actor.Roles)
}

func evalResource(rules []entity.ACLRule, resType, resID, action string) string {
	verdict := "none"
	for _, r := range rules {
		if r.ResourceType != resType || r.ResourceID != resID {
			continue
		}
		if len(r.Actions) > 0 && !slices.Contains(r.Actions, action) {
			continue
		}
		if r.Effect == "deny" {
			return "deny"
		}
		if r.Effect == "allow" {
			verdict = "allow"
		}
	}
	return verdict
}

func isContentAction(action string) bool {
	return action == "read" || action == "search"
}

func isAdminIsolated(roles []string) bool {
	hasAdminOrSec := false
	hasReaderRole := false
	for _, r := range roles {
		switch r {
		case "platform_admin", "security_officer":
			hasAdminOrSec = true
		default:
			if r != "" {
				hasReaderRole = true
			}
		}
	}
	return hasAdminOrSec && !hasReaderRole
}

func makeAgentScope(actor entity.ActingUser) map[string]bool {
	if actor.AuthType != entity.AuthTypeAPIKey || len(actor.AgentSourceIDs) == 0 {
		return nil
	}
	return toSet(actor.AgentSourceIDs)
}

func toSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]bool, len(items))
	for _, id := range items {
		if id != "" {
			out[id] = true
		}
	}
	return out
}
