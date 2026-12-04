package rbac_test

import (
	"context"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/rbac"
)

type stubSources struct{ items []entity.Source }

func (s stubSources) ListActive(context.Context) ([]entity.Source, error) { return s.items, nil }

type stubDocs struct{ items []entity.Document }

func (s stubDocs) ListMetadata(context.Context, bool) ([]entity.Document, error) {
	return s.items, nil
}

func (s stubDocs) GetByID(_ context.Context, id string) (entity.Document, error) {
	for _, d := range s.items {
		if d.ID == id {
			return d, nil
		}
	}
	return entity.Document{}, context.DeadlineExceeded
}

type stubACLs struct{ items []entity.ACLRule }

func (s stubACLs) ListForSubject(_ context.Context, userID string, roles []string) ([]entity.ACLRule, error) {
	roleSet := make(map[string]bool, len(roles))
	for _, r := range roles {
		roleSet[r] = true
	}
	var matched []entity.ACLRule
	for _, rule := range s.items {
		if (rule.SubjectType == "user" && rule.SubjectID == userID) ||
			(rule.SubjectType == "role" && roleSet[rule.SubjectID]) {
			matched = append(matched, rule)
		}
	}
	return matched, nil
}

func TestPolicy_NegativeAndIntersection(t *testing.T) {
	now := time.Now()
	sources := stubSources{items: []entity.Source{{ID: "src-eng"}, {ID: "src-hr"}}}
	docs := stubDocs{items: []entity.Document{
		{ID: "doc-1", SourceID: "src-eng", OwnerID: "u-owner"},
		{ID: "doc-2", SourceID: "src-eng", OwnerID: "u-other"},
		{ID: "doc-3", SourceID: "src-hr", OwnerID: "u-other"},
		{ID: "doc-del", SourceID: "src-eng", OwnerID: "u-owner", DeletedAt: &now},
	}}
	acls := stubACLs{items: []entity.ACLRule{
		{SubjectType: "role", SubjectID: "reader", ResourceType: "source", ResourceID: "src-eng", Actions: []string{"search", "read"}, Effect: "allow"},
		{SubjectType: "role", SubjectID: "reader", ResourceType: "source", ResourceID: "src-hr", Actions: []string{"search", "read"}, Effect: "allow"},
		{SubjectType: "user", SubjectID: "u-alice", ResourceType: "document", ResourceID: "doc-2", Actions: []string{"search", "read"}, Effect: "deny"},
	}}
	eng := rbac.NewEngine(sources, docs, acls)

	// 1. Admin isolation: platform_admin without extra reading role gets 0 docs + AdminIsolated=true
	adminDec, err := eng.ResolveAllowedDocuments(context.Background(), entity.ActingUser{
		UserID: "u-admin", Roles: []string{"platform_admin"}, IsActive: true,
	}, nil, "search")
	if err != nil || adminDec.Allowed || !adminDec.AdminIsolated {
		t.Fatalf("expected admin isolation, got %+v err=%v", adminDec, err)
	}

	// 2. Explicit Deny Wins + User ∩ AgentScope (agent restricted to src-eng only)
	aliceDec, err := eng.ResolveAllowedDocuments(context.Background(), entity.ActingUser{
		UserID: "u-alice", Roles: []string{"reader"}, IsActive: true,
		AuthType: entity.AuthTypeAPIKey, AgentID: "ag-1", AgentSourceIDs: []string{"src-eng"},
	}, nil, "search")
	if err != nil {
		t.Fatalf("ResolveAllowedDocuments failed: %v", err)
	}
	if len(aliceDec.AllowedDocIDs) != 1 || aliceDec.AllowedDocIDs[0] != "doc-1" {
		t.Fatalf("expected only [doc-1], got allowed=%v denied=%v", aliceDec.AllowedDocIDs, aliceDec.DeniedDocIDs)
	}
	if aliceDec.PolicyDecision != "partial_deny" {
		t.Fatalf("expected partial_deny, got %s", aliceDec.PolicyDecision)
	}

	// 3. Soft-deleted document is denied on direct CheckDocumentAccess
	delDec, err := eng.CheckDocumentAccess(context.Background(), entity.ActingUser{
		UserID: "u-owner", Roles: []string{"knowledge_owner"}, IsActive: true,
	}, "doc-del", "read")
	if err != nil || delDec.Allowed {
		t.Fatalf("soft-deleted doc must be denied, got %+v", delDec)
	}
}

func TestPolicy_ResolveAllowedSourcesAndEdgeCases(t *testing.T) {
	sources := stubSources{items: []entity.Source{{ID: "src-1"}, {ID: "src-2"}}}
	docs := stubDocs{items: []entity.Document{
		{ID: "d1", SourceID: "src-1", OwnerID: "u-owner"},
		{ID: "d2", SourceID: "src-2", OwnerID: "u-other"},
	}}
	acls := stubACLs{items: []entity.ACLRule{
		{SubjectType: "role", SubjectID: "reader", ResourceType: "source", ResourceID: "src-1", Actions: []string{"search", "read"}, Effect: "allow"},
		{SubjectType: "role", SubjectID: "reader", ResourceType: "source", ResourceID: "src-2", Actions: []string{"search", "read"}, Effect: "allow"},
		{SubjectType: "user", SubjectID: "u-bob", ResourceType: "source", ResourceID: "src-2", Actions: []string{"search"}, Effect: "deny"},
	}}
	eng := rbac.NewEngine(sources, docs, acls)

	// Inactive user -> nil sources, deny docs
	if res, err := eng.ResolveAllowedSources(context.Background(), entity.ActingUser{UserID: "u-bob", IsActive: false}, "search"); err != nil || len(res) != 0 {
		t.Fatalf("inactive user must see 0 sources, got %v err=%v", res, err)
	}
	if dec, err := eng.ResolveAllowedDocuments(context.Background(), entity.ActingUser{IsActive: true}, nil, "search"); err != nil || dec.Allowed || dec.DenyReason != "inactive_or_anonymous" {
		t.Fatalf("anonymous must be denied, got %+v err=%v", dec, err)
	}
	if dec, err := eng.CheckDocumentAccess(context.Background(), entity.ActingUser{IsActive: false}, "d1", "read"); err != nil || dec.Allowed {
		t.Fatalf("inactive user CheckDocumentAccess must deny, got %+v", dec)
	}

	// security_officer isolated on content actions, allowed on non-content actions
	secActor := entity.ActingUser{UserID: "u-sec", Roles: []string{"security_officer"}, IsActive: true}
	if res, err := eng.ResolveAllowedSources(context.Background(), secActor, "read"); err != nil || len(res) != 0 {
		t.Fatalf("security_officer must be isolated on read sources, got %v", res)
	}
	if dec, err := eng.CheckDocumentAccess(context.Background(), secActor, "d1", "read"); err != nil || !dec.AdminIsolated {
		t.Fatalf("security_officer CheckDocumentAccess read must isolate, got %+v", dec)
	}

	// Reader + AgentScope intersection on ResolveAllowedSources
	allowedSrc, err := eng.ResolveAllowedSources(context.Background(), entity.ActingUser{
		UserID: "u-bob", Roles: []string{"reader"}, IsActive: true,
		AuthType: entity.AuthTypeAPIKey, AgentSourceIDs: []string{"src-1", "src-2"},
	}, "search")
	if err != nil || len(allowedSrc) != 1 || allowedSrc[0] != "src-1" {
		t.Fatalf("expected only [src-1] due to explicit source deny, got %v err=%v", allowedSrc, err)
	}

	// Source filter + deny-by-default for role-less user
	noneDec, err := eng.ResolveAllowedDocuments(context.Background(), entity.ActingUser{
		UserID: "u-nobody", Roles: nil, IsActive: true,
	}, []string{"src-1"}, "search")
	if err != nil || noneDec.Allowed || noneDec.DenyReason != "rbac_no_permitted_documents" {
		t.Fatalf("expected deny-by-default, got %+v err=%v", noneDec, err)
	}

	// Knowledge owner can access own document without explicit ACL, and AgentScope blocks out-of-scope doc
	ownDec, err := eng.CheckDocumentAccess(context.Background(), entity.ActingUser{
		UserID: "u-owner", Roles: []string{"knowledge_owner"}, IsActive: true,
	}, "d1", "read")
	if err != nil || !ownDec.Allowed {
		t.Fatalf("owner should read own document, got %+v err=%v", ownDec, err)
	}
	scopeDenied, err := eng.CheckDocumentAccess(context.Background(), entity.ActingUser{
		UserID: "u-owner", Roles: []string{"knowledge_owner"}, IsActive: true,
		AuthType: entity.AuthTypeAPIKey, AgentSourceIDs: []string{"src-2"},
	}, "d1", "read")
	if err != nil || scopeDenied.Allowed || scopeDenied.DenyReason != "agent_scope_denied" {
		t.Fatalf("expected agent_scope_denied, got %+v err=%v", scopeDenied, err)
	}
}
