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

func (s stubACLs) ListForSubject(context.Context, string, []string) ([]entity.ACLRule, error) {
	return s.items, nil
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
