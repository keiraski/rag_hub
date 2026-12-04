package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/retrieval"
	"rag-hub/internal/security/dlp"
	"rag-hub/internal/security/rbac"
	"rag-hub/internal/transport/rest"
)

type stubTokenSvc struct {
	actor entity.ActingUser
	err   error
}

func (s *stubTokenSvc) Issue(_ context.Context, _ entity.User) (string, string, error) {
	return "", "", nil
}

func (s *stubTokenSvc) Verify(_ context.Context, _ string) (entity.ActingUser, string, error) {
	return s.actor, "jti-1", s.err
}

type stubSources struct {
	items []entity.Source
}

func (s *stubSources) ListActive(_ context.Context) ([]entity.Source, error) {
	return s.items, nil
}

type stubDocs struct {
	docs     map[string]entity.Document
	versions map[string]entity.DocumentVersion
}

func (s *stubDocs) ListMetadata(_ context.Context, _ bool) ([]entity.Document, error) {
	out := make([]entity.Document, 0, len(s.docs))
	for _, d := range s.docs {
		out = append(out, d)
	}
	return out, nil
}

func (s *stubDocs) GetByID(_ context.Context, id string) (entity.Document, error) {
	d, ok := s.docs[id]
	if !ok {
		return entity.Document{}, context.DeadlineExceeded
	}
	return d, nil
}

func (s *stubDocs) GetVersion(_ context.Context, docID string, ver int) (entity.DocumentVersion, error) {
	v, ok := s.versions[docID]
	if !ok || (ver > 0 && v.VersionNum != ver) {
		return entity.DocumentVersion{}, context.DeadlineExceeded
	}
	return v, nil
}

type stubACLs struct {
	rules []entity.ACLRule
}

func (s *stubACLs) ListForSubject(_ context.Context, _ string, _ []string) ([]entity.ACLRule, error) {
	return s.rules, nil
}

type stubDLPRepo struct {
	rules []entity.DLPRule
}

func (s *stubDLPRepo) ListEnabled(_ context.Context) ([]entity.DLPRule, error) {
	return s.rules, nil
}

type stubAudit struct {
	records []entity.AuditRecord
	usage   []entity.DocUsageEvent
	dlp     []entity.DLPEvent
	alerts  []entity.SecurityAlert
}

func (s *stubAudit) RecordRequest(_ context.Context, rec entity.AuditRecord) error {
	s.records = append(s.records, rec)
	return nil
}

func (s *stubAudit) RecordUsage(_ context.Context, events []entity.DocUsageEvent) error {
	s.usage = append(s.usage, events...)
	return nil
}

func (s *stubAudit) RecordDLPEvents(_ context.Context, events []entity.DLPEvent) error {
	s.dlp = append(s.dlp, events...)
	return nil
}

func (s *stubAudit) CreateOrDeduplicateAlert(_ context.Context, alert entity.SecurityAlert) error {
	s.alerts = append(s.alerts, alert)
	return nil
}

func (s *stubAudit) UpdateFeedback(_ context.Context, _, _, _ string) error { return nil }

type stubRetrieval struct {
	lastEndpoint string
	res          entity.RetrieveResult
	err          error
	graph        entity.GraphSubgraph
}

func (s *stubRetrieval) Search(_ context.Context, _ entity.ActingUser, endpoint string, _ entity.RetrieveRequest) (entity.RetrieveResult, error) {
	s.lastEndpoint = endpoint
	return s.res, s.err
}

func (s *stubRetrieval) ExploreGraphForActor(_ context.Context, _ entity.ActingUser, endpoint string, _ entity.GraphExploreRequest) (entity.GraphSubgraph, error) {
	s.lastEndpoint = endpoint
	return s.graph, s.err
}

func doMCPReq(t *testing.T, h http.Handler, method string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		switch v := body.(type) {
		case string:
			buf.WriteString(v)
		default:
			if err := json.NewEncoder(&buf).Encode(v); err != nil {
				t.Fatal(err)
			}
		}
	}
	req := httptest.NewRequest(method, "/mcp", &buf)
	req.Host = "127.0.0.1:8080"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer valid-jwt")
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestMCPTransportAndSessions(t *testing.T) {
	actor := entity.ActingUser{UserID: "00000000-0000-0000-0000-000000000001", Roles: []string{"reader"}, IsActive: true}
	h := NewHandler(Deps{
		Auth: rest.NewAuthenticator(&stubTokenSvc{actor: actor}, nil),
	})

	if rr := doMCPReq(t, h, http.MethodGet, nil, nil); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp status = %d, want 405", rr.Code)
	}
	if rr := doMCPReq(t, h, http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{"Origin": "https://evil.example.com"}); rr.Code != http.StatusForbidden {
		t.Fatalf("evil origin status = %d, want 403", rr.Code)
	}
	if rr := doMCPReq(t, h, http.MethodPost, `{"jsonrpc":"2.0",`, nil); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "-32700") {
		t.Fatalf("parse error = %d %s", rr.Code, rr.Body.String())
	}

	initResp := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": ProtocolVersion20250326},
	}, nil)
	if initResp.Code != http.StatusOK {
		t.Fatalf("initialize = %d %s", initResp.Code, initResp.Body.String())
	}
	sid := initResp.Header().Get("Mcp-Session-Id")
	if sid == "" || initResp.Header().Get("MCP-Protocol-Version") != ProtocolVersion20250326 {
		t.Fatalf("unexpected headers: sid=%q proto=%q", sid, initResp.Header().Get("MCP-Protocol-Version"))
	}

	notif := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "method": "notifications/initialized",
	}, map[string]string{"Mcp-Session-Id": sid})
	if notif.Code != http.StatusAccepted || notif.Body.Len() != 0 {
		t.Fatalf("notifications/initialized = %d body=%q", notif.Code, notif.Body.String())
	}

	ping := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "ping",
	}, map[string]string{"Mcp-Session-Id": sid})
	if ping.Code != http.StatusOK || !strings.Contains(ping.Body.String(), `"result":{}`) {
		t.Fatalf("ping = %d %s", ping.Code, ping.Body.String())
	}

	list := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/list",
	}, nil)
	if list.Code != http.StatusOK || strings.Count(list.Body.String(), `"inputSchema"`) != 4 {
		t.Fatalf("tools/list = %d %s", list.Code, list.Body.String())
	}

	bogus := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "ping",
	}, map[string]string{"Mcp-Session-Id": "bogus-session"})
	if bogus.Code != http.StatusNotFound {
		t.Fatalf("bogus session = %d, want 404", bogus.Code)
	}
}

func TestMCPToolsAndSecurity(t *testing.T) {
	docID := "11111111-1111-1111-1111-111111111111"
	srcAllowed := "22222222-2222-2222-2222-222222222222"
	srcBlocked := "33333333-3333-3333-3333-333333333333"
	userID := "00000000-0000-0000-0000-000000000001"

	actor := entity.ActingUser{
		UserID: userID, Roles: []string{"reader"}, IsActive: true,
		AuthType: entity.AuthTypeAPIKey, AgentID: "44444444-4444-4444-4444-444444444444",
		AgentSourceIDs: []string{srcAllowed},
	}
	sources := &stubSources{items: []entity.Source{
		{ID: srcAllowed, Name: "Allowed", Type: entity.SourceDemoSeed, SyncStatus: "ok"},
		{ID: srcBlocked, Name: "Blocked", Type: entity.SourceUpload, SyncStatus: "ok"},
	}}
	docs := &stubDocs{
		docs: map[string]entity.Document{
			docID: {ID: docID, SourceID: srcAllowed, Title: "Multipage", CurrentVersion: 2},
		},
		versions: map[string]entity.DocumentVersion{
			docID: {
				DocumentID: docID,
				VersionNum: 1,
				RawContent: "Привет страница один\n\nСтраница два токен eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
				Pages: []entity.PageSpan{
					{Page: 1, CharStart: 0, CharEnd: 20},
					{Page: 2, CharStart: 22, CharEnd: 85},
				},
			},
		},
	}
	acls := &stubACLs{rules: []entity.ACLRule{
		{SubjectType: "user", SubjectID: userID, ResourceType: "source", ResourceID: srcAllowed, Actions: []string{"read", "search"}, Effect: "allow"},
		{SubjectType: "user", SubjectID: userID, ResourceType: "source", ResourceID: srcBlocked, Actions: []string{"read", "search"}, Effect: "allow"},
	}}
	dlpRepo := &stubDLPRepo{rules: []entity.DLPRule{
		{
			ID: "55555555-5555-5555-5555-555555555555", Name: "JWT", FlagCode: "SECRETS_JWT",
			PatternRE2: `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}`,
			Action: entity.DLPActionLabel, LabelText: "[JWT_TOKEN]", Scope: entity.DLPScopeBoth, IsEnabled: true,
			IsGlobalSafetyNet: true, SeverityIfUnflagged: "red",
		},
	}}
	audit := &stubAudit{}
	ret := &stubRetrieval{
		res: entity.RetrieveResult{RequestID: "req-1", PolicyDecision: "allow", Strategy: "bm25_graph_fallback"},
	}

	h := NewHandler(Deps{
		Auth:      rest.NewAuthenticator(&stubTokenSvc{actor: actor}, nil),
		Retrieval: ret,
		Sources:   sources,
		Documents: docs,
		Policy:    rbac.NewEngine(sources, docs, acls),
		DLPRepo:   dlpRepo,
		DLP:       dlp.NewEngine("salt"),
		Audit:     audit,
	})

	ls := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "list_sources", "arguments": map[string]any{}},
	}, nil)
	if ls.Code != http.StatusOK || !strings.Contains(ls.Body.String(), srcAllowed) || strings.Contains(ls.Body.String(), srcBlocked) {
		t.Fatalf("list_sources = %d %s", ls.Code, ls.Body.String())
	}

	sec := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{
			"name":      "get_document_section",
			"arguments": map[string]any{"document_id": docID, "version": 1, "page": 2},
		},
	}, nil)
	body := sec.Body.String()
	if sec.Code != http.StatusOK || !strings.Contains(body, "Страница два") || strings.Contains(body, "Привет страница один") || strings.Contains(body, "eyJhbGci") || !strings.Contains(body, "[JWT_TOKEN]") {
		t.Fatalf("get_document_section = %d %s", sec.Code, body)
	}
	if len(audit.alerts) != 1 || audit.alerts[0].Category != "unflagged_secret" {
		t.Fatalf("expected unflagged_secret alert, got %+v", audit.alerts)
	}

	sk := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{"name": "search_knowledge", "arguments": map[string]any{"query": "hello"}},
	}, nil)
	if sk.Code != http.StatusOK || ret.lastEndpoint != "mcp:search_knowledge" {
		t.Fatalf("search_knowledge = %d endpoint=%q %s", sk.Code, ret.lastEndpoint, sk.Body.String())
	}

	ret.err = retrieval.ErrAdminContentIsolation
	skAdm := doMCPReq(t, h, http.MethodPost, map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{"name": "search_knowledge", "arguments": map[string]any{"query": "hello"}},
	}, nil)
	if skAdm.Code != http.StatusForbidden {
		t.Fatalf("admin isolation status = %d, want 403", skAdm.Code)
	}
}
