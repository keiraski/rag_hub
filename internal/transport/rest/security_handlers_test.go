package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/alerts"
	"rag-hub/internal/security/auth"
	"rag-hub/internal/security/dlp"
	"rag-hub/internal/security/rbac"
	"rag-hub/internal/storage/postgres"
	"rag-hub/internal/transport/rest"
	"rag-hub/pkg/crypto"
	"rag-hub/pkg/logger"
)

type memUserRepo struct {
	users    map[string]entity.User
	sessions map[string]bool
	roles    []entity.Role
}

func (m *memUserRepo) GetByID(_ context.Context, id string) (entity.User, error) {
	u, ok := m.users[id]
	if !ok {
		return entity.User{}, errors.New("not found")
	}
	return u, nil
}
func (m *memUserRepo) GetByEmail(_ context.Context, email string) (entity.User, error) {
	for _, u := range m.users {
		if strings.EqualFold(u.Email, email) {
			return u, nil
		}
	}
	return entity.User{}, errors.New("not found")
}
func (m *memUserRepo) List(context.Context) ([]entity.User, error) {
	out := make([]entity.User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	return out, nil
}
func (m *memUserRepo) Create(_ context.Context, user entity.User, roles []string) (entity.User, error) {
	user.ID = "u-new"
	user.Roles = roles
	m.users[user.ID] = user
	return user, nil
}
func (m *memUserRepo) SetActive(_ context.Context, id string, active bool) error {
	u := m.users[id]
	u.IsActive = active
	m.users[id] = u
	return nil
}
func (m *memUserRepo) SetRoles(_ context.Context, id string, roles []string, _ string) error {
	u := m.users[id]
	u.Roles = roles
	m.users[id] = u
	return nil
}
func (m *memUserRepo) ListRoles(context.Context) ([]entity.Role, error) { return m.roles, nil }
func (m *memUserRepo) CreateRole(_ context.Context, role entity.Role) (entity.Role, error) {
	role.ID = "role-new"
	m.roles = append(m.roles, role)
	return role, nil
}
func (m *memUserRepo) SaveSession(_ context.Context, sess entity.Session) error {
	m.sessions[sess.TokenJTI] = true
	return nil
}
func (m *memUserRepo) IsSessionActive(_ context.Context, jti string) (bool, error) {
	return m.sessions[jti], nil
}
func (m *memUserRepo) RevokeSession(_ context.Context, jti string) error {
	m.sessions[jti] = false
	return nil
}

type memAgentRepo struct {
	byHash map[string]entity.Agent
}

func (m *memAgentRepo) GetByKeyHash(_ context.Context, h string) (entity.Agent, error) {
	ag, ok := m.byHash[h]
	if !ok {
		return entity.Agent{}, errors.New("not found")
	}
	return ag, nil
}
func (m *memAgentRepo) List(context.Context) ([]entity.Agent, error)                { return nil, nil }
func (m *memAgentRepo) Create(context.Context, entity.Agent) (entity.Agent, error) { return entity.Agent{}, nil }
func (m *memAgentRepo) Update(context.Context, entity.Agent) error                 { return nil }
func (m *memAgentRepo) RotateKey(context.Context, string, string, string) error    { return nil }
func (m *memAgentRepo) Delete(context.Context, string) error                       { return nil }
func (m *memAgentRepo) TouchLastUsed(context.Context, string) error                { return nil }

type memDocRepo struct {
	docs map[string]entity.Document
}

func (m *memDocRepo) GetByID(_ context.Context, id string) (entity.Document, error) {
	d, ok := m.docs[id]
	if !ok {
		return entity.Document{}, errors.New("not found")
	}
	return d, nil
}
func (m *memDocRepo) GetByExternalID(context.Context, string, string) (entity.Document, error) {
	return entity.Document{}, errors.New("not found")
}
func (m *memDocRepo) GetVersion(context.Context, string, int) (entity.DocumentVersion, error) {
	return entity.DocumentVersion{}, nil
}
func (m *memDocRepo) ListVersions(context.Context, string) ([]entity.DocumentVersion, error) {
	return nil, nil
}
func (m *memDocRepo) ListMetadata(context.Context, bool) ([]entity.Document, error) {
	var out []entity.Document
	for _, d := range m.docs {
		out = append(out, d)
	}
	return out, nil
}
func (m *memDocRepo) SaveParsedVersionTx(context.Context, entity.Document, entity.DocumentVersion, entity.ParsedDocument) (entity.Document, error) {
	return entity.Document{}, nil
}
func (m *memDocRepo) UpdateFlags(_ context.Context, id string, flags []string) error {
	d := m.docs[id]
	d.SensitivityFlags = flags
	m.docs[id] = d
	return nil
}
func (m *memDocRepo) SoftDelete(context.Context, string, int) error                  { return nil }
func (m *memDocRepo) SoftDeleteMissing(context.Context, string, []string, int) (int, error) {
	return 0, nil
}
func (m *memDocRepo) Restore(context.Context, string) error                 { return nil }
func (m *memDocRepo) PurgeExpired(context.Context) (entity.PurgeResult, error) {
	return entity.PurgeResult{}, nil
}
func (m *memDocRepo) GetChunksByDocument(context.Context, string) ([]entity.Chunk, error) { return nil, nil }
func (m *memDocRepo) GetGraphByDocument(context.Context, string) (entity.GraphSubgraph, error) { return entity.GraphSubgraph{}, nil }
func (m *memDocRepo) ListEntities(context.Context, []string, string, int) ([]entity.GraphNode, error) { return nil, nil }

type memAlertRepo struct {
	alerts    []entity.SecurityAlert
	flagReqs  []entity.FlagRequest
}

func (m *memAlertRepo) ListAlerts(context.Context, string, string, int) ([]entity.SecurityAlert, error) {
	return m.alerts, nil
}
func (m *memAlertRepo) UpdateAlertStatus(_ context.Context, id, status, _ string) error {
	for i := range m.alerts {
		if m.alerts[i].ID == id {
			m.alerts[i].Status = status
			return nil
		}
	}
	return errors.New("not found")
}
func (m *memAlertRepo) CountRecentDenials(context.Context, string, string, time.Time) (int, error) {
	return 0, nil
}
func (m *memAlertRepo) ListFlagRequests(_ context.Context, assignedTo string) ([]entity.FlagRequest, error) {
	if assignedTo == "" {
		return m.flagReqs, nil
	}
	var out []entity.FlagRequest
	for _, fr := range m.flagReqs {
		if fr.AssignedTo == assignedTo {
			out = append(out, fr)
		}
	}
	return out, nil
}
func (m *memAlertRepo) CreateFlagRequest(_ context.Context, req entity.FlagRequest) (entity.FlagRequest, error) {
	req.ID = "fr-1"
	m.flagReqs = append(m.flagReqs, req)
	return req, nil
}
func (m *memAlertRepo) ResolveFlagRequest(_ context.Context, id, status, _, _ string) error {
	for i := range m.flagReqs {
		if m.flagReqs[i].ID == id {
			m.flagReqs[i].Status = status
			return nil
		}
	}
	return errors.New("not found")
}

type memAuditRecorder struct {
	alerts []entity.SecurityAlert
}

func (m *memAuditRecorder) RecordRequest(context.Context, entity.AuditRecord) error    { return nil }
func (m *memAuditRecorder) RecordUsage(context.Context, []entity.DocUsageEvent) error { return nil }
func (m *memAuditRecorder) RecordDLPEvents(context.Context, []entity.DLPEvent) error  { return nil }
func (m *memAuditRecorder) CreateOrDeduplicateAlert(_ context.Context, al entity.SecurityAlert) error {
	m.alerts = append(m.alerts, al)
	return nil
}
func (m *memAuditRecorder) UpdateFeedback(context.Context, string, string, string) error { return nil }

type memDLPRepo struct{ rules []entity.DLPRule }

func (m *memDLPRepo) ListEnabled(context.Context) ([]entity.DLPRule, error) { return m.rules, nil }
func (m *memDLPRepo) ListAll(context.Context) ([]entity.DLPRule, error)     { return m.rules, nil }
func (m *memDLPRepo) GetByID(_ context.Context, id string) (entity.DLPRule, error) {
	for _, r := range m.rules {
		if r.ID == id {
			return r, nil
		}
	}
	return entity.DLPRule{}, errors.New("not found")
}
func (m *memDLPRepo) Create(_ context.Context, r entity.DLPRule) (entity.DLPRule, error) {
	r.ID = "rule-new"
	m.rules = append(m.rules, r)
	return r, nil
}
func (m *memDLPRepo) Update(context.Context, entity.DLPRule) error { return nil }
func (m *memDLPRepo) Delete(context.Context, string) error         { return nil }

type memACLRepo struct{ rules []entity.ACLRule }

func (m *memACLRepo) ListAll(context.Context) ([]entity.ACLRule, error) { return m.rules, nil }
func (m *memACLRepo) ListForSubject(context.Context, string, []string) ([]entity.ACLRule, error) {
	return m.rules, nil
}
func (m *memACLRepo) Create(_ context.Context, r entity.ACLRule) (entity.ACLRule, error) {
	r.ID = "acl-new"
	m.rules = append(m.rules, r)
	return r, nil
}
func (m *memACLRepo) Update(context.Context, entity.ACLRule) error { return nil }
func (m *memACLRepo) Delete(context.Context, string) error         { return nil }

type memSrcRepo struct{}

func (memSrcRepo) GetByID(context.Context, string) (entity.Source, error)  { return entity.Source{}, nil }
func (memSrcRepo) ListActive(context.Context) ([]entity.Source, error)     { return nil, nil }
func (memSrcRepo) Create(context.Context, entity.Source) (entity.Source, error) {
	return entity.Source{}, nil
}
func (memSrcRepo) Update(context.Context, entity.Source) error              { return nil }
func (memSrcRepo) SoftDelete(context.Context, string, int) error            { return nil }
func (memSrcRepo) UpdateSyncProgress(context.Context, string, string, int, string) error {
	return nil
}
func (memSrcRepo) TryStartSyncJob(context.Context, string, string) (entity.SyncJob, error) {
	return entity.SyncJob{}, nil
}
func (memSrcRepo) FinishSyncJob(context.Context, string, string, int, int, string) error {
	return nil
}

type memReportReader struct{}

func (memReportReader) GetTrafficLightReport(context.Context, int) (postgres.TrafficLightReport, error) {
	return postgres.TrafficLightReport{PeriodHours: 24, GreenCount: 5, RedCount: 1}, nil
}
func (memReportReader) GetDeniedDemand(context.Context, int, int) ([]postgres.DeniedDemandItem, error) {
	return []postgres.DeniedDemandItem{{DocumentID: "doc-1", Title: "Secret Doc", DeniedCount: 4, UniqueUsers: 2}}, nil
}

func TestStage2HTTPContractsAndNegativeSecurity(t *testing.T) {
	pwHash, _ := auth.HashPassword("Pass123!")
	users := &memUserRepo{
		sessions: make(map[string]bool),
		users: map[string]entity.User{
			"u-admin": {ID: "u-admin", Email: "admin@local", PasswordHash: pwHash, IsActive: true, Roles: []string{"platform_admin"}},
			"u-sec":   {ID: "u-sec", Email: "sec@local", PasswordHash: pwHash, IsActive: true, Roles: []string{"security_officer"}},
			"u-owner": {ID: "u-owner", Email: "owner@local", PasswordHash: pwHash, IsActive: true, Roles: []string{"knowledge_owner"}},
			"u-read":  {ID: "u-read", Email: "reader@local", PasswordHash: pwHash, IsActive: true, Roles: []string{"reader"}},
		},
	}
	rawKey := "rh_agent_key"
	agents := &memAgentRepo{byHash: map[string]entity.Agent{
		crypto.SHA256Hex([]byte(rawKey)): {ID: "ag-1", Name: "Bot", IsActive: true},
	}}
	docs := &memDocRepo{docs: map[string]entity.Document{
		"doc-1": {ID: "doc-1", SourceID: "src-1", OwnerID: "u-owner", SensitivityFlags: []string{"FIN_CARD"}},
	}}
	alertRepo := &memAlertRepo{}
	auditRec := &memAuditRecorder{}
	dlpRepo := &memDLPRepo{}
	aclRepo := &memACLRepo{}
	dlpEngine := dlp.NewEngine("salt")
	tokens := auth.NewJWTService("jwt-secret", time.Hour, users)
	log := logger.New("error", io.Discard)
	alertSvc := alerts.NewService(alertRepo, docs, auditRec, dlpRepo, dlpEngine, log)
	policy := rbac.NewEngine(memSrcRepo{}, docs, aclRepo)

	mux := http.NewServeMux()
	rest.RegisterRoutes(mux, rest.RouterDeps{
		Auth:   rest.NewAuthenticator(tokens, auth.NewAgentAuthenticator(agents, users, log)),
		AuthH:  rest.NewAuthHandlers(users, tokens, time.Hour),
		AgentH: rest.NewAgentHandlers(agents),
		ACLH:   rest.NewACLHandlers(aclRepo, users, memSrcRepo{}, docs, agents, policy),
		DLPH:   rest.NewDLPHandlers(dlpRepo, nil, docs, dlpEngine, alertSvc),
		SecH:   rest.NewSecurityHandlers(alertRepo, alertSvc, docs, memReportReader{}, memReportReader{}),
	})

	// 1. Login -> Me -> Logout -> Revoked token rejected
	loginRec := doReq(mux, "POST", "/v1/auth/login", "", "", `{"email":"sec@local","password":"Pass123!"}`)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginOut struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)
	if meRec := doReq(mux, "GET", "/v1/auth/me", loginOut.Token, "", ""); meRec.Code != http.StatusOK {
		t.Fatalf("/v1/auth/me expected 200, got %d", meRec.Code)
	}

	// 2. Negative Test #3: X-API-Key even with platform_admin X-User-ID is forbidden on admin/security/acl/dlp routes
	for _, path := range []string{"/v1/admin/users", "/v1/acl/rules", "/v1/dlp/rules", "/v1/security/report"} {
		rec := doAPIKeyReq(mux, "GET", path, rawKey, "u-admin")
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "agent_admin_forbidden") {
			t.Fatalf("expected 403 agent_admin_forbidden on %s, got %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// 3. Negative Test #8: Denied Demand strictly for security_officer ONLY
	admTok, admJTI, _ := tokens.Issue(context.Background(), users.users["u-admin"])
	_ = users.SaveSession(context.Background(), entity.Session{ID: "s-adm", UserID: "u-admin", TokenJTI: admJTI, ExpiresAt: time.Now().Add(time.Hour)})
	if rec := doReq(mux, "GET", "/v1/security/denied-demand", admTok, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("platform_admin must get 403 on denied-demand, got %d", rec.Code)
	}
	if rec := doReq(mux, "GET", "/v1/security/denied-demand", loginOut.Token, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("security_officer must get 200 on denied-demand, got %d", rec.Code)
	}

	// 4. Negative Test #7: Stateless POST /v1/dlp/test with greedy pattern warning
	dlpRec := doReq(mux, "POST", "/v1/dlp/test", loginOut.Token, "", `{"sample_text":"secret=abc123","rule":{"name":"Greedy","flag_code":"CUSTOM","pattern_re2":"secret=.*","action":"label","label_text":"[SEC]"}}`)
	if dlpRec.Code != http.StatusOK || !strings.Contains(dlpRec.Body.String(), "greedy_quantifier") || strings.Contains(dlpRec.Body.String(), "abc123") {
		t.Fatalf("unexpected /v1/dlp/test response: %d %s", dlpRec.Code, dlpRec.Body.String())
	}

	// 5. Flag request lifecycle + flag weakening alert
	frCreate := doReq(mux, "POST", "/v1/security/flag-requests", loginOut.Token, "", `{"document_id":"doc-1","requested_flag":"SECRETS_JWT","reason":"unflagged token"}`)
	if frCreate.Code != http.StatusCreated {
		t.Fatalf("CreateFlagRequest expected 201, got %d %s", frCreate.Code, frCreate.Body.String())
	}
	ownTok, ownJTI, _ := tokens.Issue(context.Background(), users.users["u-owner"])
	_ = users.SaveSession(context.Background(), entity.Session{ID: "s-own", UserID: "u-owner", TokenJTI: ownJTI, ExpiresAt: time.Now().Add(time.Hour)})
	if frPatch := doReq(mux, "PATCH", "/v1/security/flag-requests/fr-1", ownTok, "", `{"status":"applied","comment":"ok"}`); frPatch.Code != http.StatusOK {
		t.Fatalf("ResolveFlagRequest expected 200, got %d %s", frPatch.Code, frPatch.Body.String())
	}
	if flagWeak := doReq(mux, "PATCH", "/v1/documents/doc-1/flags", ownTok, "", `{"sensitivity_flags":[]}`); flagWeak.Code != http.StatusOK || len(auditRec.alerts) == 0 {
		t.Fatalf("expected flag_weakened alert on flag removal, got %d alerts=%+v", flagWeak.Code, auditRec.alerts)
	}

	// 6. ACL check simulator + DLP rule create/patch + Admin user/role create
	if aclSim := doReq(mux, "POST", "/v1/acl/check", admTok, "", `{"user_id":"u-read","document_id":"doc-1","action":"read"}`); aclSim.Code != http.StatusOK {
		t.Fatalf("/v1/acl/check expected 200, got %d %s", aclSim.Code, aclSim.Body.String())
	}
	if dlpCreate := doReq(mux, "POST", "/v1/dlp/rules", loginOut.Token, "", `{"name":"CustomTok","flag_code":"CUSTOM_TOK","pattern_re2":"TOK-\\d+","action":"label","label_text":"[TOK]"}`); dlpCreate.Code != http.StatusCreated {
		t.Fatalf("DLP CreateRule expected 201, got %d %s", dlpCreate.Code, dlpCreate.Body.String())
	}
	if secRep := doReq(mux, "GET", "/v1/security/report", loginOut.Token, "", ""); secRep.Code != http.StatusOK {
		t.Fatalf("/v1/security/report expected 200, got %d", secRep.Code)
	}

	// 7. Logout revokes JWT
	_ = doReq(mux, "POST", "/v1/auth/logout", loginOut.Token, "", "")
	if afterLogout := doReq(mux, "GET", "/v1/auth/me", loginOut.Token, "", ""); afterLogout.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", afterLogout.Code)
	}
}

func doReq(h http.Handler, method, path, bearer, _ string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doAPIKeyReq(h http.Handler, method, path, apiKey, userID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-API-Key", apiKey)
	req.Header.Set("X-User-ID", userID)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
