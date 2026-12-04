//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const (
	synthCardNum   = "4276 5500 1234 5678"
	synthCardTail  = "5678"
	synthJWT       = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJlMmUtdGVzdCJ9.dGVzdC1zaWduYXR1cmU"
	synthSNILS     = "123-456-789 01"
	synthSNILS2    = "111-222-333 44"
	synthPhone     = "+7 999 123-45-67"
	synthEmail     = "e2e.user@demo.local"
	synthDemoEmail = "ivan.petrov@demo.local"
	synthINN       = "7707083893"
	synthAPIKey    = "sk-proj-E2ETestDemoKey1234567890abcdef"
)

type e2ePrincipal struct {
	ID       string
	Email    string
	Password string
	JWT      string
	Roles    []string
}

type e2eAgent struct {
	ID     string
	Name   string
	APIKey string
}

type e2eEnv struct {
	cfg    e2eConfig
	client *e2eClient
	mcp    *mcpClient
	db     *e2eDB
	runID  string
	pass   string

	roles map[string]string

	uAdmin       e2ePrincipal
	uSec         e2ePrincipal
	uOwner       e2ePrincipal
	uReader      e2ePrincipal
	uReader2     e2ePrincipal
	uNoRole      e2ePrincipal
	uAdminReader e2ePrincipal
	uInactive    e2ePrincipal

	demoSourceID   string
	uploadSourceID string

	agAll      e2eAgent
	agDemoOnly e2eAgent
	agInactive e2eAgent

	adrDocID        string
	secretDocID     string
	onboardingDocID string
	travelDocID     string

	docUnflaggedSecretID string
	docMultiPageID       string
	docGraphAID          string
	docGraphBridgeBID    string
	docGraphCID          string

	createdACLs    []string
	createdAgents  []string
	createdSources []string
	createdUsers   []string
	createdDLPs    []string
}

func setupE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()
	cfg := loadE2EConfig()
	client := newE2EClient(cfg.BaseURL)
	ctx := context.Background()

	db, err := openE2EDB(ctx, cfg)
	if err != nil {
		t.Fatalf("out-of-band DB pool unavailable (%v); fix RAGHUB_E2E_DATABASE_URL or explicitly set RAGHUB_E2E_SKIP_DB=true for reduced coverage", err)
	}

	env := &e2eEnv{
		cfg:    cfg,
		client: client,
		mcp:    &mcpClient{http: client},
		db:     db,
		runID:  uuid.NewString()[:8],
		pass:   "E2EPass!123",
		roles:  make(map[string]string),
	}

	t.Cleanup(func() {
		env.cleanup(t)
		if env.db != nil {
			env.db.Close()
		}
	})

	// Step 0: Health check & admin login (with idempotent DB admin bootstrap on 401)
	healthResp, err := env.client.doRaw(ctx, http.MethodGet, "/health", authCreds{}, "", nil)
	if err != nil {
		t.Fatalf("GET /health failed (is rag-hub running at %s?): %v", cfg.BaseURL, err)
	}
	mustStatus(t, healthResp, http.StatusOK)
	hm := mustJSONMap(t, healthResp.Body)
	if strVal(hm, "status") != "ok" {
		t.Fatalf("unexpected /health payload: %s", string(healthResp.Body))
	}

	adminJWT, adminID := env.loginOrBootstrapAdmin(t)
	env.uAdmin = e2ePrincipal{
		ID:       adminID,
		Email:    cfg.AdminEmail,
		Password: cfg.AdminPassword,
		JWT:      adminJWT,
		Roles:    []string{"platform_admin"},
	}

	// Verify /v1/auth/me for admin
	meResp, err := env.client.doJSON(ctx, http.MethodGet, "/v1/auth/me", credsJWT(adminJWT), nil)
	if err != nil {
		t.Fatalf("GET /v1/auth/me admin failed: %v", err)
	}
	mustStatus(t, meResp, http.StatusOK)

	// Step 1: Role discovery
	rolesResp, err := env.client.doJSON(ctx, http.MethodGet, "/v1/admin/roles", credsJWT(adminJWT), nil)
	if err != nil {
		t.Fatalf("GET /v1/admin/roles failed: %v", err)
	}
	mustStatus(t, rolesResp, http.StatusOK)
	rolesMap := mustJSONMap(t, rolesResp.Body)
	for _, r := range sliceMapVal(rolesMap, "items") {
		env.roles[strVal(r, "name")] = strVal(r, "id")
	}
	for _, reqRole := range []string{"platform_admin", "security_officer", "knowledge_owner", "reader"} {
		if env.roles[reqRole] == "" {
			t.Fatalf("required system role %q missing from /v1/admin/roles", reqRole)
		}
	}

	// Step 2 & 3: Create & authenticate isolated test users
	env.uSec = env.createUser(t, "sec", "E2E Security Officer", []string{"security_officer"}, true)
	env.uOwner = env.createUser(t, "owner", "E2E Knowledge Owner", []string{"knowledge_owner"}, true)
	env.uReader = env.createUser(t, "reader", "E2E Reader", []string{"reader"}, true)
	env.uReader2 = env.createUser(t, "reader2", "E2E Reader Two", []string{"reader"}, true)
	env.uNoRole = env.createUser(t, "norole", "E2E No Role", []string{}, true)
	env.uAdminReader = env.createUser(t, "admread", "E2E Admin Reader", []string{"platform_admin", "reader"}, true)
	env.uInactive = env.createUser(t, "inactive", "E2E Inactive", []string{"reader"}, false)

	// Step 4: Trigger demo-seed & discover demo_data documents + create isolated upload source
	seedResp, err := env.client.doJSON(ctx, http.MethodPost, "/v1/admin/demo-seed", credsJWT(adminJWT), nil)
	if err != nil {
		t.Fatalf("POST /v1/admin/demo-seed failed: %v", err)
	}
	mustStatus(t, seedResp, http.StatusOK, http.StatusCreated)
	seedMap := mustJSONMap(t, seedResp.Body)
	env.demoSourceID = strVal(seedMap, "source_id")
	if env.demoSourceID == "" {
		if srcObj := mapVal(seedMap, "source"); srcObj != nil {
			env.demoSourceID = strVal(srcObj, "id")
		}
	}

	env.waitForDemoDocs(t)

	uploadSrcResp, err := env.client.doJSON(ctx, http.MethodPost, "/v1/admin/sources", credsJWT(adminJWT), map[string]any{
		"name":        fmt.Sprintf("e2e-upload-%s", env.runID),
		"source_type": "upload",
		"config":      map[string]any{},
	})
	if err != nil {
		t.Fatalf("POST /v1/admin/sources failed: %v", err)
	}
	mustStatus(t, uploadSrcResp, http.StatusCreated, http.StatusOK)
	env.uploadSourceID = strVal(mustJSONMap(t, uploadSrcResp.Body), "id")
	assertUUID(t, "uploadSourceID", env.uploadSourceID)
	env.createdSources = append(env.createdSources, env.uploadSourceID)

	// Step 5: Create agents
	env.agAll = env.createAgent(t, "all", nil)
	env.agDemoOnly = env.createAgent(t, "demoonly", []string{env.demoSourceID})
	env.agInactive = env.createAgent(t, "inactive", nil)
	patchAgResp, err := env.client.doJSON(ctx, http.MethodPatch, "/v1/admin/agents/"+env.agInactive.ID, credsJWT(adminJWT), map[string]any{
		"name":      env.agInactive.Name,
		"is_active": false,
	})
	if err != nil {
		t.Fatalf("deactivate agInactive failed: %v", err)
	}
	mustStatus(t, patchAgResp, http.StatusOK)

	// Step 6: Upload isolated E2E fixtures as uOwner
	unflaggedBody := fmt.Sprintf(
		"# E2E Unflagged Secret Fixture %s\n\n"+
			"Payment incident card %s and bearer token %s.\n"+
			"Contact %s phone %s SNILS %s API key %s.\n"+
			"Keyword marker: e2e-unflagged-secret-%s.\n",
		env.runID, synthCardNum, synthJWT, synthEmail, synthPhone, synthSNILS, synthAPIKey, env.runID,
	)
	env.docUnflaggedSecretID = env.uploadTextDoc(
		t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
		fmt.Sprintf("e2e-unflagged-%s.md", env.runID), "text/markdown",
		fmt.Sprintf("e2e-unflagged-%s.md", env.runID), unflaggedBody, nil,
	)

	// Multi-page PDF v1 -> v2
	pdfV1 := buildTwoPagePDF(
		[]string{
			fmt.Sprintf("E2E_PAGE_ONE_ALPHA run %s", env.runID),
			fmt.Sprintf("Policy document page one SNILS %s", synthSNILS2),
		},
		[]string{
			fmt.Sprintf("E2E_PAGE_TWO_BETA run %s", env.runID),
			"Historical page two audit reference section.",
		},
	)
	pdfExtID := fmt.Sprintf("e2e-multipage-%s.pdf", env.runID)
	env.docMultiPageID = env.uploadBytesDoc(
		t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
		pdfExtID, "application/pdf", pdfExtID, pdfV1, nil,
	)
	env.patchDocFlags(t, credsJWT(env.uOwner.JWT), env.docMultiPageID, []string{"PII_SNILS"})

	pdfV2 := buildTwoPagePDF(
		[]string{
			fmt.Sprintf("E2E_V2_UPDATED run %s", env.runID),
			"Version two updated specification page one.",
		},
		[]string{
			fmt.Sprintf("E2E_V2_PAGE_TWO run %s", env.runID),
			"Version two updated page two content.",
		},
	)
	v2ID := env.uploadBytesDoc(
		t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
		pdfExtID, "application/pdf", pdfExtID, pdfV2, []string{"PII_SNILS"},
	)
	if v2ID != env.docMultiPageID {
		t.Fatalf("expected v2 upload with same external_id to reuse document ID %s, got %s", env.docMultiPageID, v2ID)
	}

	// Graph inference isolation triplet: A <-> BridgeB <-> C
	// Use backtick service/component names + hashtags that ingestion/app/entities.py extracts deterministically!
	graphABody := fmt.Sprintf(
		"# Service Alpha %s\n\nComponent `service-alpha-%s` connects to `bridge-token-%s` #graphalpha%s.\n",
		env.runID, env.runID, env.runID, env.runID,
	)
	graphBBody := fmt.Sprintf(
		"# Confidential Bridge %s\n\nRestricted bridge `bridge-token-%s` links to `service-gamma-%s` #graphsecret%s.\n"+
			"Confidential marker e2e-bridge-secret-%s.\n",
		env.runID, env.runID, env.runID, env.runID, env.runID,
	)
	graphCBody := fmt.Sprintf(
		"# Service Gamma %s\n\nModule `service-gamma-%s` feeds `service-omega-%s` #graphgamma%s.\n",
		env.runID, env.runID, env.runID, env.runID,
	)
	env.docGraphAID = env.uploadTextDoc(
		t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
		fmt.Sprintf("e2e-graph-a-%s.md", env.runID), "text/markdown",
		fmt.Sprintf("e2e-graph-a-%s.md", env.runID), graphABody, nil,
	)
	env.docGraphBridgeBID = env.uploadTextDoc(
		t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
		fmt.Sprintf("e2e-graph-b-%s.md", env.runID), "text/markdown",
		fmt.Sprintf("e2e-graph-b-%s.md", env.runID), graphBBody, nil,
	)
	env.docGraphCID = env.uploadTextDoc(
		t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
		fmt.Sprintf("e2e-graph-c-%s.md", env.runID), "text/markdown",
		fmt.Sprintf("e2e-graph-c-%s.md", env.runID), graphCBody, nil,
	)

	// Step 7: Configure 2-level ACL matrix
	if env.demoSourceID != "" {
		env.createACL(t, "user", env.uReader.ID, "source", env.demoSourceID, []string{"read", "search"}, "allow")
		env.createACL(t, "user", env.uAdminReader.ID, "source", env.demoSourceID, []string{"read", "search"}, "allow")
	}
	if env.secretDocID != "" {
		env.createACL(t, "user", env.uReader.ID, "document", env.secretDocID, []string{"read", "search"}, "deny")
		env.createACL(t, "user", env.uReader2.ID, "document", env.secretDocID, []string{"read", "search"}, "deny")
		env.createACL(t, "user", env.uAdminReader.ID, "document", env.secretDocID, []string{"read", "search"}, "deny")
	}
	for _, docID := range []string{env.docUnflaggedSecretID, env.docMultiPageID, env.docGraphAID, env.docGraphCID} {
		env.createACL(t, "user", env.uReader.ID, "document", docID, []string{"read", "search"}, "allow")
	}
	env.createACL(t, "user", env.uReader.ID, "document", env.docGraphBridgeBID, []string{"read", "search"}, "deny")

	return env
}

func (e *e2eEnv) loginOrBootstrapAdmin(t *testing.T) (string, string) {
	t.Helper()
	ctx := context.Background()
	resp, err := e.client.doJSON(ctx, http.MethodPost, "/v1/auth/login", authCreds{}, map[string]string{
		"email":    e.cfg.AdminEmail,
		"password": e.cfg.AdminPassword,
	})
	if err != nil {
		t.Fatalf("POST /v1/auth/login failed: %v", err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		if e.db == nil {
			t.Fatalf("admin login returned 401 and DB pool is unavailable to seed initial platform_admin")
		}
		if err := e.db.ensureAdminSeeded(ctx, e.cfg.AdminEmail, e.cfg.AdminPassword); err != nil {
			t.Fatalf("bootstrap admin seed failed: %v", err)
		}
		resp, err = e.client.doJSON(ctx, http.MethodPost, "/v1/auth/login", authCreds{}, map[string]string{
			"email":    e.cfg.AdminEmail,
			"password": e.cfg.AdminPassword,
		})
		if err != nil {
			t.Fatalf("retry admin login failed: %v", err)
		}
	}
	mustStatus(t, resp, http.StatusOK)
	m := mustJSONMap(t, resp.Body)
	tok := strVal(m, "token")
	userMap := mapVal(m, "user")
	uid := strVal(userMap, "id")
	if tok == "" || uid == "" {
		t.Fatalf("login response missing token or user.id: %s", string(resp.Body))
	}
	return tok, uid
}

func (e *e2eEnv) loginUser(t *testing.T, email, password string) (string, string) {
	t.Helper()
	resp, err := e.client.doJSON(context.Background(), http.MethodPost, "/v1/auth/login", authCreds{}, map[string]string{
		"email":    email,
		"password": password,
	})
	if err != nil {
		t.Fatalf("loginUser(%s) failed: %v", email, err)
	}
	mustStatus(t, resp, http.StatusOK)
	m := mustJSONMap(t, resp.Body)
	return strVal(m, "token"), strVal(mapVal(m, "user"), "id")
}

func (e *e2eEnv) createUser(t *testing.T, alias, fullName string, roles []string, isActive bool) e2ePrincipal {
	t.Helper()
	email := fmt.Sprintf("e2e-%s-%s@test.local", alias, e.runID)
	resp, err := e.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/users", credsJWT(e.uAdmin.JWT), map[string]any{
		"email":     email,
		"full_name": fullName,
		"password":  e.pass,
		"roles":     roles,
		"is_active": isActive,
	})
	if err != nil {
		t.Fatalf("createUser(%s) failed: %v", alias, err)
	}
	mustStatus(t, resp, http.StatusCreated)
	m := mustJSONMap(t, resp.Body)
	uid := strVal(m, "id")
	assertUUID(t, "user.id", uid)
	e.createdUsers = append(e.createdUsers, uid)

	var tok string
	if isActive {
		tok, _ = e.loginUser(t, email, e.pass)
	}
	return e2ePrincipal{
		ID:       uid,
		Email:    email,
		Password: e.pass,
		JWT:      tok,
		Roles:    roles,
	}
}

func (e *e2eEnv) createAgent(t *testing.T, alias string, allowedSources []string) e2eAgent {
	t.Helper()
	name := fmt.Sprintf("e2e-agent-%s-%s", alias, e.runID)
	payload := map[string]any{
		"name":        name,
		"description": "E2E test agent " + alias,
	}
	if allowedSources != nil {
		payload["allowed_source_ids"] = allowedSources
	} else {
		payload["allowed_source_ids"] = []string{}
	}
	resp, err := e.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/agents", credsJWT(e.uAdmin.JWT), payload)
	if err != nil {
		t.Fatalf("createAgent(%s) failed: %v", alias, err)
	}
	mustStatus(t, resp, http.StatusCreated)
	m := mustJSONMap(t, resp.Body)
	agMap := mapVal(m, "agent")
	agID := strVal(agMap, "id")
	apiKey := strVal(m, "api_key")
	assertUUID(t, "agent.id", agID)
	if !strings.HasPrefix(apiKey, "rh_") {
		t.Fatalf("expected api_key with rh_ prefix, got %q", apiKey)
	}
	e.createdAgents = append(e.createdAgents, agID)
	return e2eAgent{ID: agID, Name: name, APIKey: apiKey}
}

func (e *e2eEnv) createACL(t *testing.T, subjectType, subjectID, resType, resID string, actions []string, effect string) string {
	t.Helper()
	resp, err := e.client.doJSON(context.Background(), http.MethodPost, "/v1/acl/rules", credsJWT(e.uAdmin.JWT), map[string]any{
		"subject_type":  subjectType,
		"subject_id":    subjectID,
		"resource_type": resType,
		"resource_id":   resID,
		"actions":       actions,
		"effect":        effect,
	})
	if err != nil {
		t.Fatalf("createACL failed: %v", err)
	}
	mustStatus(t, resp, http.StatusCreated, http.StatusOK)
	id := strVal(mustJSONMap(t, resp.Body), "id")
	assertUUID(t, "acl.id", id)
	e.createdACLs = append(e.createdACLs, id)
	return id
}

func (e *e2eEnv) waitForDemoDocs(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := e.client.doJSON(context.Background(), http.MethodGet, "/v1/documents", credsJWT(e.uAdmin.JWT), nil)
		if err == nil && resp.StatusCode == http.StatusOK {
			items := sliceMapVal(mustJSONMap(t, resp.Body), "items")
			for _, doc := range items {
				status := strVal(doc, "index_status")
				if status != "indexed" && status != "bm25_only" {
					continue
				}
				title := strVal(doc, "title")
				ext := strVal(doc, "external_id")
				id := strVal(doc, "id")
				srcID := strVal(doc, "source_id")
				switch {
				case strings.Contains(title, "adr-001") || strings.Contains(ext, "adr-001"):
					e.adrDocID = id
					if e.demoSourceID == "" {
						e.demoSourceID = srcID
					}
				case strings.Contains(title, "secret-keys-rotation") || strings.Contains(ext, "secret-keys-rotation"):
					e.secretDocID = id
				case strings.Contains(title, "onboarding") || strings.Contains(ext, "onboarding"):
					e.onboardingDocID = id
				case strings.Contains(title, "travel-expenses") || strings.Contains(ext, "travel-expenses"):
					e.travelDocID = id
				}
			}
			if e.adrDocID != "" && e.secretDocID != "" && e.onboardingDocID != "" && e.travelDocID != "" {
				return
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for demo_data documents (adr=%s secret=%s onboarding=%s travel=%s)",
		e.adrDocID, e.secretDocID, e.onboardingDocID, e.travelDocID)
}

func (e *e2eEnv) uploadTextDoc(t *testing.T, creds authCreds, sourceID, filename, mimeType, externalID, content string, flags []string) string {
	t.Helper()
	return e.uploadBytesDoc(t, creds, sourceID, filename, mimeType, externalID, []byte(content), flags)
}

func (e *e2eEnv) uploadBytesDoc(t *testing.T, creds authCreds, sourceID, filename, mimeType, externalID string, data []byte, flags []string) string {
	t.Helper()
	fields := map[string][]string{
		"source_id": {sourceID},
		"title":     {filename},
	}
	if externalID != "" {
		fields["external_id"] = []string{externalID}
	}
	if len(flags) > 0 {
		fields["sensitivity_flags"] = flags
	}
	resp, err := e.client.doMultipart(context.Background(), "/v1/documents/upload", creds, fields, "file", filename, mimeType, data)
	if err != nil {
		t.Fatalf("uploadBytesDoc(%s) failed: %v", filename, err)
	}
	mustStatus(t, resp, http.StatusCreated, http.StatusOK)
	m := mustJSONMap(t, resp.Body)
	docID := extractDocID(m)
	assertUUID(t, "uploaded doc.id", docID)
	e.pollDocumentIndexed(t, creds, docID)
	return docID
}

func (e *e2eEnv) pollDocumentIndexed(t *testing.T, creds authCreds, docID string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := e.client.doJSON(context.Background(), http.MethodGet, "/v1/documents", creds, nil)
		if err == nil && resp.StatusCode == http.StatusOK {
			for _, d := range sliceMapVal(mustJSONMap(t, resp.Body), "items") {
				if strVal(d, "id") == docID {
					st := strVal(d, "index_status")
					if st == "indexed" || st == "bm25_only" {
						return
					}
					if st == "error" {
						t.Fatalf("document %s failed indexing: %s", docID, strVal(d, "index_error"))
					}
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for document %s to be indexed", docID)
}

func (e *e2eEnv) patchDocFlags(t *testing.T, creds authCreds, docID string, flags []string) {
	t.Helper()
	if flags == nil {
		flags = []string{}
	}
	resp, err := e.client.doJSON(context.Background(), http.MethodPatch, "/v1/documents/"+docID+"/flags", creds, map[string]any{
		"sensitivity_flags": flags,
	})
	if err != nil {
		t.Fatalf("patchDocFlags failed: %v", err)
	}
	mustStatus(t, resp, http.StatusOK)
}

func (e *e2eEnv) retrieve(t *testing.T, creds authCreds, payload map[string]any) (httpResp, map[string]any) {
	t.Helper()
	resp, err := e.client.doJSON(context.Background(), http.MethodPost, "/v1/retrieve", creds, payload)
	if err != nil {
		t.Fatalf("POST /v1/retrieve failed: %v", err)
	}
	var m map[string]any
	if resp.StatusCode == http.StatusOK {
		m = mustJSONMap(t, resp.Body)
	}
	return resp, m
}

func (e *e2eEnv) answer(t *testing.T, creds authCreds, payload map[string]any) (httpResp, map[string]any) {
	t.Helper()
	resp, err := e.client.doJSON(context.Background(), http.MethodPost, "/v1/answer", creds, payload)
	if err != nil {
		t.Fatalf("POST /v1/answer failed: %v", err)
	}
	var m map[string]any
	if resp.StatusCode == http.StatusOK {
		m = mustJSONMap(t, resp.Body)
	}
	return resp, m
}

func (e *e2eEnv) cleanup(t *testing.T) {
	t.Helper()
	if e.uAdmin.JWT == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for i := len(e.createdDLPs) - 1; i >= 0; i-- {
		_, _ = e.client.doJSON(ctx, http.MethodDelete, "/v1/dlp/rules/"+e.createdDLPs[i], credsJWT(e.uSec.JWT), nil)
	}
	for i := len(e.createdACLs) - 1; i >= 0; i-- {
		_, _ = e.client.doJSON(ctx, http.MethodDelete, "/v1/acl/rules/"+e.createdACLs[i], credsJWT(e.uAdmin.JWT), nil)
	}
	for i := len(e.createdAgents) - 1; i >= 0; i-- {
		_, _ = e.client.doJSON(ctx, http.MethodDelete, "/v1/admin/agents/"+e.createdAgents[i], credsJWT(e.uAdmin.JWT), nil)
	}
	for i := len(e.createdSources) - 1; i >= 0; i-- {
		_, _ = e.client.doJSON(ctx, http.MethodDelete, "/v1/admin/sources/"+e.createdSources[i], credsJWT(e.uAdmin.JWT), nil)
	}
	for i := len(e.createdUsers) - 1; i >= 0; i-- {
		_, _ = e.client.doJSON(ctx, http.MethodPatch, "/v1/admin/users/"+e.createdUsers[i], credsJWT(e.uAdmin.JWT), map[string]any{
			"is_active": false,
		})
	}
}
