package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rag-hub/internal/connectors"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/ingestion"
	"rag-hub/internal/llm"
	"rag-hub/internal/monitoring"
	"rag-hub/internal/retrieval"
	"rag-hub/internal/security/dlp"
	"rag-hub/internal/security/rbac"
	"rag-hub/internal/transport/rest"
)

type memTokenSvc struct {
	actors map[string]entity.ActingUser
}

func (m *memTokenSvc) Issue(context.Context, entity.User) (string, string, error) {
	return "", "", nil
}

func (m *memTokenSvc) Verify(_ context.Context, token string) (entity.ActingUser, string, error) {
	a, ok := m.actors[token]
	if !ok {
		return entity.ActingUser{}, "", errors.New("invalid token")
	}
	return a, "jti-" + token, nil
}

type stubRetrievalRunner struct {
	searchRes entity.RetrieveResult
	searchErr error
	graphRes  entity.GraphSubgraph
	graphErr  error
}

func (s *stubRetrievalRunner) Search(_ context.Context, _ entity.ActingUser, _ string, _ entity.RetrieveRequest) (entity.RetrieveResult, error) {
	return s.searchRes, s.searchErr
}

func (s *stubRetrievalRunner) ExploreGraphForActor(_ context.Context, _ entity.ActingUser, _ string, _ entity.GraphExploreRequest) (entity.GraphSubgraph, error) {
	return s.graphRes, s.graphErr
}

type stubSourceRepo struct {
	sources map[string]entity.Source
}

func (s *stubSourceRepo) GetByID(_ context.Context, id string) (entity.Source, error) {
	src, ok := s.sources[id]
	if !ok {
		return entity.Source{}, pgx.ErrNoRows
	}
	return src, nil
}
func (s *stubSourceRepo) ListActive(_ context.Context) ([]entity.Source, error) {
	var out []entity.Source
	for _, src := range s.sources {
		if src.DeletedAt == nil {
			out = append(out, src)
		}
	}
	return out, nil
}
func (s *stubSourceRepo) Create(_ context.Context, src entity.Source) (entity.Source, error) {
	if src.ID == "" {
		src.ID = uuid.NewString()
	}
	src.SyncStatus = "idle"
	s.sources[src.ID] = src
	return src, nil
}
func (s *stubSourceRepo) Update(_ context.Context, src entity.Source) error {
	old, ok := s.sources[src.ID]
	if !ok {
		return pgx.ErrNoRows
	}
	if len(src.ConfigEncrypted) == 0 {
		src.ConfigEncrypted = old.ConfigEncrypted
	}
	s.sources[src.ID] = src
	return nil
}
func (s *stubSourceRepo) SoftDelete(_ context.Context, id string, _ int) error {
	src, ok := s.sources[id]
	if !ok {
		return pgx.ErrNoRows
	}
	now := time.Now()
	src.DeletedAt = &now
	s.sources[id] = src
	return nil
}
func (s *stubSourceRepo) UpdateSyncProgress(context.Context, string, string, int, string) error {
	return nil
}
func (s *stubSourceRepo) TryStartSyncJob(context.Context, string, string) (entity.SyncJob, error) {
	return entity.SyncJob{}, nil
}
func (s *stubSourceRepo) FinishSyncJob(context.Context, string, string, int, int, string) error {
	return nil
}

type stubDocIngester struct {
	doc entity.Document
}

func (s *stubDocIngester) IngestDocument(_ context.Context, in ingestion.IngestInput) (ingestion.IngestOutcome, error) {
	d := s.doc
	d.Title = in.Title
	d.SourceID = in.SourceID
	d.OwnerID = in.OwnerID
	return ingestion.IngestOutcome{Document: d}, nil
}

type stubMonRepo struct{}

func (s *stubMonRepo) GetDashboardSummary(_ context.Context, hours int) (entity.DashboardSummary, error) {
	return entity.DashboardSummary{PeriodHours: hours, TotalRequests: 5}, nil
}
func (s *stubMonRepo) ListAuditRecords(context.Context, int, int) ([]entity.AuditRecord, error) {
	return []entity.AuditRecord{{ID: uuid.NewString(), Endpoint: "/v1/retrieve"}}, nil
}
func (s *stubMonRepo) GetAuditDetail(_ context.Context, id string) (entity.AuditDetail, error) {
	return entity.AuditDetail{Record: entity.AuditRecord{ID: id}}, nil
}
func (s *stubMonRepo) GetDocumentStats(context.Context, int, int) ([]entity.DocumentStatItem, error) {
	return []entity.DocumentStatItem{}, nil
}
func (s *stubMonRepo) GetTopics(context.Context, int, int) ([]entity.TopicStatItem, error) {
	return []entity.TopicStatItem{}, nil
}
func (s *stubMonRepo) GetDeadKnowledge(context.Context, int, int) ([]entity.DeadKnowledgeItem, error) {
	return []entity.DeadKnowledgeItem{}, nil
}
func (s *stubMonRepo) GetKnowledgeGaps(context.Context, int, int) ([]entity.KnowledgeGapItem, error) {
	return []entity.KnowledgeGapItem{}, nil
}
func (s *stubMonRepo) GetDeniedDemand(context.Context, int, int) ([]entity.DeniedDemandItem, error) {
	return []entity.DeniedDemandItem{}, nil
}

type stubSyncSched struct {
	err error
}

func (s *stubSyncSched) Start(context.Context) error { return nil }
func (s *stubSyncSched) TriggerSync(context.Context, string, string) error {
	return s.err
}

type stubCipher struct{}

func (s *stubCipher) Encrypt(plain []byte) ([]byte, error) { return append([]byte("enc:"), plain...), nil }
func (s *stubCipher) Decrypt(ct []byte) ([]byte, error) {
	return bytes.TrimPrefix(ct, []byte("enc:")), nil
}

func doAuthJSON(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestStage3RetrievalAnswerFeedbackAndExclusions(t *testing.T) {
	userID := uuid.NewString()
	reqID := uuid.NewString()
	docID := uuid.NewString()
	srcID := uuid.NewString()

	tokens := &memTokenSvc{actors: map[string]entity.ActingUser{
		"reader": {UserID: userID, Roles: []string{"reader"}, IsActive: true},
		"admin":  {UserID: uuid.NewString(), Roles: []string{"platform_admin"}, IsActive: true},
		"sec":    {UserID: uuid.NewString(), Roles: []string{"security_officer"}, IsActive: true},
	}}
	audit := &memAuditRecorder{}
	ret := &stubRetrievalRunner{
		searchRes: entity.RetrieveResult{
			RequestID: reqID, PolicyDecision: "allow", Strategy: "bm25_graph_fallback",
			Hits: []entity.RetrieveHit{{
				ChunkID: uuid.NewString(), DocumentID: docID, DocumentName: "Policy.pdf",
				SourceID: srcID, VersionNum: 2, Text: "Limit is 5000 RUB", Score: 0.9,
			}},
			Graph: entity.GraphSubgraph{Nodes: []entity.GraphNode{}, Edges: []entity.GraphEdge{}},
		},
	}

	mux := http.NewServeMux()
	rest.RegisterRoutes(mux, rest.RouterDeps{
		Auth:       rest.NewAuthenticator(tokens, nil),
		RetrievalH: rest.NewRetrievalHandlers(ret, llm.NewExtractiveProvider(), &memDLPRepo{}, dlp.NewEngine("salt"), audit),
		DocsH:      rest.NewDocsHandlers([]byte("openapi: 3.1.0\npaths:\n  /v1/retrieve: {}\n")),
		MonH:       rest.NewMonitoringHandlers(&stubMonRepo{}, monitoring.NewEventStreamHub(8)),
	})

	rr := doAuthJSON(t, mux, http.MethodPost, "/v1/answer", "reader", map[string]any{"query": "лимиты", "top_k": 1})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"llm_model":"extractive"`) {
		t.Fatalf("POST /v1/answer = %d %s", rr.Code, rr.Body.String())
	}

	rrUnknown := doAuthJSON(t, mux, http.MethodPost, "/v1/answer", "reader", map[string]any{"query": "x", "unknown": true})
	if rrUnknown.Code != http.StatusBadRequest || !strings.Contains(rrUnknown.Body.String(), "invalid_json") {
		t.Fatalf("unknown field = %d %s", rrUnknown.Code, rrUnknown.Body.String())
	}

	ret.searchErr = retrieval.ErrAdminContentIsolation
	rrAdm := doAuthJSON(t, mux, http.MethodPost, "/v1/retrieve", "admin", map[string]any{"query": "x"})
	if rrAdm.Code != http.StatusForbidden || !strings.Contains(rrAdm.Body.String(), "admin_content_isolation") {
		t.Fatalf("admin isolation = %d %s", rrAdm.Code, rrAdm.Body.String())
	}

	rrSpec := doAuthJSON(t, mux, http.MethodGet, "/openapi.yaml", "", nil)
	if rrSpec.Code != http.StatusOK || !strings.Contains(rrSpec.Body.String(), "3.1.0") {
		t.Fatalf("GET /openapi.yaml = %d", rrSpec.Code)
	}
	rrDocs := doAuthJSON(t, mux, http.MethodGet, "/docs", "", nil)
	if rrDocs.Code != http.StatusOK || !strings.Contains(rrDocs.Body.String(), "/openapi.yaml") {
		t.Fatalf("GET /docs = %d", rrDocs.Code)
	}
	rrCopilot := doAuthJSON(t, mux, http.MethodPost, "/v1/copilot/security-summary", "sec", map[string]any{})
	if rrCopilot.Code != http.StatusNotFound {
		t.Fatalf("Stage 4 copilot = %d, want 404", rrCopilot.Code)
	}
	rrDash := doAuthJSON(t, mux, http.MethodGet, "/v1/monitoring/dashboard?hours=24", "sec", nil)
	if rrDash.Code != http.StatusOK || !strings.Contains(rrDash.Body.String(), `"total_requests":5`) {
		t.Fatalf("GET dashboard = %d %s", rrDash.Code, rrDash.Body.String())
	}
}

func TestStage3SourcesDocumentsAndUploadHandlers(t *testing.T) {
	adminID := uuid.NewString()
	ownerID := uuid.NewString()
	readerID := uuid.NewString()
	srcID := uuid.NewString()
	docID := uuid.NewString()

	tokens := &memTokenSvc{actors: map[string]entity.ActingUser{
		"admin":  {UserID: adminID, Roles: []string{"platform_admin"}, IsActive: true},
		"owner":  {UserID: ownerID, Roles: []string{"knowledge_owner"}, IsActive: true},
		"reader": {UserID: readerID, Roles: []string{"reader"}, IsActive: true},
	}}
	srcRepo := &stubSourceRepo{sources: map[string]entity.Source{
		srcID: {ID: srcID, Name: "Upload", Type: entity.SourceUpload, ConfigEncrypted: []byte(`enc:{"token":"abc"}`)},
	}}
	docRepo := &memDocRepo{docs: map[string]entity.Document{
		docID: {ID: docID, SourceID: srcID, OwnerID: ownerID, Title: "Doc", CurrentVersion: 1},
	}}
	aclRepo := &memACLRepo{rules: []entity.ACLRule{
		{SubjectType: "user", SubjectID: readerID, ResourceType: "source", ResourceID: srcID, Actions: []string{"read", "search"}, Effect: "allow"},
	}}
	policy := rbac.NewEngine(srcRepo, docRepo, aclRepo)
	reg := connectors.NewRegistry(connectors.NewDemoSeedConnector("demo_data"))
	sched := &stubSyncSched{}

	mux := http.NewServeMux()
	rest.RegisterRoutes(mux, rest.RouterDeps{
		Auth:    rest.NewAuthenticator(tokens, nil),
		SourceH: rest.NewSourceHandlers(srcRepo, policy, reg, &stubCipher{}, sched, 30),
		DocH: rest.NewDocumentHandlers(docRepo, srcRepo, policy, &memDLPRepo{}, dlp.NewEngine("salt"), &memAuditRecorder{}, nil, &stubDocIngester{
			doc: entity.Document{ID: uuid.NewString(), IndexStatus: "indexed"},
		}, 30, nil),
	})

	rrPatch := doAuthJSON(t, mux, http.MethodPatch, "/v1/admin/sources/"+srcID, "admin", map[string]any{"name": "Renamed"})
	if rrPatch.Code != http.StatusOK || string(srcRepo.sources[srcID].ConfigEncrypted) == "" {
		t.Fatalf("PATCH source = %d %s", rrPatch.Code, rrPatch.Body.String())
	}

	sched.err = errors.New("postgres.TryStartSyncJob: sync already running")
	rrSync := doAuthJSON(t, mux, http.MethodPost, "/v1/admin/sources/"+srcID+"/sync", "admin", nil)
	if rrSync.Code != http.StatusConflict {
		t.Fatalf("sync conflict = %d, want 409", rrSync.Code)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("source_id", srcID)
	fw, _ := mw.CreateFormFile("file", "bad.exe")
	_, _ = fw.Write([]byte("MZ"))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/v1/documents/upload", &body)
	req.Header.Set("Authorization", "Bearer owner")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rrUp := httptest.NewRecorder()
	mux.ServeHTTP(rrUp, req)
	if rrUp.Code != http.StatusBadRequest {
		t.Fatalf("upload .exe = %d, want 400", rrUp.Code)
	}

	body.Reset()
	mw = multipart.NewWriter(&body)
	_ = mw.WriteField("source_id", srcID)
	fw2, _ := mw.CreateFormFile("file", "ok.md")
	_, _ = fw2.Write([]byte("# Hello"))
	_ = mw.Close()
	req2 := httptest.NewRequest(http.MethodPost, "/v1/documents/upload", &body)
	req2.Header.Set("Authorization", "Bearer owner")
	req2.Header.Set("Content-Type", mw.FormDataContentType())
	rrOk := httptest.NewRecorder()
	mux.ServeHTTP(rrOk, req2)
	if rrOk.Code != http.StatusCreated {
		t.Fatalf("upload .md = %d %s", rrOk.Code, rrOk.Body.String())
	}
}
