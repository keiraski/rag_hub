package alerts_test

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/alerts"
	"rag-hub/internal/security/dlp"
	"rag-hub/pkg/logger"
)

type stubAlertRepo struct {
	recentDenials int
	flagReqs      []entity.FlagRequest
	resolvedID    string
	resolvedStat  string
}

func (s *stubAlertRepo) ListAlerts(context.Context, string, string, int) ([]entity.SecurityAlert, error) {
	return nil, nil
}
func (s *stubAlertRepo) UpdateAlertStatus(context.Context, string, string, string) error { return nil }
func (s *stubAlertRepo) CountRecentDenials(context.Context, string, string, time.Time) (int, error) {
	return s.recentDenials, nil
}
func (s *stubAlertRepo) ListFlagRequests(context.Context, string) ([]entity.FlagRequest, error) {
	return s.flagReqs, nil
}
func (s *stubAlertRepo) CreateFlagRequest(_ context.Context, req entity.FlagRequest) (entity.FlagRequest, error) {
	req.ID = "fr-1"
	s.flagReqs = append(s.flagReqs, req)
	return req, nil
}
func (s *stubAlertRepo) ResolveFlagRequest(_ context.Context, id, status, _, _ string) error {
	s.resolvedID = id
	s.resolvedStat = status
	return nil
}

type stubAuditRecorder struct {
	dlpEvents []entity.DLPEvent
	alerts    []entity.SecurityAlert
}

func (s *stubAuditRecorder) RecordRequest(context.Context, entity.AuditRecord) error { return nil }
func (s *stubAuditRecorder) RecordUsage(context.Context, []entity.DocUsageEvent) error {
	return nil
}
func (s *stubAuditRecorder) RecordDLPEvents(_ context.Context, events []entity.DLPEvent) error {
	s.dlpEvents = append(s.dlpEvents, events...)
	return nil
}
func (s *stubAuditRecorder) CreateOrDeduplicateAlert(_ context.Context, alert entity.SecurityAlert) error {
	s.alerts = append(s.alerts, alert)
	return nil
}
func (s *stubAuditRecorder) UpdateFeedback(context.Context, string, string, string) error { return nil }

type stubDLPRepo struct{ rules []entity.DLPRule }

func (s stubDLPRepo) ListEnabled(context.Context) ([]entity.DLPRule, error) { return s.rules, nil }
func (s stubDLPRepo) ListAll(context.Context) ([]entity.DLPRule, error)     { return s.rules, nil }
func (s stubDLPRepo) GetByID(context.Context, string) (entity.DLPRule, error) {
	return entity.DLPRule{}, nil
}
func (s stubDLPRepo) Create(context.Context, entity.DLPRule) (entity.DLPRule, error) {
	return entity.DLPRule{}, nil
}
func (s stubDLPRepo) Update(context.Context, entity.DLPRule) error { return nil }
func (s stubDLPRepo) Delete(context.Context, string) error         { return nil }

type stubDocRepo struct{ doc entity.Document }

func (s stubDocRepo) GetByID(context.Context, string) (entity.Document, error) { return s.doc, nil }
func (s stubDocRepo) GetByExternalID(context.Context, string, string) (entity.Document, error) {
	return entity.Document{}, nil
}
func (s stubDocRepo) GetVersion(context.Context, string, int) (entity.DocumentVersion, error) {
	return entity.DocumentVersion{}, nil
}
func (s stubDocRepo) ListVersions(context.Context, string) ([]entity.DocumentVersion, error) {
	return nil, nil
}
func (s stubDocRepo) ListMetadata(context.Context, bool) ([]entity.Document, error) { return nil, nil }
func (s stubDocRepo) SaveParsedVersionTx(context.Context, entity.Document, entity.DocumentVersion, entity.ParsedDocument) (entity.Document, error) {
	return entity.Document{}, nil
}
func (s stubDocRepo) UpdateFlags(context.Context, string, []string) error              { return nil }
func (s stubDocRepo) SoftDelete(context.Context, string, int) error                    { return nil }
func (s stubDocRepo) SoftDeleteMissing(context.Context, string, []string, int) (int, error) {
	return 0, nil
}
func (s stubDocRepo) Restore(context.Context, string) error                 { return nil }
func (s stubDocRepo) PurgeExpired(context.Context) (entity.PurgeResult, error) {
	return entity.PurgeResult{}, nil
}
func (s stubDocRepo) GetChunksByDocument(context.Context, string) ([]entity.Chunk, error) { return nil, nil }
func (s stubDocRepo) GetGraphByDocument(context.Context, string) (entity.GraphSubgraph, error) { return entity.GraphSubgraph{}, nil }
func (s stubDocRepo) ListEntities(context.Context, []string, string, int) ([]entity.GraphNode, error) { return nil, nil }

func TestScanIngestedDocument_TrafficLightAndZeroLeak(t *testing.T) {
	alertRepo := &stubAlertRepo{}
	audit := &stubAuditRecorder{}
	dlpRepo := stubDLPRepo{rules: []entity.DLPRule{
		{
			ID: "r-jwt", Name: "JWT", FlagCode: "SECRETS_JWT",
			PatternRE2: `\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b`,
			Scope:      entity.DLPScopeBoth, Action: entity.DLPActionLabel, LabelText: "[JWT_TOKEN]",
			IsGlobalSafetyNet: true, SeverityIfUnflagged: "red", IsEnabled: true, Priority: 10,
		},
		{
			ID: "r-snils", Name: "SNILS", FlagCode: "PII_SNILS",
			PatternRE2: `\b\d{3}-\d{3}-\d{3} \d{2}\b`,
			Scope:      entity.DLPScopeIngestion, Action: entity.DLPActionLabel, LabelText: "[SNILS]",
			IsGlobalSafetyNet: true, SeverityIfUnflagged: "orange", IsEnabled: true, Priority: 20,
		},
	}}
	svc := alerts.NewService(alertRepo, stubDocRepo{}, audit, dlpRepo, dlp.NewEngine("salt"), logger.New("error", io.Discard))

	secretJWT := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig123"
	doc := entity.Document{ID: "doc-1", Title: "secret-doc.md", SensitivityFlags: []string{"PII_SNILS"}}
	svc.ScanIngestedDocument(context.Background(), doc, "snils=112-233-445 95 jwt="+secretJWT)

	if len(audit.dlpEvents) != 2 {
		t.Fatalf("expected 2 dlp_events, got %+v", audit.dlpEvents)
	}
	if len(audit.alerts) != 1 {
		t.Fatalf("expected 1 unflagged alert (only SECRETS_JWT), got %+v", audit.alerts)
	}
	al := audit.alerts[0]
	if al.Severity != "red" || al.Category != "unflagged_secret" || al.FlagCode != "SECRETS_JWT" {
		t.Fatalf("unexpected alert classification: %+v", al)
	}
	if strings.Contains(al.Summary, "eyJhbGci") {
		t.Fatalf("raw secret leaked into alert summary: %s", al.Summary)
	}
}

func TestAccessDenialsInjectionAndFlagRequests(t *testing.T) {
	alertRepo := &stubAlertRepo{recentDenials: 1}
	audit := &stubAuditRecorder{}
	docs := stubDocRepo{doc: entity.Document{ID: "doc-1", OwnerID: "u-owner"}}
	svc := alerts.NewService(alertRepo, docs, audit, nil, nil, logger.New("error", io.Discard))

	actor := entity.ActingUser{UserID: "u-reader", Roles: []string{"reader"}, AgentID: "ag-1"}
	al1, err := svc.RecordAccessDenial(context.Background(), actor, "doc-1", "req-1", "rbac_explicit_or_default_deny", false)
	if err != nil || al1.Severity != "orange" || al1.Category != "access_denied" {
		t.Fatalf("expected orange access_denied, got %+v err=%v", al1, err)
	}

	alertRepo.recentDenials = 3
	al2, err := svc.RecordAccessDenial(context.Background(), actor, "doc-1", "req-2", "rbac_explicit_or_default_deny", false)
	if err != nil || al2.Severity != "red" || al2.Category != "bruteforce_denied" {
		t.Fatalf("expected red bruteforce_denied, got %+v err=%v", al2, err)
	}

	alAdmin, err := svc.RecordAccessDenial(context.Background(), entity.ActingUser{UserID: "u-adm", Roles: []string{"platform_admin"}}, "doc-1", "req-3", "admin_content_isolation", true)
	if err != nil || alAdmin.Severity != "orange" || alAdmin.Category != "admin_content_probe" {
		t.Fatalf("expected orange admin_content_probe, got %+v err=%v", alAdmin, err)
	}

	if err := svc.RecordPromptInjection(context.Background(), actor, "req-4", []entity.InjectionMatch{{RuleName: "unmask_secret_probe", Category: "dlp_exfiltration"}}); err != nil {
		t.Fatalf("RecordPromptInjection failed: %v", err)
	}
	if err := svc.RecordFlagWeakening(context.Background(), "u-owner", "doc-1", "FIN_CARD", "removed flag"); err != nil {
		t.Fatalf("RecordFlagWeakening failed: %v", err)
	}

	fr, err := svc.RequestFlag(context.Background(), "u-sec", "doc-1", "SECRETS_JWT", "detected unflagged JWT", "al-1")
	if err != nil || fr.AssignedTo != "u-owner" || fr.Status != "pending" {
		t.Fatalf("unexpected RequestFlag: %+v err=%v", fr, err)
	}
	if err := svc.ResolveFlagRequest(context.Background(), entity.ActingUser{UserID: "u-owner"}, fr.ID, "applied", "added flag"); err != nil {
		t.Fatalf("ResolveFlagRequest failed: %v", err)
	}
	if alertRepo.resolvedID != fr.ID || alertRepo.resolvedStat != "applied" {
		t.Fatalf("expected resolved fr-1 applied, got %s %s", alertRepo.resolvedID, alertRepo.resolvedStat)
	}
	if err := svc.ResolveFlagRequest(context.Background(), entity.ActingUser{UserID: "u-owner"}, fr.ID, "bogus", ""); err == nil {
		t.Fatal("expected error for invalid status")
	}
}
