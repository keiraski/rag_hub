package retrieval

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/dlp"
)

type stubDLPRepo struct {
	rules []entity.DLPRule
	err   error
}

func (s *stubDLPRepo) ListEnabled(context.Context) ([]entity.DLPRule, error) {
	return s.rules, s.err
}
func (s *stubDLPRepo) ListAll(context.Context) ([]entity.DLPRule, error) { return s.rules, s.err }
func (s *stubDLPRepo) GetByID(context.Context, string) (entity.DLPRule, error) {
	return entity.DLPRule{}, nil
}
func (s *stubDLPRepo) Create(context.Context, entity.DLPRule) (entity.DLPRule, error) {
	return entity.DLPRule{}, nil
}
func (s *stubDLPRepo) Update(context.Context, entity.DLPRule) error { return nil }
func (s *stubDLPRepo) Delete(context.Context, string) error         { return nil }

func sampleOutputAndIngestionRules() []entity.DLPRule {
	return []entity.DLPRule{
		{
			ID: "r-ing", Name: "Ingestion Only", FlagCode: "ING_ONLY",
			PatternRE2: `INGEST_SECRET`, Scope: entity.DLPScopeIngestion,
			Action: entity.DLPActionLabel, LabelText: "[ING]", IsGlobalSafetyNet: true, IsEnabled: true,
		},
		{
			ID: "r-email", Name: "Email", FlagCode: "PII_EMAIL",
			PatternRE2: `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`, Scope: entity.DLPScopeBoth,
			Action: entity.DLPActionLabel, LabelText: "***@***.***", IsGlobalSafetyNet: true,
			SeverityIfUnflagged: "orange", IsEnabled: true,
		},
		{
			ID: "r-url", Name: "URL Token", FlagCode: "URL_TOKEN",
			PatternRE2: `(?i)token=[^&\s]+`, Scope: entity.DLPScopeOutput,
			Action: entity.DLPActionLabel, LabelText: "[URL_SECRET]", IsGlobalSafetyNet: true,
			SeverityIfUnflagged: "red", IsEnabled: true,
		},
	}
}

func TestMaskRetrieveHits_ScopeFilteringAndAllFieldsMasked(t *testing.T) {
	ctx := context.Background()
	repo := &stubDLPRepo{rules: sampleOutputAndIngestionRules()}
	eng := dlp.NewEngine("test-salt")

	fused := []fusedHit{{
		candidateHit: candidateHit{
			ChunkID:          "c1",
			DocumentID:       "d1",
			DocumentTitle:    "Contacts alice@corp.ru",
			SourceURL:        "https://wiki.local/doc?token=secret123",
			SectionPath:      "Team alice@corp.ru / INGEST_SECRET",
			ContentText:      "Mail alice@corp.ru and INGEST_SECRET",
			SensitivityFlags: []string{"PII_EMAIL"},
		},
		Channels: []string{"bm25"},
		Score:    0.9,
	}}

	hits, events, err := maskRetrieveHits(ctx, repo, eng, "req-1", fused)
	if err != nil {
		t.Fatalf("maskRetrieveHits failed: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	h := hits[0]
	if strings.Contains(h.Text, "alice@corp.ru") || strings.Contains(h.DocumentName, "alice@corp.ru") || strings.Contains(h.SectionPath, "alice@corp.ru") {
		t.Fatalf("expected email masked across text/title/section, got %+v", h)
	}
	if !strings.Contains(h.Text, "INGEST_SECRET") {
		t.Fatalf("expected scope=ingestion rule NOT to run at retrieval output, got %q", h.Text)
	}
	if strings.Contains(h.SourceURL, "secret123") {
		t.Fatalf("expected URL token masked, got %q", h.SourceURL)
	}
	if !slices.Contains(h.MaskedFlags, "PII_EMAIL") || !slices.Contains(h.MaskedFlags, "URL_TOKEN") {
		t.Fatalf("expected MaskedFlags to include PII_EMAIL and URL_TOKEN, got %v", h.MaskedFlags)
	}
	if len(events) < 3 {
		t.Fatalf("expected chunk_text, metadata, and citation DLPEvents, got %+v", events)
	}

	alerts := buildUnflaggedAlerts("req-1", hits, events)
	if len(alerts) != 1 || alerts[0].FlagCode != "URL_TOKEN" || alerts[0].Severity != "red" || alerts[0].Category != "unflagged_secret" {
		t.Fatalf("expected 1 red unflagged_secret alert for URL_TOKEN (PII_EMAIL was flagged), got %+v", alerts)
	}
}

func TestDLPGuard_FailClosedAndQuerySanitize(t *testing.T) {
	ctx := context.Background()
	eng := dlp.NewEngine("test-salt")

	if _, _, err := maskRetrieveHits(ctx, nil, eng, "r1", nil); !errors.Is(err, ErrDLPUnavailable) {
		t.Fatalf("expected ErrDLPUnavailable when repo is nil, got %v", err)
	}
	errRepo := &stubDLPRepo{err: errors.New("db down")}
	if _, _, err := maskRetrieveHits(ctx, errRepo, eng, "r1", nil); err == nil {
		t.Fatal("expected error when DLPRepository.ListEnabled fails")
	}

	repo := &stubDLPRepo{rules: sampleOutputAndIngestionRules()}
	redacted, qEvents, err := sanitizeQueryForAudit(ctx, repo, eng, "req-2", "find bob@corp.ru")
	if err != nil {
		t.Fatalf("sanitizeQueryForAudit failed: %v", err)
	}
	if strings.Contains(redacted, "bob@corp.ru") || len(qEvents) != 1 || qEvents[0].Stage != "query_log" {
		t.Fatalf("unexpected query sanitization result: redacted=%q events=%+v", redacted, qEvents)
	}

	graph, err := sanitizeGraphNodes(ctx, repo, eng, entity.GraphSubgraph{
		Nodes: []entity.GraphNode{{ID: "n1", CanonicalName: "bob@corp.ru"}},
	})
	if err != nil || strings.Contains(graph.Nodes[0].CanonicalName, "bob@corp.ru") {
		t.Fatalf("expected graph node name sanitized, got %+v err=%v", graph, err)
	}
}
