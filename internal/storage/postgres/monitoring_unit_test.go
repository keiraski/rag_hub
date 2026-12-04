package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

// Compile-time checks for Stage 3 repository implementations and type alias alignment.
var (
	_ ports.MonitoringRepository = (*MonitoringRepo)(nil)
	_ ports.DocumentRepository   = (*DocumentRepo)(nil)
	_ ports.SourceRepository     = (*SourceRepo)(nil)
	_ entity.DeniedDemandItem    = DeniedDemandItem{}
)

type stubRowScanner struct {
	vals []any
	err  error
}

func (s stubRowScanner) Scan(dest ...any) error {
	if s.err != nil {
		return s.err
	}
	for i := range dest {
		if i >= len(s.vals) {
			break
		}
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(s.vals[i]))
	}
	return nil
}

func TestListEntitiesEmptyAllowedDocIDsShortCircuit(t *testing.T) {
	repo := NewDocumentRepo(nil)
	nodes, err := repo.ListEntities(context.Background(), nil, "billing", 10)
	if err != nil {
		t.Fatalf("expected nil error for empty allowedDocIDs, got %v", err)
	}
	if len(nodes) != 0 {
		t.Fatalf("expected 0 nodes, got %d", len(nodes))
	}
}

func TestScanAuditRecordHandlesSpansAndNilSlices(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	score := float32(0.87)
	var nilRoles []string
	rec, err := scanAuditRecord(stubRowScanner{
		vals: []any{
			"req-1", "trace-1", "ag-1", "u-1",
			"", "cli-1", nilRoles, "POST /v1/retrieve",
			"query", "allow", "",
			"", "tri_hybrid", true,
			3, 2, &score, false, "extractive",
			10, 20, 42, []byte(`{"bm25":5,"vector":12}`),
			"helpful", "good", now,
		},
	})
	if err != nil {
		t.Fatalf("scanAuditRecord failed: %v", err)
	}
	if rec.ID != "req-1" || rec.SpansMS["bm25"] != 5 || rec.SpansMS["vector"] != 12 {
		t.Fatalf("unexpected scanned audit record: %+v", rec)
	}
	if rec.RoleSnapshot == nil || len(rec.RoleSnapshot) != 0 {
		t.Fatalf("expected non-nil empty RoleSnapshot, got %#v", rec.RoleSnapshot)
	}

	// Empty spans JSON initializes non-nil map; scanner error propagates.
	recEmptySpans, err := scanAuditRecord(stubRowScanner{
		vals: []any{
			"req-2", "trace-2", "", "",
			"", "", []string{"reader"}, "POST /mcp",
			"", "deny", "",
			"rbac", "", false,
			0, 0, (*float32)(nil), true, "",
			0, 0, 1, []byte(nil),
			"", "", now,
		},
	})
	if err != nil {
		t.Fatalf("scanAuditRecord empty spans failed: %v", err)
	}
	if recEmptySpans.SpansMS == nil {
		t.Fatal("expected non-nil SpansMS map")
	}

	wantErr := errors.New("scan failed")
	if _, err := scanAuditRecord(stubRowScanner{err: wantErr}); !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
}

func TestNewMonitoringRepoDefaultAuditAndHelpers(t *testing.T) {
	m := NewMonitoringRepo(nil, nil)
	if m == nil || m.audit == nil {
		t.Fatal("expected NewMonitoringRepo to initialize default AuditRepo")
	}
	if got := nonNilIntMap(nil); got == nil || len(got) != 0 {
		t.Fatalf("expected empty non-nil int map, got %#v", got)
	}
	if got := nonNilSlice(nil); got == nil || len(got) != 0 {
		t.Fatalf("expected empty non-nil string slice, got %#v", got)
	}
	if got := nullableUUID("not-a-uuid"); got != nil {
		t.Fatalf("expected nil for invalid uuid, got %v", *got)
	}
	if got := nullableUUID("550e8400-e29b-41d4-a716-446655440000"); got == nil {
		t.Fatal("expected non-nil pointer for valid uuid")
	}
	if got := nullableText(""); got != nil {
		t.Fatalf("expected nil for empty text, got %v", *got)
	}
}
