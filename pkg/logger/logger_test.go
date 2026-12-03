package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLoggerRedactsSensitiveKeysAndValues(t *testing.T) {
	var buf bytes.Buffer
	log := New("debug", &buf)

	ctx := WithTraceID(context.Background(), "11111111-2222-4333-8444-555555555555")
	FromContext(ctx, log).InfoContext(ctx, "auth attempt with Bearer super_secret_tok_123",
		"x-api-key", "rh_raw_secret_key",
		"payload", "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
		"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456",
	)

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse JSON log: %v", err)
	}
	if parsed["trace_id"] != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("expected trace_id in log, got %v", parsed["trace_id"])
	}
	if parsed["x-api-key"] != "[REDACTED]" {
		t.Fatalf("expected [REDACTED] for x-api-key, got %v", parsed["x-api-key"])
	}
	raw := buf.String()
	for _, leaked := range []string{"super_secret_tok_123", "rh_raw_secret_key", "sk-proj-abcdef", "eyJhbGci"} {
		if bytes.Contains([]byte(raw), []byte(leaked)) {
			t.Fatalf("secret %q leaked into log: %s", leaked, raw)
		}
	}
}

func TestParseLevelsAndMiddleware(t *testing.T) {
	for _, lvl := range []string{"debug", "warn", "error", "info", "unknown"} {
		var buf bytes.Buffer
		log := New(lvl, &buf)
		log.Error("msg")
		if buf.Len() == 0 {
			t.Fatalf("expected error log to be written for level %q", lvl)
		}
	}

	var gotTrace string
	h := TraceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTrace = TraceIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if gotTrace == "" || rec.Header().Get("X-Trace-ID") != gotTrace {
		t.Fatalf("expected generated X-Trace-ID, got ctx=%q header=%q", gotTrace, rec.Header().Get("X-Trace-ID"))
	}

	req2 := httptest.NewRequest(http.MethodGet, "/health", nil)
	req2.Header.Set("X-Trace-ID", "custom-trace-id")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Header().Get("X-Trace-ID") != "custom-trace-id" {
		t.Fatalf("expected preserved trace id, got %q", rec2.Header().Get("X-Trace-ID"))
	}
}
