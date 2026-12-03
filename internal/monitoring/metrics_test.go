package monitoring

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsPrometheusOutput(t *testing.T) {
	m := NewMetrics()
	m.HTTPRequestsTotal.Add(4)
	m.RetrieveTotal.Add(2)
	m.DLPMatchesTotal.Add(7)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"raghub_http_requests_total 4",
		"raghub_retrieve_total 2",
		"raghub_dlp_matches_total 7",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in metrics output:\n%s", want, body)
		}
	}
}
