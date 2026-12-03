package monitoring

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// Metrics holds lightweight, CGO-free Prometheus counters for RAG Hub.
type Metrics struct {
	HTTPRequestsTotal   atomic.Uint64
	RetrieveTotal       atomic.Uint64
	RetrieveDeniedTotal atomic.Uint64
	DLPMatchesTotal     atomic.Uint64
	SecurityAlertsTotal atomic.Uint64
	IngestDocsTotal     atomic.Uint64
}

// NewMetrics creates an initialized Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{}
}

// Handler serves Prometheus text exposition format on /metrics.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprintf(w,
			"# HELP raghub_http_requests_total Total HTTP requests handled\n"+
				"# TYPE raghub_http_requests_total counter\n"+
				"raghub_http_requests_total %d\n"+
				"# HELP raghub_retrieve_total Total retrieval queries processed\n"+
				"# TYPE raghub_retrieve_total counter\n"+
				"raghub_retrieve_total %d\n"+
				"# HELP raghub_retrieve_denied_total Total retrieval queries denied by RBAC\n"+
				"# TYPE raghub_retrieve_denied_total counter\n"+
				"raghub_retrieve_denied_total %d\n"+
				"# HELP raghub_dlp_matches_total Total DLP redaction matches applied\n"+
				"# TYPE raghub_dlp_matches_total counter\n"+
				"raghub_dlp_matches_total %d\n"+
				"# HELP raghub_security_alerts_total Total security alerts raised\n"+
				"# TYPE raghub_security_alerts_total counter\n"+
				"raghub_security_alerts_total %d\n"+
				"# HELP raghub_ingest_documents_total Total documents ingested\n"+
				"# TYPE raghub_ingest_documents_total counter\n"+
				"raghub_ingest_documents_total %d\n",
			m.HTTPRequestsTotal.Load(),
			m.RetrieveTotal.Load(),
			m.RetrieveDeniedTotal.Load(),
			m.DLPMatchesTotal.Load(),
			m.SecurityAlertsTotal.Load(),
			m.IngestDocsTotal.Load(),
		)
	})
}
