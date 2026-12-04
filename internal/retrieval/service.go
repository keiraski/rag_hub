package retrieval

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/monitoring"
	"rag-hub/internal/security/alerts"
	"rag-hub/pkg/logger"
)

var _ ports.Retriever = (*Service)(nil)

// Service orchestrates RBAC pre-filtering, PromptGuard, retrieval, output DLP,
// synchronous audit persistence, Traffic-Light alerts, metrics, SSE events, and Denied Demand.
type Service struct {
	engine    *Engine
	policy    ports.PolicyEngine
	dlpRepo   ports.DLPRepository
	dlpEngine ports.DLPEngine
	audit     ports.AuditRecorder
	alertSvc  *alerts.Service
	hub       ports.EventStreamHub
	metrics   *monitoring.Metrics
	worker    *DeniedDemandWorker
	cfg       Config
	log       *slog.Logger
}

// NewService creates an actor-aware retrieval Service.
func NewService(
	engine *Engine,
	policy ports.PolicyEngine,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	audit ports.AuditRecorder,
	alertSvc *alerts.Service,
	hub ports.EventStreamHub,
	metrics *monitoring.Metrics,
	worker *DeniedDemandWorker,
	cfg Config,
	log *slog.Logger,
) *Service {
	return &Service{
		engine: engine, policy: policy, dlpRepo: dlpRepo, dlpEngine: dlpEngine,
		audit: audit, alertSvc: alertSvc, hub: hub, metrics: metrics, worker: worker,
		cfg: normalizeConfig(cfg), log: log,
	}
}

// Retrieve delegates directly to Engine to satisfy ports.Retriever.
func (s *Service) Retrieve(ctx context.Context, req entity.RetrieveRequest, allowedDocIDs []string) (entity.RetrieveResult, error) {
	if s.engine == nil {
		return entity.RetrieveResult{}, errors.New("retrieval.Service.Retrieve: engine is nil")
	}
	return s.engine.Retrieve(ctx, req, allowedDocIDs)
}

// ExploreGraph delegates directly to Engine to satisfy ports.Retriever.
func (s *Service) ExploreGraph(ctx context.Context, req entity.GraphExploreRequest, allowedDocIDs []string) (entity.GraphSubgraph, error) {
	if s.engine == nil {
		return emptySubgraph(), errors.New("retrieval.Service.ExploreGraph: engine is nil")
	}
	return s.engine.ExploreGraph(ctx, req, allowedDocIDs)
}

// Search executes the full Zero-Trust retrieval pipeline for an authenticated ActingUser.
func (s *Service) Search(
	ctx context.Context,
	actor entity.ActingUser,
	endpoint string,
	req entity.RetrieveRequest,
) (entity.RetrieveResult, error) {
	if s.engine == nil || s.policy == nil {
		return entity.RetrieveResult{}, errors.New("retrieval.Service.Search: engine or policy is nil")
	}
	start, requestID, traceID := time.Now(), uuid.NewString(), traceIDOrNew(ctx)
	endpoint = defaultEndpoint(endpoint, "/v1/retrieve")

	rbacStart := time.Now()
	dec, err := s.policy.ResolveAllowedDocuments(ctx, actor, req.SourceIDs, "search")
	rbacMS := elapsedMS(rbacStart)
	if err != nil {
		return entity.RetrieveResult{}, fmt.Errorf("retrieval.Service.Search policy: %w", err)
	}
	if dec.AdminIsolated {
		return entity.RetrieveResult{}, s.handleAdminIsolation(ctx, actor, endpoint, requestID, traceID, rbacMS, start)
	}
	if strings.TrimSpace(req.Query) == "" {
		return entity.RetrieveResult{}, ErrInvalidQuery
	}

	queryRedacted, queryDLPEvents, err := sanitizeQueryForAudit(ctx, s.dlpRepo, s.dlpEngine, requestID, req.Query)
	if err != nil {
		return entity.RetrieveResult{}, err
	}
	injMatches := s.dlpEngine.DetectInjection(req.Query)

	res := entity.RetrieveResult{
		Strategy:   "bm25_graph_fallback",
		IsNoAnswer: true,
		Hits:       []entity.RetrieveHit{},
		Graph:      emptySubgraph(),
		SpansMS:    map[string]int{},
	}
	if len(dec.AllowedDocIDs) > 0 {
		res, err = s.engine.Retrieve(ctx, req, dec.AllowedDocIDs)
		if err != nil {
			return entity.RetrieveResult{}, err
		}
	}
	return s.finalizeSearch(ctx, actor, endpoint, requestID, traceID, queryRedacted, req.Query, dec, res, queryDLPEvents, injMatches, rbacMS, start), nil
}

// ExploreGraphForActor enforces RBAC, admin isolation, and audit logging before graph exploration.
func (s *Service) ExploreGraphForActor(
	ctx context.Context,
	actor entity.ActingUser,
	endpoint string,
	req entity.GraphExploreRequest,
) (entity.GraphSubgraph, error) {
	if s.engine == nil || s.policy == nil {
		return emptySubgraph(), errors.New("retrieval.Service.ExploreGraphForActor: engine or policy is nil")
	}
	start, requestID, traceID := time.Now(), uuid.NewString(), traceIDOrNew(ctx)
	endpoint = defaultEndpoint(endpoint, "/v1/graph/explore")

	rbacStart := time.Now()
	dec, err := s.policy.ResolveAllowedDocuments(ctx, actor, nil, "search")
	rbacMS := elapsedMS(rbacStart)
	if err != nil {
		return emptySubgraph(), fmt.Errorf("retrieval.Service.ExploreGraphForActor policy: %w", err)
	}
	if dec.AdminIsolated {
		return emptySubgraph(), s.handleAdminIsolation(ctx, actor, endpoint, requestID, traceID, rbacMS, start)
	}

	graph, err := s.engine.ExploreGraph(ctx, req, dec.AllowedDocIDs)
	if err != nil {
		return emptySubgraph(), err
	}
	rec := entity.AuditRecord{
		ID: requestID, TraceID: traceID, AgentID: actor.AgentID, UserID: actor.UserID,
		DocumentID: req.DocumentID, ClientID: actor.ClientID, RoleSnapshot: nonNilRoles(actor.Roles),
		Endpoint: endpoint, PolicyDecision: dec.PolicyDecision, DenyReason: dec.DenyReason,
		IsNoAnswer: len(graph.Nodes) == 0, TotalDurationMS: elapsedMS(start),
		SpansMS: map[string]int{"rbac": rbacMS},
	}
	s.recordAuditRequest(ctx, rec)
	s.publishAuditEvent(rec)
	return graph, nil
}

func (s *Service) handleAdminIsolation(
	ctx context.Context,
	actor entity.ActingUser,
	endpoint, requestID, traceID string,
	rbacMS int,
	start time.Time,
) error {
	s.recordAuditRequest(ctx, entity.AuditRecord{
		ID: requestID, TraceID: traceID, AgentID: actor.AgentID, UserID: actor.UserID,
		ClientID: actor.ClientID, RoleSnapshot: nonNilRoles(actor.Roles), Endpoint: endpoint,
		PolicyDecision: "deny", DenyReason: "admin_content_isolation", IsNoAnswer: true,
		TotalDurationMS: elapsedMS(start), SpansMS: map[string]int{"rbac": rbacMS},
	})
	if s.alertSvc != nil {
		if _, err := s.alertSvc.RecordAccessDenial(ctx, actor, "", requestID, "admin_content_isolation", true); err != nil {
			logger.FromContext(ctx, s.log).WarnContext(ctx, "retrieval: record admin isolation alert failed", slog.Any("error", err))
		}
	}
	if s.metrics != nil {
		s.metrics.RetrieveTotal.Add(1)
		s.metrics.RetrieveDeniedTotal.Add(1)
		s.metrics.SecurityAlertsTotal.Add(1)
	}
	s.publishAlertEvent("admin_content_probe", "orange", requestID, actor.UserID)
	return ErrAdminContentIsolation
}

func (s *Service) finalizeSearch(
	ctx context.Context,
	actor entity.ActingUser,
	endpoint, requestID, traceID, queryRedacted, rawQuery string,
	dec entity.AccessDecision,
	res entity.RetrieveResult,
	queryDLPEvents []entity.DLPEvent,
	injMatches []entity.InjectionMatch,
	rbacMS int,
	start time.Time,
) entity.RetrieveResult {
	res.RequestID, res.PolicyDecision = requestID, dec.PolicyDecision
	if res.SpansMS == nil {
		res.SpansMS = map[string]int{}
	}
	res.SpansMS["rbac"] = rbacMS

	stampRequestID(requestID, res.UsageEvents, res.DLPEvents)
	allDLPEvents := append(queryDLPEvents, res.DLPEvents...)

	var topScorePtr *float32
	if len(dec.AllowedDocIDs) > 0 {
		ts := res.TopScore
		topScorePtr = &ts
	}
	rec := entity.AuditRecord{
		ID: requestID, TraceID: traceID, AgentID: actor.AgentID, UserID: actor.UserID,
		ClientID: actor.ClientID, RoleSnapshot: nonNilRoles(actor.Roles), Endpoint: endpoint,
		QueryTextRedacted: queryRedacted, PolicyDecision: dec.PolicyDecision, DenyReason: dec.DenyReason,
		RetrievalStrategy: res.Strategy, RerankApplied: res.RerankApplied,
		ChunksReturned: len(res.Hits), CitationsCount: countUniqueDocs(res.Hits),
		TopScore: topScorePtr, IsNoAnswer: res.IsNoAnswer,
		TotalDurationMS: elapsedMS(start), SpansMS: res.SpansMS,
	}

	s.persistAuditBundle(ctx, rec, res.UsageEvents, allDLPEvents)
	s.recordUnflaggedAlerts(ctx, requestID, res.Hits, res.DLPEvents)
	s.recordInjectionAlert(ctx, actor, requestID, injMatches)
	if len(dec.AllowedDocIDs) == 0 && len(dec.DeniedDocIDs) > 0 {
		s.recordEmptyACLDenial(ctx, actor, requestID, dec.DenyReason)
	}
	s.updateSearchMetrics(len(dec.AllowedDocIDs) == 0, allDLPEvents)
	if s.worker != nil && len(dec.DeniedDocIDs) > 0 {
		s.worker.Enqueue(deniedDemandJob{RequestID: requestID, Query: rawQuery, DeniedDocIDs: dec.DeniedDocIDs})
	}
	s.publishAuditEvent(rec)
	return res
}

func (s *Service) persistAuditBundle(ctx context.Context, rec entity.AuditRecord, usage []entity.DocUsageEvent, dlpEvents []entity.DLPEvent) {
	if s.audit == nil {
		return
	}
	s.recordAuditRequest(ctx, rec)
	if len(usage) > 0 {
		if err := s.audit.RecordUsage(ctx, usage); err != nil {
			logger.FromContext(ctx, s.log).WarnContext(ctx, "retrieval: RecordUsage failed", slog.Any("error", err))
		}
	}
	if len(dlpEvents) > 0 {
		if err := s.audit.RecordDLPEvents(ctx, dlpEvents); err != nil {
			logger.FromContext(ctx, s.log).WarnContext(ctx, "retrieval: RecordDLPEvents failed", slog.Any("error", err))
		}
	}
}

func (s *Service) recordEmptyACLDenial(ctx context.Context, actor entity.ActingUser, requestID, reason string) {
	if actor.UserID == "" || s.alertSvc == nil {
		return
	}
	al, err := s.alertSvc.RecordAccessDenial(ctx, actor, "", requestID, reason, false)
	if err != nil {
		logger.FromContext(ctx, s.log).WarnContext(ctx, "retrieval: record access denial failed", slog.Any("error", err))
		return
	}
	if s.metrics != nil {
		s.metrics.SecurityAlertsTotal.Add(1)
	}
	s.publishAlertEvent(al.Category, al.Severity, requestID, actor.UserID)
}

func (s *Service) updateSearchMetrics(denied bool, dlpEvents []entity.DLPEvent) {
	if s.metrics == nil {
		return
	}
	s.metrics.RetrieveTotal.Add(1)
	if denied {
		s.metrics.RetrieveDeniedTotal.Add(1)
	}
	total := 0
	for _, ev := range dlpEvents {
		total += ev.MatchesCount
	}
	s.metrics.DLPMatchesTotal.Add(uint64(total))
}

func (s *Service) recordAuditRequest(ctx context.Context, rec entity.AuditRecord) {
	if s.audit == nil {
		return
	}
	if err := s.audit.RecordRequest(ctx, rec); err != nil {
		logger.FromContext(ctx, s.log).WarnContext(ctx, "retrieval: RecordRequest failed", slog.String("request_id", rec.ID), slog.Any("error", err))
	}
}

func (s *Service) recordUnflaggedAlerts(ctx context.Context, requestID string, hits []entity.RetrieveHit, events []entity.DLPEvent) {
	for _, al := range buildUnflaggedAlerts(requestID, hits, events) {
		if s.audit != nil {
			if err := s.audit.CreateOrDeduplicateAlert(ctx, al); err != nil {
				logger.FromContext(ctx, s.log).WarnContext(ctx, "retrieval: create unflagged alert failed", slog.Any("error", err))
				continue
			}
		}
		if s.metrics != nil {
			s.metrics.SecurityAlertsTotal.Add(1)
		}
		s.publishAlertEvent(al.Category, al.Severity, requestID, "")
	}
}

func (s *Service) recordInjectionAlert(ctx context.Context, actor entity.ActingUser, requestID string, matches []entity.InjectionMatch) {
	if len(matches) == 0 || s.alertSvc == nil {
		return
	}
	if err := s.alertSvc.RecordPromptInjection(ctx, actor, requestID, matches); err != nil {
		logger.FromContext(ctx, s.log).WarnContext(ctx, "retrieval: RecordPromptInjection failed", slog.Any("error", err))
		return
	}
	if s.metrics != nil {
		s.metrics.SecurityAlertsTotal.Add(1)
	}
	s.publishAlertEvent("injection_probe", "red", requestID, actor.UserID)
}

func (s *Service) publishAuditEvent(rec entity.AuditRecord) {
	if s.hub == nil {
		return
	}
	s.hub.Publish("audit_request", map[string]any{
		"request_id": rec.ID, "trace_id": rec.TraceID, "endpoint": rec.Endpoint,
		"policy_decision": rec.PolicyDecision, "retrieval_strategy": rec.RetrievalStrategy,
		"chunks_returned": rec.ChunksReturned, "is_no_answer": rec.IsNoAnswer,
		"total_duration_ms": rec.TotalDurationMS,
	})
}

func (s *Service) publishAlertEvent(category, severity, requestID, userID string) {
	if s.hub == nil {
		return
	}
	s.hub.Publish("security_alert", map[string]any{
		"category": category, "severity": severity, "request_id": requestID, "user_id": userID,
	})
}

func stampRequestID(requestID string, usage []entity.DocUsageEvent, dlpEvents []entity.DLPEvent) {
	for i := range usage {
		usage[i].RequestID = requestID
	}
	for i := range dlpEvents {
		dlpEvents[i].RequestID = requestID
	}
}

func traceIDOrNew(ctx context.Context) string {
	if tid := logger.TraceIDFromContext(ctx); tid != "" {
		return tid
	}
	return uuid.NewString()
}

func defaultEndpoint(ep, fallback string) string {
	if strings.TrimSpace(ep) == "" {
		return fallback
	}
	return ep
}

func nonNilRoles(roles []string) []string {
	if roles == nil {
		return []string{}
	}
	return roles
}

func countUniqueDocs(hits []entity.RetrieveHit) int {
	var docs []string
	for _, h := range hits {
		if h.DocumentID != "" && !slices.Contains(docs, h.DocumentID) {
			docs = append(docs, h.DocumentID)
		}
	}
	return len(docs)
}
