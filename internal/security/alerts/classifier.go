package alerts

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/logger"
)

const defaultBruteforceWindow = 5 * time.Minute

// Service classifies Traffic-Light security events, runs ingestion DLP safety scans, and manages flag requests.
type Service struct {
	alerts    ports.AlertRepository
	docs      ports.DocumentRepository
	audit     ports.AuditRecorder
	dlpRepo   ports.DLPRepository
	dlpEngine ports.DLPEngine
	log       *slog.Logger
}

// NewService constructs a Traffic-Light alerts service.
func NewService(
	alerts ports.AlertRepository,
	docs ports.DocumentRepository,
	audit ports.AuditRecorder,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	log *slog.Logger,
) *Service {
	return &Service{
		alerts:    alerts,
		docs:      docs,
		audit:     audit,
		dlpRepo:   dlpRepo,
		dlpEngine: dlpEngine,
		log:       log,
	}
}

// ClassifyDLPAlerts builds deduplicatable orange/red alerts for unflagged DLP hits without ever storing raw secret values.
func (s *Service) ClassifyDLPAlerts(doc entity.Document, stage, requestID string, res entity.DLPResult) []entity.SecurityAlert {
	if !res.HasUnflagged || len(res.Matches) == 0 {
		return nil
	}
	type bucketKey struct {
		flagCode string
		severity string
	}
	type bucketVal struct {
		count     int
		ruleNames []string
	}
	grouped := make(map[bucketKey]*bucketVal)
	var keys []bucketKey

	for _, m := range res.Matches {
		if m.WasDocFlagged {
			continue
		}
		sev := normalizeAlertSeverity(m.Severity, m.FlagCode)
		k := bucketKey{flagCode: m.FlagCode, severity: sev}
		b, exists := grouped[k]
		if !exists {
			b = &bucketVal{}
			grouped[k] = b
			keys = append(keys, k)
		}
		b.count++
		if m.RuleName != "" && !slices.Contains(b.ruleNames, m.RuleName) {
			b.ruleNames = append(b.ruleNames, m.RuleName)
		}
	}

	alerts := make([]entity.SecurityAlert, 0, len(keys))
	for _, k := range keys {
		b := grouped[k]
		cat := "unflagged_pii"
		if k.severity == "red" {
			cat = "unflagged_secret"
		}
		alerts = append(alerts, entity.SecurityAlert{
			Severity:   k.severity,
			Category:   cat,
			FlagCode:   k.flagCode,
			DocumentID: doc.ID,
			RequestID:  requestID,
			Summary:    fmt.Sprintf("Unflagged %s detected (%d matches) in %s during %s", k.flagCode, b.count, safeDocTitle(doc), stage),
			Details: map[string]any{
				"flag_code":     k.flagCode,
				"matches_count": b.count,
				"rule_names":    b.ruleNames,
				"stage":         stage,
			},
			Status: "open",
		})
	}
	return alerts
}

// ScanIngestedDocument implements ingestion.SafetyNetScanFunc to raise alerts on unflagged secrets/PII after indexing.
func (s *Service) ScanIngestedDocument(ctx context.Context, doc entity.Document, rawContent string) {
	if s.dlpRepo == nil || s.dlpEngine == nil || rawContent == "" {
		return
	}
	rules, err := s.dlpRepo.ListEnabled(ctx)
	if err != nil {
		logger.FromContext(ctx, s.log).WarnContext(ctx, "alerts.ScanIngestedDocument list rules failed", slog.Any("error", err))
		return
	}
	ingestionRules := filterIngestionRules(rules)
	if len(ingestionRules) == 0 {
		return
	}
	res, err := s.dlpEngine.Sanitize(ctx, rawContent, doc.ID, doc.SensitivityFlags, ingestionRules)
	if err != nil {
		logger.FromContext(ctx, s.log).WarnContext(ctx, "alerts.ScanIngestedDocument sanitize failed", slog.String("doc_id", doc.ID), slog.Any("error", err))
		return
	}
	if s.audit != nil && len(res.Matches) > 0 {
		events := BuildDLPEvents("", doc.ID, "ingestion_scan", "chunk_text", res.Matches)
		if err := s.audit.RecordDLPEvents(ctx, events); err != nil {
			logger.FromContext(ctx, s.log).WarnContext(ctx, "alerts.ScanIngestedDocument record dlp events failed", slog.Any("error", err))
		}
	}
	if s.audit == nil {
		return
	}
	for _, al := range s.ClassifyDLPAlerts(doc, "ingestion_scan", "", res) {
		if err := s.audit.CreateOrDeduplicateAlert(ctx, al); err != nil {
			logger.FromContext(ctx, s.log).WarnContext(ctx, "alerts.ScanIngestedDocument create alert failed", slog.Any("error", err))
		}
	}
}

// RecordAccessDenial classifies RBAC denials into admin_content_probe (orange), access_denied (orange), or bruteforce_denied (red).
func (s *Service) RecordAccessDenial(ctx context.Context, actor entity.ActingUser, docID, requestID, reason string, adminIsolated bool) (entity.SecurityAlert, error) {
	al := entity.SecurityAlert{
		Severity:   "orange",
		Category:   "access_denied",
		DocumentID: docID,
		UserID:     actor.UserID,
		AgentID:    actor.AgentID,
		RequestID:  requestID,
		Status:     "open",
		Details: map[string]any{
			"deny_reason": reason,
			"roles":       actor.Roles,
		},
	}
	if adminIsolated {
		al.Category = "admin_content_probe"
		al.Summary = fmt.Sprintf("Privileged role attempted content access (%s)", reason)
	} else {
		recent := 0
		if s.alerts != nil && actor.UserID != "" {
			cnt, err := s.alerts.CountRecentDenials(ctx, actor.UserID, docID, time.Now().UTC().Add(-defaultBruteforceWindow))
			if err != nil {
				return entity.SecurityAlert{}, fmt.Errorf("alerts.RecordAccessDenial count: %w", err)
			}
			recent = cnt
		}
		if recent >= 3 {
			al.Severity = "red"
			al.Category = "bruteforce_denied"
			al.Details["recent_denials"] = recent
			al.Summary = fmt.Sprintf("Repeated denied access attempts (%d within 5m)", recent)
		} else {
			al.Summary = fmt.Sprintf("Access denied (%s)", reason)
		}
	}
	if s.audit != nil {
		if err := s.audit.CreateOrDeduplicateAlert(ctx, al); err != nil {
			return entity.SecurityAlert{}, fmt.Errorf("alerts.RecordAccessDenial persist: %w", err)
		}
	}
	return al, nil
}

// RecordPromptInjection raises a red alert when PromptGuard detects an injection/exfiltration attempt.
func (s *Service) RecordPromptInjection(ctx context.Context, actor entity.ActingUser, requestID string, matches []entity.InjectionMatch) error {
	if len(matches) == 0 || s.audit == nil {
		return nil
	}
	names := make([]string, 0, len(matches))
	cats := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m.RuleName)
		if !slices.Contains(cats, m.Category) {
			cats = append(cats, m.Category)
		}
	}
	al := entity.SecurityAlert{
		Severity:  "red",
		Category:  "injection_probe",
		UserID:    actor.UserID,
		AgentID:   actor.AgentID,
		RequestID: requestID,
		Summary:   fmt.Sprintf("Prompt injection probe detected (%s)", strings.Join(cats, ", ")),
		Details: map[string]any{
			"rules":      names,
			"categories": cats,
		},
		Status: "open",
	}
	if err := s.audit.CreateOrDeduplicateAlert(ctx, al); err != nil {
		return fmt.Errorf("alerts.RecordPromptInjection: %w", err)
	}
	return nil
}

// RecordFlagWeakening raises an orange alert when an owner removes a sensitivity flag or disables/weakens a DLP rule.
func (s *Service) RecordFlagWeakening(ctx context.Context, actorUserID, docID, flagCode, reason string) error {
	if s.audit == nil {
		return nil
	}
	al := entity.SecurityAlert{
		Severity:   "orange",
		Category:   "flag_weakened",
		FlagCode:   flagCode,
		DocumentID: docID,
		UserID:     actorUserID,
		Summary:    fmt.Sprintf("Sensitivity protection weakened (%s)", reason),
		Details: map[string]any{
			"flag_code": flagCode,
			"reason":    reason,
		},
		Status: "open",
	}
	if err := s.audit.CreateOrDeduplicateAlert(ctx, al); err != nil {
		return fmt.Errorf("alerts.RecordFlagWeakening: %w", err)
	}
	return nil
}

// RequestFlag creates a flag_request assigned to the document's owner.
func (s *Service) RequestFlag(ctx context.Context, officerID, docID, requestedFlag, reason, alertID string) (entity.FlagRequest, error) {
	doc, err := s.docs.GetByID(ctx, docID)
	if err != nil {
		return entity.FlagRequest{}, fmt.Errorf("alerts.RequestFlag load doc: %w", err)
	}
	req := entity.FlagRequest{
		DocumentID:    docID,
		RequestedFlag: strings.TrimSpace(requestedFlag),
		Reason:        strings.TrimSpace(reason),
		AlertID:       strings.TrimSpace(alertID),
		RequestedBy:   officerID,
		AssignedTo:    doc.OwnerID,
		Status:        "pending",
	}
	created, err := s.alerts.CreateFlagRequest(ctx, req)
	if err != nil {
		return entity.FlagRequest{}, fmt.Errorf("alerts.RequestFlag create: %w", err)
	}
	return created, nil
}

// ResolveFlagRequest resolves a pending flag_request (applied | rejected).
func (s *Service) ResolveFlagRequest(ctx context.Context, actor entity.ActingUser, reqID, status, comment string) error {
	if status != "applied" && status != "rejected" {
		return fmt.Errorf("alerts.ResolveFlagRequest: invalid status %q", status)
	}
	if err := s.alerts.ResolveFlagRequest(ctx, reqID, status, actor.UserID, comment); err != nil {
		return fmt.Errorf("alerts.ResolveFlagRequest: %w", err)
	}
	return nil
}

// BuildDLPEvents aggregates non-sensitive DLPMatch counts into DLPEvent records.
func BuildDLPEvents(requestID, docID, stage, location string, matches []entity.DLPMatch) []entity.DLPEvent {
	type key struct {
		ruleID, ruleName, flagCode string
		action                     entity.DLPAction
		flagged                    bool
	}
	counts := make(map[key]int)
	var order []key
	for _, m := range matches {
		k := key{m.RuleID, m.RuleName, m.FlagCode, m.ActionApplied, m.WasDocFlagged}
		if _, ok := counts[k]; !ok {
			order = append(order, k)
		}
		counts[k]++
	}
	events := make([]entity.DLPEvent, 0, len(order))
	for _, k := range order {
		events = append(events, entity.DLPEvent{
			RequestID:     requestID,
			DocumentID:    docID,
			RuleID:        k.ruleID,
			RuleName:      k.ruleName,
			FlagCode:      k.flagCode,
			Stage:         stage,
			ActionApplied: string(k.action),
			Location:      location,
			MatchesCount:  counts[k],
			WasDocFlagged: k.flagged,
		})
	}
	return events
}

func filterIngestionRules(rules []entity.DLPRule) []entity.DLPRule {
	out := make([]entity.DLPRule, 0, len(rules))
	for _, r := range rules {
		if r.IsEnabled && (r.Scope == entity.DLPScopeIngestion || r.Scope == entity.DLPScopeBoth) {
			out = append(out, r)
		}
	}
	return out
}

func normalizeAlertSeverity(sev, flagCode string) string {
	if sev == "red" || strings.HasPrefix(flagCode, "FIN_") || strings.HasPrefix(flagCode, "SECRETS_") || flagCode == "URL_TOKEN" {
		return "red"
	}
	return "orange"
}

func safeDocTitle(doc entity.Document) string {
	if doc.Title != "" {
		return doc.Title
	}
	return doc.ID
}
