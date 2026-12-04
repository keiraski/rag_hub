package retrieval

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/security/alerts"
)

func filterOutputRules(rules []entity.DLPRule) []entity.DLPRule {
	out := make([]entity.DLPRule, 0, len(rules))
	for _, r := range rules {
		if !r.IsEnabled {
			continue
		}
		if r.Scope == entity.DLPScopeOutput || r.Scope == entity.DLPScopeBoth {
			out = append(out, r)
		}
	}
	return out
}

func loadOutputRules(ctx context.Context, dlpRepo ports.DLPRepository, dlpEngine ports.DLPEngine) ([]entity.DLPRule, error) {
	if dlpRepo == nil || dlpEngine == nil {
		return nil, ErrDLPUnavailable
	}
	rules, err := dlpRepo.ListEnabled(ctx)
	if err != nil {
		return nil, fmt.Errorf("retrieval.dlp list enabled rules: %w", err)
	}
	return filterOutputRules(rules), nil
}

func maskRetrieveHits(
	ctx context.Context,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	requestID string,
	fused []fusedHit,
) ([]entity.RetrieveHit, []entity.DLPEvent, error) {
	outputRules, err := loadOutputRules(ctx, dlpRepo, dlpEngine)
	if err != nil {
		return nil, nil, err
	}
	hits := make([]entity.RetrieveHit, 0, len(fused))
	var events []entity.DLPEvent

	for _, f := range fused {
		maskedHit, hitEvents, err := maskSingleHit(ctx, dlpEngine, requestID, f, outputRules)
		if err != nil {
			return nil, nil, err
		}
		hits = append(hits, maskedHit)
		events = append(events, hitEvents...)
	}
	return hits, events, nil
}

func maskSingleHit(
	ctx context.Context,
	dlpEngine ports.DLPEngine,
	requestID string,
	f fusedHit,
	outputRules []entity.DLPRule,
) (entity.RetrieveHit, []entity.DLPEvent, error) {
	textRes, err := dlpEngine.Sanitize(ctx, f.ContentText, f.DocumentID, f.SensitivityFlags, outputRules)
	if err != nil {
		return entity.RetrieveHit{}, nil, fmt.Errorf("retrieval.dlp sanitize chunk: %w", err)
	}
	titleRes, err := dlpEngine.Sanitize(ctx, f.DocumentTitle, f.DocumentID, f.SensitivityFlags, outputRules)
	if err != nil {
		return entity.RetrieveHit{}, nil, fmt.Errorf("retrieval.dlp sanitize title: %w", err)
	}
	secRes, err := dlpEngine.Sanitize(ctx, f.SectionPath, f.DocumentID, f.SensitivityFlags, outputRules)
	if err != nil {
		return entity.RetrieveHit{}, nil, fmt.Errorf("retrieval.dlp sanitize section: %w", err)
	}

	sanitizedURL := f.SourceURL
	var urlMatches []entity.DLPMatch
	if f.SourceURL != "" {
		urlRes, err := dlpEngine.Sanitize(ctx, f.SourceURL, f.DocumentID, f.SensitivityFlags, outputRules)
		if err != nil {
			return entity.RetrieveHit{}, nil, fmt.Errorf("retrieval.dlp sanitize url: %w", err)
		}
		sanitizedURL = urlRes.SanitizedText
		urlMatches = urlRes.Matches
	}

	metaMatches := append([]entity.DLPMatch(nil), titleRes.Matches...)
	metaMatches = append(metaMatches, secRes.Matches...)

	var events []entity.DLPEvent
	if len(textRes.Matches) > 0 {
		events = append(events, alerts.BuildDLPEvents(requestID, f.DocumentID, "retrieval_output", "chunk_text", textRes.Matches)...)
	}
	if len(metaMatches) > 0 {
		events = append(events, alerts.BuildDLPEvents(requestID, f.DocumentID, "retrieval_output", "metadata", metaMatches)...)
	}
	if len(urlMatches) > 0 {
		events = append(events, alerts.BuildDLPEvents(requestID, f.DocumentID, "retrieval_output", "citation", urlMatches)...)
	}

	flags := collectUniqueMatchFlags(textRes.Matches, metaMatches, urlMatches)
	hit := entity.RetrieveHit{
		ChunkID:      f.ChunkID,
		DocumentID:   f.DocumentID,
		DocumentName: titleRes.SanitizedText,
		SourceID:     f.SourceID,
		SourceURL:    sanitizedURL,
		VersionNum:   f.VersionNum,
		PageNumber:   f.PageNumber,
		SectionPath:  secRes.SanitizedText,
		Text:         textRes.SanitizedText,
		Score:        f.Score,
		Channels:     slices.Clone(f.Channels),
		MaskedFlags:  flags,
	}
	return hit, events, nil
}

func sanitizeGraphNodes(
	ctx context.Context,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	graph entity.GraphSubgraph,
) (entity.GraphSubgraph, error) {
	if len(graph.Nodes) == 0 {
		return graph, nil
	}
	outputRules, err := loadOutputRules(ctx, dlpRepo, dlpEngine)
	if err != nil {
		return entity.GraphSubgraph{}, err
	}
	outNodes := make([]entity.GraphNode, len(graph.Nodes))
	for i, n := range graph.Nodes {
		res, err := dlpEngine.SanitizeQuery(ctx, n.CanonicalName, outputRules)
		if err != nil {
			return entity.GraphSubgraph{}, fmt.Errorf("retrieval.dlp sanitize graph node: %w", err)
		}
		n.CanonicalName = res.SanitizedText
		outNodes[i] = n
	}
	return entity.GraphSubgraph{Nodes: outNodes, Edges: graph.Edges}, nil
}

func sanitizeQueryForAudit(
	ctx context.Context,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	requestID string,
	query string,
) (string, []entity.DLPEvent, error) {
	outputRules, err := loadOutputRules(ctx, dlpRepo, dlpEngine)
	if err != nil {
		return "", nil, err
	}
	res, err := dlpEngine.SanitizeQuery(ctx, query, outputRules)
	if err != nil {
		return "", nil, fmt.Errorf("retrieval.dlp sanitize query: %w", err)
	}
	var events []entity.DLPEvent
	if len(res.Matches) > 0 {
		events = alerts.BuildDLPEvents(requestID, "", "query_log", "query_log", res.Matches)
	}
	return res.SanitizedText, events, nil
}

func buildUnflaggedAlerts(requestID string, hits []entity.RetrieveHit, events []entity.DLPEvent) []entity.SecurityAlert {
	titles := make(map[string]string, len(hits))
	for _, h := range hits {
		if h.DocumentID != "" && h.DocumentName != "" {
			titles[h.DocumentID] = h.DocumentName
		}
	}

	type alertKey struct {
		docID    string
		flagCode string
	}
	type bucket struct {
		count     int
		ruleNames []string
	}
	grouped := make(map[alertKey]*bucket)
	var order []alertKey

	for _, ev := range events {
		if ev.WasDocFlagged || ev.Stage != "retrieval_output" || ev.DocumentID == "" {
			continue
		}
		k := alertKey{docID: ev.DocumentID, flagCode: ev.FlagCode}
		b, ok := grouped[k]
		if !ok {
			b = &bucket{}
			grouped[k] = b
			order = append(order, k)
		}
		b.count += ev.MatchesCount
		if ev.RuleName != "" && !slices.Contains(b.ruleNames, ev.RuleName) {
			b.ruleNames = append(b.ruleNames, ev.RuleName)
		}
	}

	out := make([]entity.SecurityAlert, 0, len(order))
	for _, k := range order {
		b := grouped[k]
		sev := unflaggedFlagSeverity(k.flagCode)
		cat := "unflagged_pii"
		if sev == "red" {
			cat = "unflagged_secret"
		}
		title := titles[k.docID]
		if title == "" {
			title = k.docID
		}
		out = append(out, entity.SecurityAlert{
			Severity:   sev,
			Category:   cat,
			FlagCode:   k.flagCode,
			DocumentID: k.docID,
			RequestID:  requestID,
			Summary:    fmt.Sprintf("Unflagged %s detected (%d matches) in %s during retrieval_output", k.flagCode, b.count, title),
			Details: map[string]any{
				"flag_code":     k.flagCode,
				"matches_count": b.count,
				"rule_names":    b.ruleNames,
				"stage":         "retrieval_output",
			},
			Status: "open",
		})
	}
	return out
}

func unflaggedFlagSeverity(flagCode string) string {
	if strings.HasPrefix(flagCode, "FIN_") || strings.HasPrefix(flagCode, "SECRETS_") || flagCode == "URL_TOKEN" {
		return "red"
	}
	return "orange"
}

func collectUniqueMatchFlags(groups ...[]entity.DLPMatch) []string {
	var flags []string
	for _, grp := range groups {
		for _, m := range grp {
			if m.FlagCode != "" && !slices.Contains(flags, m.FlagCode) {
				flags = append(flags, m.FlagCode)
			}
		}
	}
	return flags
}
