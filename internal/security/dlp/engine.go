package dlp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/crypto"
)

// Engine implements ports.DLPEngine using Go's linear-time RE2 regexp engine.
type Engine struct {
	hashSalt string
}

// NewEngine constructs a DLP engine with an HMAC salt for deterministic pseudonymization.
func NewEngine(hashSalt string) *Engine {
	if strings.TrimSpace(hashSalt) == "" {
		hashSalt = "rag-hub-default-dlp-salt"
	}
	return &Engine{hashSalt: hashSalt}
}

type candidateMatch struct {
	rule       entity.DLPRule
	start      int
	end        int
	docFlagged bool
	severity   string
}

// ResolveEffectiveRules filters rules applicable to a document via doc scope, doc flags, or global safety net.
func (e *Engine) ResolveEffectiveRules(docID string, docFlags []string, rules []entity.DLPRule) []entity.DLPRule {
	flagSet := makeFlagSet(docFlags)
	var effective []entity.DLPRule
	for _, r := range rules {
		if !r.IsEnabled {
			continue
		}
		if r.OwnerScopeDocID != "" && r.OwnerScopeDocID != docID {
			continue
		}
		if r.OwnerScopeDocID == docID || flagSet[r.FlagCode] || r.IsGlobalSafetyNet {
			effective = append(effective, r)
		}
	}
	sort.SliceStable(effective, func(i, j int) bool {
		if effective[i].Priority != effective[j].Priority {
			return effective[i].Priority < effective[j].Priority
		}
		return effective[i].ID < effective[j].ID
	})
	return effective
}

// Sanitize executes single-pass non-overlapping RE2 masking for retrieval or document viewing.
func (e *Engine) Sanitize(ctx context.Context, text, docID string, docFlags []string, rules []entity.DLPRule) (entity.DLPResult, error) {
	effective := e.ResolveEffectiveRules(docID, docFlags, rules)
	return e.applyRules(ctx, text, docFlags, effective, true)
}

// SanitizeQuery masks secrets in inbound queries before writing audit records.
func (e *Engine) SanitizeQuery(ctx context.Context, query string, globalRules []entity.DLPRule) (entity.DLPResult, error) {
	var applicable []entity.DLPRule
	for _, r := range globalRules {
		if r.IsEnabled && r.OwnerScopeDocID == "" {
			applicable = append(applicable, r)
		}
	}
	return e.applyRules(ctx, query, nil, applicable, false)
}

// DetectInjection forwards query text to the PromptGuard RE2 detector.
func (e *Engine) DetectInjection(query string) []entity.InjectionMatch {
	return DetectInjection(query)
}

// LintPattern validates RE2 syntax and checks for risky or overly broad regex patterns.
func (e *Engine) LintPattern(pattern string, sample string) []entity.RegexWarning {
	return LintPattern(pattern, sample)
}

// TestSample runs stateless in-memory DLP masking and linting for DLP Studio.
func (e *Engine) TestSample(text string, rule entity.DLPRule) (entity.DLPTestResult, error) {
	warnings := LintPattern(rule.PatternRE2, text)
	if _, err := compileRule(rule); err != nil {
		return entity.DLPTestResult{
			Valid:    false,
			Error:    err.Error(),
			Warnings: warnings,
		}, nil
	}
	rule.IsEnabled = true
	res, err := e.applyRules(context.Background(), text, []string{rule.FlagCode}, []entity.DLPRule{rule}, false)
	if err != nil {
		return entity.DLPTestResult{}, err
	}
	return entity.DLPTestResult{
		SanitizedText: res.SanitizedText,
		Matches:       res.Matches,
		Warnings:      warnings,
		Valid:         true,
	}, nil
}

func (e *Engine) applyRules(ctx context.Context, text string, docFlags []string, rules []entity.DLPRule, checkFlags bool) (entity.DLPResult, error) {
	result := entity.DLPResult{
		SanitizedText: text,
		RuleCounts:    make(map[string]int),
		MaxSeverity:   "green",
	}
	if text == "" || len(rules) == 0 {
		return result, nil
	}
	flagSet := makeFlagSet(docFlags)
	candidates, err := collectCandidates(ctx, text, rules, flagSet, checkFlags)
	if err != nil {
		return entity.DLPResult{}, err
	}
	if len(candidates) == 0 {
		return result, nil
	}
	selected := resolveOverlaps(candidates)
	var out strings.Builder
	out.Grow(len(text))
	cursor := 0
	for _, m := range selected {
		out.WriteString(text[cursor:m.start])
		out.WriteString(e.formatReplacement(text[m.start:m.end], m.rule))
		cursor = m.end

		result.Matches = append(result.Matches, entity.DLPMatch{
			RuleID:        m.rule.ID,
			RuleName:      m.rule.Name,
			FlagCode:      m.rule.FlagCode,
			ActionApplied: m.rule.Action,
			Start:         m.start,
			End:           m.end,
			WasDocFlagged: m.docFlagged,
			Severity:      m.severity,
		})
		result.RuleCounts[m.rule.FlagCode]++
		if !m.docFlagged {
			result.HasUnflagged = true
		}
		result.MaxSeverity = maxSeverity(result.MaxSeverity, m.severity)
	}
	out.WriteString(text[cursor:])
	result.SanitizedText = out.String()
	return result, nil
}

func collectCandidates(ctx context.Context, text string, rules []entity.DLPRule, flagSet map[string]bool, checkFlags bool) ([]candidateMatch, error) {
	var all []candidateMatch
	for _, rule := range rules {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		re, err := compileRule(rule)
		if err != nil {
			return nil, err
		}
		locs := re.FindAllStringSubmatchIndex(text, -1)
		flagged := !checkFlags || rule.OwnerScopeDocID != "" || flagSet[rule.FlagCode]
		sev := "green"
		if !flagged {
			sev = unflaggedSeverity(rule)
		}
		for _, loc := range locs {
			start, end := matchSpan(loc)
			if start >= end {
				continue
			}
			val := text[start:end]
			if isExcluded(val, rule.Exceptions) {
				continue
			}
			if rule.ValidateChecksum && !ValidateByFlag(rule.FlagCode, val) {
				continue
			}
			all = append(all, candidateMatch{
				rule:       rule,
				start:      start,
				end:        end,
				docFlagged: flagged,
				severity:   sev,
			})
		}
	}
	return all, nil
}

func resolveOverlaps(candidates []candidateMatch) []candidateMatch {
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].rule.Priority != candidates[j].rule.Priority {
			return candidates[i].rule.Priority < candidates[j].rule.Priority
		}
		li := candidates[i].end - candidates[i].start
		lj := candidates[j].end - candidates[j].start
		if li != lj {
			return li > lj
		}
		return candidates[i].start < candidates[j].start
	})
	var chosen []candidateMatch
	for _, c := range candidates {
		overlaps := false
		for _, kept := range chosen {
			if c.start < kept.end && c.end > kept.start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			chosen = append(chosen, c)
		}
	}
	sort.Slice(chosen, func(i, j int) bool {
		return chosen[i].start < chosen[j].start
	})
	return chosen
}

func (e *Engine) formatReplacement(raw string, rule entity.DLPRule) string {
	switch rule.Action {
	case entity.DLPActionMaskTail:
		return maskTail(raw, 4)
	case entity.DLPActionRedact:
		return ""
	case entity.DLPActionHash:
		digest := crypto.HMACSHA256Short(e.hashSalt, raw, 6)
		code := rule.FlagCode
		if code == "" {
			code = "MASKED"
		}
		return fmt.Sprintf("[%s_%s]", code, digest)
	case entity.DLPActionLabel:
		fallthrough
	default:
		if rule.LabelText != "" {
			return rule.LabelText
		}
		return "[REDACTED]"
	}
}

func maskTail(raw string, keep int) string {
	runes := []rune(raw)
	if len(runes) <= keep {
		return strings.Repeat("*", len(runes))
	}
	return strings.Repeat("*", len(runes)-keep) + string(runes[len(runes)-keep:])
}

func compileRule(rule entity.DLPRule) (*regexp.Regexp, error) {
	pat := strings.TrimSpace(rule.PatternRE2)
	if pat == "" {
		return nil, errors.New("dlp: empty pattern")
	}
	flags := cleanFlags(rule.RegexFlags)
	if flags != "" && !strings.HasPrefix(pat, "(?") {
		pat = "(?" + flags + ")" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, fmt.Errorf("dlp: compile %q: %w", rule.Name, err)
	}
	return re, nil
}

func cleanFlags(raw string) string {
	var b strings.Builder
	for _, ch := range raw {
		if ch == 'i' || ch == 'm' || ch == 's' {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

func matchSpan(loc []int) (int, int) {
	if len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] {
		return loc[2], loc[3]
	}
	return loc[0], loc[1]
}

func isExcluded(val string, exceptions []string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	for _, ex := range exceptions {
		if strings.ToLower(strings.TrimSpace(ex)) == lower {
			return true
		}
	}
	return false
}

func unflaggedSeverity(rule entity.DLPRule) string {
	if rule.SeverityIfUnflagged == "red" {
		return "red"
	}
	if strings.HasPrefix(rule.FlagCode, "FIN_") || strings.HasPrefix(rule.FlagCode, "SECRETS_") || rule.FlagCode == "URL_TOKEN" {
		return "red"
	}
	return "orange"
}

func maxSeverity(a, b string) string {
	rank := map[string]int{"green": 0, "orange": 1, "red": 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func makeFlagSet(flags []string) map[string]bool {
	m := make(map[string]bool, len(flags))
	for _, f := range flags {
		if f != "" {
			m[f] = true
		}
	}
	return m
}
