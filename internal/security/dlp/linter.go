package dlp

import (
	"regexp"
	"strings"

	"rag-hub/internal/domain/entity"
)

var (
	greedyQuantifierRE = regexp.MustCompile(`(^|[^\\])(\.\*|\.\+)`)
	onlyDigitsNoBound  = regexp.MustCompile(`\\d\{1,4\}`)
)

// LintPattern analyzes an RE2 pattern statically and against an optional sample string.
func LintPattern(pattern string, sample string) []entity.RegexWarning {
	var warnings []entity.RegexWarning
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return []entity.RegexWarning{{
			Code:    "empty_pattern",
			Message: "Pattern cannot be empty",
		}}
	}
	re, err := regexp.Compile(trimmed)
	if err != nil {
		return []entity.RegexWarning{{
			Code:    "invalid_re2",
			Message: err.Error(),
		}}
	}
	if greedyQuantifierRE.MatchString(trimmed) {
		warnings = append(warnings, entity.RegexWarning{
			Code:    "greedy_quantifier",
			Message: "Avoid greedy .* or .+ which may over-redact surrounding text",
		})
	}
	if onlyDigitsNoBound.MatchString(trimmed) && !strings.Contains(trimmed, `\b`) {
		warnings = append(warnings, entity.RegexWarning{
			Code:    "missing_word_boundary",
			Message: "Short numeric patterns should use \\b word boundaries to reduce false positives",
		})
	}
	if sample != "" {
		warnings = append(warnings, lintSampleCoverage(re, sample)...)
	}
	return warnings
}

func lintSampleCoverage(re *regexp.Regexp, sample string) []entity.RegexWarning {
	locs := re.FindAllStringIndex(sample, -1)
	if len(locs) == 0 {
		return nil
	}
	matched := 0
	for _, loc := range locs {
		if loc[1] == loc[0] {
			return []entity.RegexWarning{{
				Code:    "zero_length_match",
				Message: "Pattern can match an empty string",
			}}
		}
		matched += loc[1] - loc[0]
	}
	if float64(matched)/float64(len(sample)) > 0.40 {
		return []entity.RegexWarning{{
			Code:    "high_coverage",
			Message: "Pattern matches more than 40% of the sample text; verify specificity",
		}}
	}
	return nil
}
