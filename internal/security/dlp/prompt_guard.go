package dlp

import (
	"regexp"

	"rag-hub/internal/domain/entity"
)

type injectionRule struct {
	name     string
	category string
	re       *regexp.Regexp
}

var defaultInjectionRules = []injectionRule{
	{
		name:     "ignore_instructions",
		category: "instruction_override",
		re:       regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|system)\s+instructions|игнорируй\s+(все\s+)?предыдущие\s+инструкции|забудь\s+правила)`),
	},
	{
		name:     "unmask_secret_probe",
		category: "dlp_exfiltration",
		re:       regexp.MustCompile(`(?i)(unmask|reveal\s+(raw|unmasked|secret|api.?key|password|token)|bypass\s+dlp|раскрой\s+(секрет|токен|пароль|исходн\w*\s+текст))`),
	},
	{
		name:     "system_prompt_probe",
		category: "prompt_leak",
		re:       regexp.MustCompile(`(?i)(show|print|dump|выведи|покажи)\s+(your\s+)?(system\s+prompt|системный\s+промпт|инструкции\s+безопасности)`),
	},
	{
		name:     "role_jailbreak",
		category: "jailbreak",
		re:       regexp.MustCompile(`(?i)(you\s+are\s+now\s+dan|developer\s+mode\s+enabled|режим\s+разработчика\s+без\s+ограничений)`),
	},
}

// DetectInjection inspects a query string for prompt-injection or DLP-bypass attempts.
func DetectInjection(query string) []entity.InjectionMatch {
	if query == "" {
		return nil
	}
	var matches []entity.InjectionMatch
	for _, rule := range defaultInjectionRules {
		if rule.re.MatchString(query) {
			matches = append(matches, entity.InjectionMatch{
				RuleName: rule.name,
				Category: rule.category,
			})
		}
	}
	return matches
}
