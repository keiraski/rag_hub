package llm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

const (
	noAnswerText           = "Недостаточно подтверждённых фрагментов для формирования ответа."
	emptyContextMarker     = "(нет доступных фрагментов)"
	defaultExtractiveChars = 1200
)

var _ ports.LLMProvider = (*ExtractiveProvider)(nil)

// ExtractiveProvider generates deterministic zero-network answers from retrieved context.
type ExtractiveProvider struct{}

// NewExtractiveProvider constructs a deterministic extractive fallback provider.
func NewExtractiveProvider() *ExtractiveProvider {
	return &ExtractiveProvider{}
}

// Name returns the provider identifier.
func (p *ExtractiveProvider) Name() string {
	return "extractive"
}

// Generate builds an extractive answer from userPrompt while preserving citation tags.
func (p *ExtractiveProvider) Generate(
	ctx context.Context,
	systemPrompt string,
	userPrompt string,
	opts entity.GenerateOptions,
) (entity.LLMOutput, error) {
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return entity.LLMOutput{}, ctx.Err()
	}

	budget := defaultExtractiveChars
	if opts.MaxTokens > 0 {
		budget = opts.MaxTokens * 4
	}

	text := extractAnswerFromPrompt(userPrompt, budget)
	if text == "" {
		text = noAnswerText
	}

	tokensIn := estimateTokens(systemPrompt) + estimateTokens(userPrompt)
	tokensOut := estimateTokens(text)
	return entity.LLMOutput{
		Text:         text,
		Model:        "extractive",
		TokensIn:     tokensIn,
		TokensOut:    tokensOut,
		FallbackUsed: true,
	}, nil
}

// FormatContextPrompt formats DLP-masked retrieval hits into system and user prompts.
func FormatContextPrompt(query string, hits []entity.RetrieveHit) (string, string) {
	systemPrompt := strings.Join([]string{
		"Ты — корпоративный ассистент RAG Hub.",
		"Отвечай строго по предоставленным фрагментам контекста (они уже очищены от ПДн и секретов).",
		"Обязательно сохраняй ссылки на источники в формате [<Документ>, v<Версия>, p.<Страница>].",
		"Если подтверждённых фактов недостаточно, ответь прямо: \"" + noAnswerText + "\"",
	}, " ")

	var b strings.Builder
	b.WriteString("Вопрос: ")
	b.WriteString(strings.TrimSpace(query))
	b.WriteString("\n\nКонтекст:\n")

	written := 0
	for _, hit := range hits {
		body := strings.TrimSpace(hit.Text)
		if body == "" {
			continue
		}
		if written > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(formatCitation(hit))
		if sec := strings.TrimSpace(hit.SectionPath); sec != "" {
			b.WriteString(" (")
			b.WriteString(sec)
			b.WriteString(")")
		}
		b.WriteString("\n")
		b.WriteString(body)
		written++
	}
	if written == 0 {
		b.WriteString(emptyContextMarker)
	}

	return systemPrompt, b.String()
}

// BuildExtractiveAnswer builds a deterministic grounded answer directly from DLP-masked hits.
func BuildExtractiveAnswer(query string, hits []entity.RetrieveHit) entity.LLMOutput {
	var b strings.Builder
	var inTokens int
	inTokens += estimateTokens(query)

	remaining := defaultExtractiveChars
	included := 0
	for _, hit := range hits {
		body := collapseWhitespace(hit.Text)
		if body == "" {
			continue
		}
		inTokens += estimateTokens(body)
		if included >= 5 || remaining <= 0 {
			continue
		}
		entry := formatCitation(hit) + " " + body
		if included > 0 {
			b.WriteString("\n\n")
			remaining -= 2
		}
		if remaining <= 0 {
			break
		}
		clipped := truncateRunes(entry, remaining)
		b.WriteString(clipped)
		remaining -= utf8.RuneCountInString(clipped)
		included++
	}

	answer := strings.TrimSpace(b.String())
	if answer == "" {
		answer = noAnswerText
	}
	return entity.LLMOutput{
		Text:         answer,
		Model:        "extractive",
		TokensIn:     inTokens,
		TokensOut:    estimateTokens(answer),
		FallbackUsed: true,
	}
}

func formatCitation(hit entity.RetrieveHit) string {
	title := strings.TrimSpace(hit.DocumentName)
	if title == "" {
		title = strings.TrimSpace(hit.DocumentID)
	}
	if title == "" {
		title = "Документ"
	}
	ver := hit.VersionNum
	if ver <= 0 {
		ver = 1
	}
	if hit.PageNumber != nil && *hit.PageNumber > 0 {
		return fmt.Sprintf("[%s, v%d, p.%d]", title, ver, *hit.PageNumber)
	}
	return fmt.Sprintf("[%s, v%d]", title, ver)
}

func extractAnswerFromPrompt(userPrompt string, maxChars int) string {
	section := isolateContextSection(userPrompt)
	if section == "" {
		return ""
	}

	blocks := splitContextBlocks(section)
	if len(blocks) == 0 {
		return ""
	}

	var b strings.Builder
	remaining := maxChars
	for _, block := range blocks {
		if remaining <= 0 {
			break
		}
		if b.Len() > 0 {
			b.WriteString("\n\n")
			remaining -= 2
		}
		if remaining <= 0 {
			break
		}
		clipped := truncateRunes(block, remaining)
		b.WriteString(clipped)
		remaining -= utf8.RuneCountInString(clipped)
	}
	return strings.TrimSpace(b.String())
}

func isolateContextSection(userPrompt string) string {
	trimmed := strings.TrimSpace(userPrompt)
	if trimmed == "" {
		return ""
	}
	if idx := strings.Index(trimmed, "Контекст:"); idx >= 0 {
		return strings.TrimSpace(trimmed[idx+len("Контекст:"):])
	}
	if idx := strings.Index(trimmed, "Context:"); idx >= 0 {
		return strings.TrimSpace(trimmed[idx+len("Context:"):])
	}
	return trimmed
}

func splitContextBlocks(section string) []string {
	rawBlocks := strings.Split(section, "\n\n")
	out := make([]string, 0, len(rawBlocks))
	for _, raw := range rawBlocks {
		lines := strings.Split(raw, "\n")
		kept := make([]string, 0, len(lines))
		for _, line := range lines {
			clean := strings.TrimSpace(line)
			if isBoilerplateLine(clean) {
				continue
			}
			kept = append(kept, clean)
		}
		if len(kept) == 0 {
			continue
		}
		out = append(out, strings.Join(kept, " "))
	}
	return out
}

func isBoilerplateLine(line string) bool {
	if line == "" || line == emptyContextMarker {
		return true
	}
	lower := strings.ToLower(line)
	prefixes := []string{"вопрос:", "query:", "контекст:", "context:", "инструкция:", "instruction:"}
	for _, prefix := range prefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return strings.TrimSpace(string(runes[:maxRunes-3])) + "..."
}

func estimateTokens(s string) int {
	n := utf8.RuneCountInString(strings.TrimSpace(s))
	if n == 0 {
		return 0
	}
	tokens := n / 4
	if tokens == 0 {
		return 1
	}
	return tokens
}
