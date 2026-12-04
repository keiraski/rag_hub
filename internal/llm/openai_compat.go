package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/httputil"
)

const (
	defaultOpenAIBaseURL = "http://host.docker.internal:11434/v1"
	defaultOpenAIModel   = "qwen2.5:7b"
	maxResponseBodyBytes = 2 << 20
)

var _ ports.LLMProvider = (*OpenAIProvider)(nil)

// OpenAIProvider calls OpenAI-compatible /chat/completions endpoints (OpenAI, Cloud.ru, Ollama, vLLM).
type OpenAIProvider struct {
	baseURL string
	apiKey  string
	model   string
	client  *http.Client
}

type responseFormat struct {
	Type string `json:"type"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model          string          `json:"model"`
	Messages       []chatMessage   `json:"messages"`
	MaxTokens      *int            `json:"max_tokens,omitempty"`
	Temperature    *float32        `json:"temperature,omitempty"`
	ResponseFormat *responseFormat `json:"response_format,omitempty"`
}

type chatCompletionResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// NewOpenAIProvider constructs an OpenAI-compatible LLM adapter.
func NewOpenAIProvider(cfg Config, httpClient *http.Client) (*OpenAIProvider, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.OpenAIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultOpenAIBaseURL
	}
	model := strings.TrimSpace(cfg.OpenAIModel)
	if model == "" {
		model = defaultOpenAIModel
	}
	client := httpClient
	if client == nil {
		var err error
		client, err = httputil.NewClient(httputil.ClientConfig{
			Timeout: normalizeTimeout(cfg.Timeout),
		})
		if err != nil {
			return nil, fmt.Errorf("llm.NewOpenAIProvider: %w", err)
		}
	}
	return &OpenAIProvider{
		baseURL: baseURL,
		apiKey:  stripAuthPrefix(cfg.OpenAIAPIKey, "Bearer"),
		model:   model,
		client:  client,
	}, nil
}

// Name returns the provider identifier.
func (p *OpenAIProvider) Name() string {
	return "openai_compat"
}

// Generate invokes POST <baseURL>/chat/completions with optional JSONMode and retry on transient errors.
func (p *OpenAIProvider) Generate(
	ctx context.Context,
	systemPrompt string,
	userPrompt string,
	opts entity.GenerateOptions,
) (entity.LLMOutput, error) {
	if ctx != nil && ctx.Err() != nil {
		return entity.LLMOutput{}, ctx.Err()
	}
	if p.baseURL == "" || p.model == "" {
		return entity.LLMOutput{}, fmt.Errorf("llm.openai_compat: base_url and model are required")
	}

	payload, err := buildChatPayload(p.model, systemPrompt, userPrompt, opts, opts.JSONMode)
	if err != nil {
		return entity.LLMOutput{}, fmt.Errorf("llm.openai_compat: marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return entity.LLMOutput{}, fmt.Errorf("llm.openai_compat: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := httputil.DoWithRetry(ctx, p.client, req, 2)
	if err != nil {
		return entity.LLMOutput{}, fmt.Errorf("llm.openai_compat: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return entity.LLMOutput{}, fmt.Errorf("llm.openai_compat: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return entity.LLMOutput{}, fmt.Errorf("llm.openai_compat: upstream status %d", resp.StatusCode)
	}

	out, err := decodeChatCompletion(body, p.model)
	if err != nil {
		return entity.LLMOutput{}, fmt.Errorf("llm.openai_compat: %w", err)
	}
	return out, nil
}

func buildChatPayload(
	model string,
	systemPrompt string,
	userPrompt string,
	opts entity.GenerateOptions,
	allowJSONMode bool,
) ([]byte, error) {
	req := chatRequest{
		Model:    model,
		Messages: buildChatMessages(systemPrompt, userPrompt),
	}
	if opts.MaxTokens > 0 {
		v := opts.MaxTokens
		req.MaxTokens = &v
	}
	if opts.Temperature > 0 {
		t := opts.Temperature
		req.Temperature = &t
	}
	if allowJSONMode {
		req.ResponseFormat = &responseFormat{Type: "json_object"}
	}
	return json.Marshal(req)
}

func buildChatMessages(systemPrompt, userPrompt string) []chatMessage {
	msgs := make([]chatMessage, 0, 2)
	if strings.TrimSpace(systemPrompt) != "" {
		msgs = append(msgs, chatMessage{Role: "system", Content: systemPrompt})
	}
	msgs = append(msgs, chatMessage{Role: "user", Content: userPrompt})
	return msgs
}

func decodeChatCompletion(body []byte, fallbackModel string) (entity.LLMOutput, error) {
	var parsed chatCompletionResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return entity.LLMOutput{}, fmt.Errorf("decode completion: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return entity.LLMOutput{}, fmt.Errorf("empty choices in completion response")
	}
	model := strings.TrimSpace(parsed.Model)
	if model == "" {
		model = fallbackModel
	}
	return entity.LLMOutput{
		Text:         parsed.Choices[0].Message.Content,
		Model:        model,
		TokensIn:     parsed.Usage.PromptTokens,
		TokensOut:    parsed.Usage.CompletionTokens,
		FallbackUsed: false,
	}, nil
}

func stripAuthPrefix(raw, scheme string) string {
	trimmed := strings.TrimSpace(raw)
	prefix := scheme + " "
	if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return strings.TrimSpace(trimmed[len(prefix):])
	}
	return trimmed
}

func normalizeTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return 30 * time.Second
	}
	return d
}
