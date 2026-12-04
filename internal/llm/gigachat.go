package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/httputil"
)

const (
	defaultGigaChatOAuthURL = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
	defaultGigaChatBaseURL  = "https://gigachat.devices.sberbank.ru/api/v1"
	defaultGigaChatScope    = "GIGACHAT_API_PERS"
	defaultGigaChatModel    = "GigaChat-2"
	tokenSafetyMargin       = 60 * time.Second
	defaultTokenTTL         = 25 * time.Minute
)

var _ ports.LLMProvider = (*GigaChatProvider)(nil)

// GigaChatProvider implements Sber GigaChat OAuth2 token caching and chat completions.
type GigaChatProvider struct {
	oauthURL    string
	baseURL     string
	credentials string
	scope       string
	model       string
	client      *http.Client
	now         func() time.Time

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

type gigaChatOAuthResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   int64  `json:"expires_at"`
}

// NewGigaChatProvider constructs a GigaChat LLM adapter with optional custom CA bundle trust.
func NewGigaChatProvider(cfg Config, httpClient *http.Client) (*GigaChatProvider, error) {
	oauthURL := strings.TrimRight(strings.TrimSpace(cfg.GigaChatOAuthURL), "/")
	if oauthURL == "" {
		oauthURL = defaultGigaChatOAuthURL
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.GigaChatBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultGigaChatBaseURL
	}
	scope := strings.TrimSpace(cfg.GigaChatScope)
	if scope == "" {
		scope = defaultGigaChatScope
	}
	model := strings.TrimSpace(cfg.GigaChatModel)
	if model == "" {
		model = defaultGigaChatModel
	}

	client := httpClient
	if client == nil {
		var err error
		client, err = httputil.NewClient(httputil.ClientConfig{
			Timeout:      normalizeTimeout(cfg.Timeout),
			CABundlePath: cfg.GigaChatCABundle,
		})
		if err != nil {
			return nil, fmt.Errorf("llm.NewGigaChatProvider: %w", err)
		}
	}

	return &GigaChatProvider{
		oauthURL:    oauthURL,
		baseURL:     baseURL,
		credentials: stripAuthPrefix(cfg.GigaChatCredentials, "Basic"),
		scope:       scope,
		model:       model,
		client:      client,
		now:         time.Now,
	}, nil
}

// Name returns the provider identifier.
func (p *GigaChatProvider) Name() string {
	return "gigachat"
}

// Generate obtains/reuses an OAuth2 token and invokes GigaChat /chat/completions.
// On HTTP 401 Unauthorized, it forces one token refresh and retries once.
func (p *GigaChatProvider) Generate(
	ctx context.Context,
	systemPrompt string,
	userPrompt string,
	opts entity.GenerateOptions,
) (entity.LLMOutput, error) {
	if ctx != nil && ctx.Err() != nil {
		return entity.LLMOutput{}, ctx.Err()
	}

	token, err := p.getAccessToken(ctx, false)
	if err != nil {
		return entity.LLMOutput{}, err
	}

	payload, err := buildChatPayload(p.model, systemPrompt, userPrompt, opts, false)
	if err != nil {
		return entity.LLMOutput{}, fmt.Errorf("llm.gigachat: marshal request: %w", err)
	}

	out, status, err := p.doCompletion(ctx, token, payload)
	if status == http.StatusUnauthorized {
		token, refreshErr := p.getAccessToken(ctx, true)
		if refreshErr != nil {
			return entity.LLMOutput{}, refreshErr
		}
		out, _, err = p.doCompletion(ctx, token, payload)
	}
	if err != nil {
		return entity.LLMOutput{}, err
	}
	return out, nil
}

func (p *GigaChatProvider) doCompletion(
	ctx context.Context,
	token string,
	payload []byte,
) (entity.LLMOutput, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return entity.LLMOutput{}, 0, fmt.Errorf("llm.gigachat: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httputil.DoWithRetry(ctx, p.client, req, 2)
	if err != nil {
		return entity.LLMOutput{}, 0, fmt.Errorf("llm.gigachat: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return entity.LLMOutput{}, resp.StatusCode, fmt.Errorf("llm.gigachat: read response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return entity.LLMOutput{}, resp.StatusCode, fmt.Errorf("llm.gigachat: upstream status %d", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return entity.LLMOutput{}, resp.StatusCode, fmt.Errorf("llm.gigachat: upstream status %d", resp.StatusCode)
	}

	out, err := decodeChatCompletion(body, p.model)
	if err != nil {
		return entity.LLMOutput{}, resp.StatusCode, fmt.Errorf("llm.gigachat: %w", err)
	}
	return out, resp.StatusCode, nil
}

func (p *GigaChatProvider) getAccessToken(ctx context.Context, forceRefresh bool) (string, error) {
	if p.credentials == "" {
		return "", errors.New("llm.gigachat: credentials are not configured")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if !forceRefresh && p.token != "" && p.now().Add(tokenSafetyMargin).Before(p.expiresAt) {
		return p.token, nil
	}

	form := url.Values{"scope": {p.scope}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.oauthURL, strings.NewReader(form))
	if err != nil {
		return "", fmt.Errorf("llm.gigachat.oauth: build request: %w", err)
	}
	req.Header.Set("Authorization", "Basic "+p.credentials)
	req.Header.Set("RqUID", uuid.NewString())
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httputil.DoWithRetry(ctx, p.client, req, 2)
	if err != nil {
		return "", fmt.Errorf("llm.gigachat.oauth: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return "", fmt.Errorf("llm.gigachat.oauth: read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("llm.gigachat.oauth: unexpected status %d", resp.StatusCode)
	}

	var parsed gigaChatOAuthResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("llm.gigachat.oauth: decode token: %w", err)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return "", errors.New("llm.gigachat.oauth: empty access_token in response")
	}

	expiresAt := p.now().Add(defaultTokenTTL)
	if parsed.ExpiresAt > 0 {
		expiresAt = time.UnixMilli(parsed.ExpiresAt)
	}
	p.token = parsed.AccessToken
	p.expiresAt = expiresAt
	return p.token, nil
}
