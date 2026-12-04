package llm

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/logger"
)

const (
	containerCABundlePath = "/app/certs/russian_trusted_root_ca.pem"
	localCABundlePath     = "certs/russian_trusted_root_ca.pem"
)

var _ ports.LLMProvider = (*FallbackProvider)(nil)

// Config holds environment-backed settings for optional LLM adapters.
type Config struct {
	Provider            string        // "gigachat" | "openai_compat" | "none"
	GigaChatCredentials string        // GIGACHAT_CREDENTIALS (base64 client_id:secret)
	GigaChatScope       string        // GIGACHAT_SCOPE (default "GIGACHAT_API_PERS")
	GigaChatModel       string        // GIGACHAT_MODEL (default "GigaChat-2")
	GigaChatOAuthURL    string        // default "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
	GigaChatBaseURL     string        // default "https://gigachat.devices.sberbank.ru/api/v1"
	GigaChatCABundle    string        // GIGACHAT_CA_BUNDLE
	OpenAIBaseURL       string        // OPENAI_BASE_URL (default "http://host.docker.internal:11434/v1")
	OpenAIAPIKey        string        // OPENAI_API_KEY
	OpenAIModel         string        // OPENAI_MODEL (default "qwen2.5:7b")
	Timeout             time.Duration // default 30s
	Logger              *slog.Logger
}

// FallbackProvider delegates to a primary LLMProvider and transparently degrades
// to deterministic extractive synthesis on upstream errors.
type FallbackProvider struct {
	primary  ports.LLMProvider
	fallback *ExtractiveProvider
	log      *slog.Logger
}

// ConfigFromEnv loads LLM configuration from environment variables with safe defaults.
func ConfigFromEnv(log *slog.Logger) Config {
	if log == nil {
		log = slog.Default()
	}
	return Config{
		Provider:            envOrDefault("LLM_PROVIDER", "none"),
		GigaChatCredentials: strings.TrimSpace(os.Getenv("GIGACHAT_CREDENTIALS")),
		GigaChatScope:       envOrDefault("GIGACHAT_SCOPE", defaultGigaChatScope),
		GigaChatModel:       envOrDefault("GIGACHAT_MODEL", defaultGigaChatModel),
		GigaChatOAuthURL:    envOrDefault("GIGACHAT_OAUTH_URL", defaultGigaChatOAuthURL),
		GigaChatBaseURL:     envOrDefault("GIGACHAT_BASE_URL", defaultGigaChatBaseURL),
		GigaChatCABundle:    resolveCABundle(os.Getenv("GIGACHAT_CA_BUNDLE")),
		OpenAIBaseURL:       envOrDefault("OPENAI_BASE_URL", defaultOpenAIBaseURL),
		OpenAIAPIKey:        strings.TrimSpace(os.Getenv("OPENAI_API_KEY")),
		OpenAIModel:         envOrDefault("OPENAI_MODEL", defaultOpenAIModel),
		Timeout:             30 * time.Second,
		Logger:              log,
	}
}

// NewProvider builds the configured LLMProvider wrapped in automatic Extractive fallback.
func NewProvider(cfg Config, httpClient *http.Client) ports.LLMProvider {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	fallback := NewExtractiveProvider()
	providerName := strings.ToLower(strings.TrimSpace(cfg.Provider))

	switch providerName {
	case "", "none", "extractive":
		return fallback
	case "gigachat":
		primary, err := NewGigaChatProvider(cfg, httpClient)
		if err != nil {
			log.Warn("failed to initialize gigachat provider; using extractive fallback", slog.Any("error", err))
			return fallback
		}
		return NewFallbackProvider(primary, fallback, log)
	case "openai_compat", "openai":
		primary, err := NewOpenAIProvider(cfg, httpClient)
		if err != nil {
			log.Warn("failed to initialize openai_compat provider; using extractive fallback", slog.Any("error", err))
			return fallback
		}
		return NewFallbackProvider(primary, fallback, log)
	default:
		log.Warn("unknown llm provider; using extractive fallback", slog.String("provider", providerName))
		return fallback
	}
}

// NewFallbackProvider wraps primary with deterministic extractive fallback.
func NewFallbackProvider(primary ports.LLMProvider, fallback *ExtractiveProvider, log *slog.Logger) *FallbackProvider {
	if fallback == nil {
		fallback = NewExtractiveProvider()
	}
	if log == nil {
		log = slog.Default()
	}
	return &FallbackProvider{
		primary:  primary,
		fallback: fallback,
		log:      log,
	}
}

// Name returns the primary provider name, or "extractive" if no primary is configured.
func (f *FallbackProvider) Name() string {
	if f == nil || f.primary == nil {
		return "extractive"
	}
	return f.primary.Name()
}

// Generate runs primary and degrades to ExtractiveProvider on any non-cancellation error.
func (f *FallbackProvider) Generate(
	ctx context.Context,
	systemPrompt string,
	userPrompt string,
	opts entity.GenerateOptions,
) (entity.LLMOutput, error) {
	if f == nil {
		return NewExtractiveProvider().Generate(ctx, systemPrompt, userPrompt, opts)
	}
	fb := f.fallback
	if fb == nil {
		fb = NewExtractiveProvider()
	}
	if f.primary == nil {
		return fb.Generate(ctx, systemPrompt, userPrompt, opts)
	}

	out, err := f.primary.Generate(ctx, systemPrompt, userPrompt, opts)
	if err == nil {
		return out, nil
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return entity.LLMOutput{}, ctx.Err()
	}

	logger.FromContext(ctx, f.log).WarnContext(
		ctx,
		"llm upstream failed; using extractive fallback",
		slog.String("provider", f.primary.Name()),
		slog.Any("error", err),
	)
	return fb.Generate(ctx, systemPrompt, userPrompt, opts)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func resolveCABundle(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	for _, candidate := range []string{containerCABundlePath, localCABundlePath} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}
