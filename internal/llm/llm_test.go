package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/logger"
)

func TestGigaChatOAuthAndCompletionMock(t *testing.T) {
	var oauthCalls atomic.Int32
	var chatCalls atomic.Int32
	var force401Once atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth":
			n := oauthCalls.Add(1)
			if got := r.Header.Get("Authorization"); got != "Basic dXNlcjpzZWNyZXQ=" {
				t.Errorf("oauth Authorization = %q, want Basic dXNlcjpzZWNyZXQ=", got)
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			if strings.TrimSpace(r.Header.Get("RqUID")) == "" {
				t.Error("expected non-empty RqUID header")
			}
			if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/x-www-form-urlencoded") {
				t.Errorf("oauth Content-Type = %q", ct)
			}
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}
			if got := r.Form.Get("scope"); got != "GIGACHAT_API_CORP" {
				t.Errorf("scope = %q, want GIGACHAT_API_CORP", got)
			}

			tok := "token-1"
			expiresAt := time.Now().Add(10 * time.Minute).UnixMilli()
			if n >= 2 {
				tok = "token-2"
				expiresAt = 0 // exercise default TTL branch
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": tok,
				"expires_at":   expiresAt,
			})
		case "/api/v1/chat/completions":
			chatCalls.Add(1)
			auth := r.Header.Get("Authorization")
			if force401Once.CompareAndSwap(true, false) {
				if auth != "Bearer token-1" {
					t.Errorf("expected Bearer token-1 before refresh, got %q", auth)
				}
				http.Error(w, "expired", http.StatusUnauthorized)
				return
			}
			if auth != "Bearer token-1" && auth != "Bearer token-2" {
				t.Errorf("unexpected Bearer token %q", auth)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "GigaChat-2",
				"choices": []map[string]any{
					{"message": map[string]string{"content": "Ответ от GigaChat [Doc, v1, p.2]"}},
				},
				"usage": map[string]int{
					"prompt_tokens":     42,
					"completion_tokens": 18,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	provider, err := NewGigaChatProvider(Config{
		GigaChatCredentials: "Basic dXNlcjpzZWNyZXQ=",
		GigaChatScope:       "GIGACHAT_API_CORP",
		GigaChatModel:       "GigaChat-2",
		GigaChatOAuthURL:    srv.URL + "/api/v2/oauth",
		GigaChatBaseURL:     srv.URL + "/api/v1",
		Timeout:             5 * time.Second,
	}, srv.Client())
	if err != nil {
		t.Fatalf("NewGigaChatProvider: %v", err)
	}
	if provider.Name() != "gigachat" {
		t.Fatalf("Name() = %q, want gigachat", provider.Name())
	}

	ctx := context.Background()
	opts := entity.GenerateOptions{MaxTokens: 200, Temperature: 0.2}

	out1, err := provider.Generate(ctx, "system", "user 1", opts)
	if err != nil {
		t.Fatalf("Generate 1: %v", err)
	}
	out2, err := provider.Generate(ctx, "system", "user 2", opts)
	if err != nil {
		t.Fatalf("Generate 2 (cached token): %v", err)
	}
	if oauthCalls.Load() != 1 {
		t.Fatalf("oauthCalls after 2 cached requests = %d, want 1", oauthCalls.Load())
	}
	if out1.FallbackUsed || out2.FallbackUsed {
		t.Fatal("expected FallbackUsed=false")
	}
	if out1.TokensIn != 42 || out1.TokensOut != 18 || out1.Model != "GigaChat-2" {
		t.Fatalf("unexpected output metrics: %+v", out1)
	}

	// Trigger 401 -> forced token refresh -> single retry succeeds.
	force401Once.Store(true)
	out3, err := provider.Generate(ctx, "", "user 3", opts)
	if err != nil {
		t.Fatalf("Generate 3 after 401 refresh: %v", err)
	}
	if oauthCalls.Load() != 2 {
		t.Fatalf("oauthCalls after 401 refresh = %d, want 2", oauthCalls.Load())
	}
	if chatCalls.Load() != 4 {
		t.Fatalf("chatCalls = %d, want 4", chatCalls.Load())
	}
	if !strings.Contains(out3.Text, "GigaChat") {
		t.Fatalf("unexpected out3.Text: %q", out3.Text)
	}
}

func TestGigaChatCABundleTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/oauth":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tls-token",
				"expires_at":   time.Now().Add(5 * time.Minute).UnixMilli(),
			})
		case "/api/v1/chat/completions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":   "GigaChat-2",
				"choices": []map[string]any{{"message": map[string]string{"content": "TLS OK"}}},
				"usage":   map[string]int{"prompt_tokens": 10, "completion_tokens": 5},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile ca.pem: %v", err)
	}

	// With custom CA bundle, httputil.NewClient trusts the test TLS server certificate.
	providerWithCA, err := NewGigaChatProvider(Config{
		GigaChatCredentials: "dXNlcjpzZWNyZXQ=",
		GigaChatOAuthURL:    srv.URL + "/api/v2/oauth",
		GigaChatBaseURL:     srv.URL + "/api/v1",
		GigaChatCABundle:    caPath,
		Timeout:             5 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("NewGigaChatProvider with CA: %v", err)
	}
	out, err := providerWithCA.Generate(context.Background(), "sys", "hello", entity.GenerateOptions{})
	if err != nil {
		t.Fatalf("Generate over TLS with CA bundle: %v", err)
	}
	if out.Text != "TLS OK" || out.FallbackUsed {
		t.Fatalf("unexpected TLS output: %+v", out)
	}

	// Without CA bundle, TLS verification fails and NewProvider degrades to extractive fallback.
	var logBuf bytes.Buffer
	wrapped := NewProvider(Config{
		Provider:            "gigachat",
		GigaChatCredentials: "dXNlcjpzZWNyZXQ=",
		GigaChatOAuthURL:    srv.URL + "/api/v2/oauth",
		GigaChatBaseURL:     srv.URL + "/api/v1",
		Timeout:             2 * time.Second,
		Logger:              logger.New("warn", &logBuf),
	}, nil)

	fbOut, err := wrapped.Generate(context.Background(), "sys", "[Doc, v1, p.1] Безопасный фрагмент.", entity.GenerateOptions{})
	if err != nil {
		t.Fatalf("wrapped.Generate without CA: %v", err)
	}
	if !fbOut.FallbackUsed || fbOut.Model != "extractive" {
		t.Fatalf("expected extractive fallback on TLS error, got %+v", fbOut)
	}
	if !strings.Contains(fbOut.Text, "Безопасный фрагмент") {
		t.Fatalf("expected extracted context in fallback output, got %q", fbOut.Text)
	}

	// Missing CA file at construction time also degrades cleanly via NewProvider.
	missingCA := NewProvider(Config{
		Provider:         "gigachat",
		GigaChatCABundle: filepath.Join(t.TempDir(), "does-not-exist.pem"),
		Logger:           logger.New("warn", &logBuf),
	}, nil)
	if missingCA.Name() != "extractive" {
		t.Fatalf("expected extractive provider on invalid CA path, got %q", missingCA.Name())
	}
}

func TestOpenAICompatMockAndJSONMode(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sk-test-mock-1234567890123456" {
			t.Errorf("Authorization = %q", got)
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}

		var reqBody map[string]any
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		rf, ok := reqBody["response_format"].(map[string]any)
		if !ok || rf["type"] != "json_object" {
			t.Errorf("expected response_format.type=json_object, got %v", reqBody["response_format"])
		}

		if attempts.Add(1) == 1 {
			http.Error(w, "temporary overload", http.StatusServiceUnavailable)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "qwen2.5:7b",
			"choices": []map[string]any{
				{"message": map[string]string{"content": `{"ok":true}`}},
			},
			"usage": map[string]int{
				"prompt_tokens":     25,
				"completion_tokens": 9,
			},
		})
	}))
	defer srv.Close()

	provider, err := NewOpenAIProvider(Config{
		OpenAIBaseURL: srv.URL + "/v1",
		OpenAIAPIKey:  "Bearer sk-test-mock-1234567890123456",
		OpenAIModel:   "qwen2.5:7b",
		Timeout:       5 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("NewOpenAIProvider: %v", err)
	}
	if provider.Name() != "openai_compat" {
		t.Fatalf("Name() = %q, want openai_compat", provider.Name())
	}

	out, err := provider.Generate(context.Background(), "Return JSON", "Question?", entity.GenerateOptions{
		MaxTokens:   128,
		Temperature: 0.1,
		JSONMode:    true,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2 (1 retry after 503)", attempts.Load())
	}
	if out.Text != `{"ok":true}` || out.Model != "qwen2.5:7b" || out.TokensIn != 25 || out.TokensOut != 9 || out.FallbackUsed {
		t.Fatalf("unexpected OpenAI output: %+v", out)
	}
}

func TestOpenAICompatErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("mode") {
		case "empty":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[]}`))
		case "badjson":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{broken`))
		default:
			http.Error(w, "bad request", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	for _, mode := range []string{"400", "empty", "badjson"} {
		p, err := NewOpenAIProvider(Config{
			OpenAIBaseURL: srv.URL + "/v1?mode=" + mode,
			OpenAIModel:   "m",
		}, srv.Client())
		if err != nil {
			t.Fatalf("NewOpenAIProvider(%s): %v", mode, err)
		}
		if _, err := p.Generate(context.Background(), "", "hi", entity.GenerateOptions{}); err == nil {
			t.Fatalf("expected error for mode=%s", mode)
		}
	}
}

func TestFallbackOnUpstreamFailureAndNone(t *testing.T) {
	// 1. LLM_PROVIDER=none and unknown provider -> ExtractiveProvider.
	for _, prov := range []string{"", "none", "unknown-provider"} {
		p := NewProvider(Config{Provider: prov}, nil)
		if p.Name() != "extractive" {
			t.Fatalf("NewProvider(%q).Name() = %q, want extractive", prov, p.Name())
		}
		out, err := p.Generate(context.Background(), "sys", "[Doc, v1, p.2] Факт из документа.", entity.GenerateOptions{})
		if err != nil {
			t.Fatalf("Generate(%q): %v", prov, err)
		}
		if !out.FallbackUsed || out.Model != "extractive" {
			t.Fatalf("expected extractive fallback for %q, got %+v", prov, out)
		}
	}

	// 2. Empty GIGACHAT_CREDENTIALS -> runtime fallback without error or secret leak.
	var logBuf bytes.Buffer
	giga := NewProvider(Config{
		Provider: "gigachat",
		Logger:   logger.New("warn", &logBuf),
	}, nil)
	if giga.Name() != "gigachat" {
		t.Fatalf("expected primary name gigachat, got %q", giga.Name())
	}
	out, err := giga.Generate(context.Background(), "sys", "[Policy, v3, p.5] Правило хранения логов.", entity.GenerateOptions{})
	if err != nil {
		t.Fatalf("expected nil error on missing credentials fallback, got %v", err)
	}
	if !out.FallbackUsed || out.Model != "extractive" || !strings.Contains(out.Text, "[Policy, v3, p.5]") {
		t.Fatalf("unexpected fallback output: %+v", out)
	}

	// 3. OpenAI HTTP 500 -> runtime fallback, no secrets in logs.
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}))
	defer srv500.Close()

	logBuf.Reset()
	const secretKey = "sk-ant-secretvalue1234567890abcdef"
	oai := NewProvider(Config{
		Provider:      "openai_compat",
		OpenAIBaseURL: srv500.URL + "/v1",
		OpenAIAPIKey:  secretKey,
		OpenAIModel:   "qwen2.5:7b",
		Logger:        logger.New("warn", &logBuf),
	}, srv500.Client())
	out500, err := oai.Generate(context.Background(), "sys", "[Reg, v1, p.1] Текст регламента.", entity.GenerateOptions{})
	if err != nil {
		t.Fatalf("expected nil error on HTTP 500 fallback, got %v", err)
	}
	if !out500.FallbackUsed || out500.Model != "extractive" {
		t.Fatalf("expected extractive fallback on HTTP 500, got %+v", out500)
	}
	if strings.Contains(logBuf.String(), secretKey) {
		t.Fatal("secret API key leaked into logs")
	}

	// 4. Context cancellation propagates instead of falling back.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := oai.Generate(canceledCtx, "sys", "text", entity.GenerateOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// 5. Nil FallbackProvider / nil primary edge cases.
	var nilFB *FallbackProvider
	if nilFB.Name() != "extractive" {
		t.Fatalf("nil FallbackProvider Name() = %q", nilFB.Name())
	}
	nilOut, err := nilFB.Generate(context.Background(), "", "Просто фрагмент", entity.GenerateOptions{})
	if err != nil || !nilOut.FallbackUsed {
		t.Fatalf("nil FallbackProvider Generate failed: %+v, err=%v", nilOut, err)
	}
	noPrimary := NewFallbackProvider(nil, nil, nil)
	if noPrimary.Name() != "extractive" {
		t.Fatalf("noPrimary Name() = %q", noPrimary.Name())
	}
	noPrimOut, err := noPrimary.Generate(context.Background(), "", "Фрагмент", entity.GenerateOptions{})
	if err != nil || !noPrimOut.FallbackUsed {
		t.Fatalf("noPrimary Generate failed: %+v, err=%v", noPrimOut, err)
	}
}

func TestExtractiveProviderAndBuildAnswer(t *testing.T) {
	page3 := 3
	hits := []entity.RetrieveHit{
		{
			DocumentID:   "doc-1",
			DocumentName: "Doc",
			VersionNum:   2,
			PageNumber:   &page3,
			SectionPath:  "1.2 Доступ",
			Text:         "Доступ выдаётся по принципу наименьших привилегий.",
		},
		{
			DocumentID:   "doc-2",
			DocumentName: "Guide",
			VersionNum:   1,
			Text:         "Все токены маскируются на лету.",
		},
		{
			DocumentID:   "doc-empty",
			DocumentName: "Empty",
			VersionNum:   1,
			Text:         "   ",
		},
	}

	sys, usr := FormatContextPrompt("Как выдаётся доступ?", hits)
	if !strings.Contains(sys, "RAG Hub") {
		t.Fatalf("unexpected system prompt: %q", sys)
	}
	if !strings.Contains(usr, "[Doc, v2, p.3]") || !strings.Contains(usr, "[Guide, v1]") {
		t.Fatalf("missing citations in user prompt: %q", usr)
	}

	ext := NewExtractiveProvider()
	out, err := ext.Generate(context.Background(), sys, usr, entity.GenerateOptions{MaxTokens: 20})
	if err != nil {
		t.Fatalf("ExtractiveProvider.Generate: %v", err)
	}
	if !out.FallbackUsed || out.Model != "extractive" {
		t.Fatalf("unexpected metadata: %+v", out)
	}
	if !strings.Contains(out.Text, "[Doc, v2, p.3]") {
		t.Fatalf("expected citation in extracted text, got %q", out.Text)
	}

	// Empty hits -> no-answer message.
	_, emptyUsr := FormatContextPrompt("Что-то неизвестное", nil)
	emptyOut, err := ext.Generate(context.Background(), sys, emptyUsr, entity.GenerateOptions{})
	if err != nil {
		t.Fatalf("ExtractiveProvider.Generate empty: %v", err)
	}
	if emptyOut.Text != noAnswerText {
		t.Fatalf("emptyOut.Text = %q, want %q", emptyOut.Text, noAnswerText)
	}

	built := BuildExtractiveAnswer("Как выдаётся доступ?", hits)
	if !built.FallbackUsed || built.Model != "extractive" {
		t.Fatalf("unexpected BuildExtractiveAnswer metadata: %+v", built)
	}
	if !strings.Contains(built.Text, "[Doc, v2, p.3]") || !strings.Contains(built.Text, "[Guide, v1]") {
		t.Fatalf("BuildExtractiveAnswer missing citations: %q", built.Text)
	}

	builtEmpty := BuildExtractiveAnswer("Пусто", nil)
	if builtEmpty.Text != noAnswerText || !builtEmpty.FallbackUsed || builtEmpty.Model != "extractive" {
		t.Fatalf("unexpected builtEmpty: %+v", builtEmpty)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("LLM_PROVIDER", "openai_compat")
	t.Setenv("GIGACHAT_CREDENTIALS", "abc==")
	t.Setenv("GIGACHAT_SCOPE", "GIGACHAT_API_B2B")
	t.Setenv("GIGACHAT_MODEL", "GigaChat-Max")
	t.Setenv("GIGACHAT_CA_BUNDLE", "/custom/ca.pem")
	t.Setenv("OPENAI_BASE_URL", "http://127.0.0.1:11434/v1")
	t.Setenv("OPENAI_API_KEY", "ollama")
	t.Setenv("OPENAI_MODEL", "llama3.1:8b")

	cfg := ConfigFromEnv(nil)
	if cfg.Provider != "openai_compat" ||
		cfg.GigaChatCredentials != "abc==" ||
		cfg.GigaChatScope != "GIGACHAT_API_B2B" ||
		cfg.GigaChatModel != "GigaChat-Max" ||
		cfg.GigaChatCABundle != "/custom/ca.pem" ||
		cfg.OpenAIBaseURL != "http://127.0.0.1:11434/v1" ||
		cfg.OpenAIAPIKey != "ollama" ||
		cfg.OpenAIModel != "llama3.1:8b" {
		t.Fatalf("unexpected ConfigFromEnv: %+v", cfg)
	}

	// Empty GIGACHAT_CA_BUNDLE resolves either existing cert or "".
	t.Setenv("GIGACHAT_CA_BUNDLE", "")
	resolved := resolveCABundle("")
	if resolved != "" && resolved != containerCABundlePath && resolved != localCABundlePath {
		t.Fatalf("unexpected resolved CA bundle: %q", resolved)
	}
}
