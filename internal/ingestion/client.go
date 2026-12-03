package ingestion

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/httputil"
)

// Client calls the internal Python ingestion-worker over HTTP.
type Client struct {
	baseURL     string
	parseClient *http.Client
	fastClient  *http.Client
}

// NewClient initializes a Client with separate timeouts for heavy parsing vs fast embedding/health calls.
func NewClient(baseURL string) (*Client, error) {
	parseHTTP, err := httputil.NewClient(httputil.ClientConfig{Timeout: 120 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("ingestion.NewClient parse: %w", err)
	}
	fastHTTP, err := httputil.NewClient(httputil.ClientConfig{Timeout: 20 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("ingestion.NewClient fast: %w", err)
	}
	return &Client{
		baseURL:     strings.TrimRight(baseURL, "/"),
		parseClient: parseHTTP,
		fastClient:  fastHTTP,
	}, nil
}

// Health queries /health on ingestion-worker.
func (c *Client) Health(ctx context.Context) (entity.WorkerHealth, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/health", nil)
	if err != nil {
		return entity.WorkerHealth{}, fmt.Errorf("ingestion.Health: %w", err)
	}
	resp, err := c.fastClient.Do(req)
	if err != nil {
		return entity.WorkerHealth{}, fmt.Errorf("ingestion.Health: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return entity.WorkerHealth{}, fmt.Errorf("ingestion.Health: status %d", resp.StatusCode)
	}
	var out entity.WorkerHealth
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return entity.WorkerHealth{}, fmt.Errorf("ingestion.Health decode: %w", err)
	}
	return out, nil
}

// ParseAndChunk streams req.Content as multipart/form-data to POST /parse.
func (c *Client) ParseAndChunk(ctx context.Context, req entity.ParseRequest) (entity.ParsedDocument, error) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)

	go writeParseMultipart(pw, mw, req)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/parse", pr)
	if err != nil {
		_ = pr.Close()
		return entity.ParsedDocument{}, fmt.Errorf("ingestion.ParseAndChunk request: %w", err)
	}
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := c.parseClient.Do(httpReq)
	if err != nil {
		return entity.ParsedDocument{}, fmt.Errorf("ingestion.ParseAndChunk do: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return entity.ParsedDocument{}, fmt.Errorf("ingestion.ParseAndChunk status %d: %s", resp.StatusCode, string(rawErr))
	}
	var out entity.ParsedDocument
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return entity.ParsedDocument{}, fmt.Errorf("ingestion.ParseAndChunk decode: %w", err)
	}
	return out, nil
}

func writeParseMultipart(pw *io.PipeWriter, mw *multipart.Writer, req entity.ParseRequest) {
	var err error
	defer func() {
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if closeErr := mw.Close(); closeErr != nil {
			_ = pw.CloseWithError(closeErr)
			return
		}
		_ = pw.Close()
	}()

	if err = writeFormFields(mw, req); err != nil {
		return
	}
	part, createErr := mw.CreateFormFile("file", req.Filename)
	if createErr != nil {
		err = createErr
		return
	}
	_, err = io.Copy(part, req.Content)
}

func writeFormFields(mw *multipart.Writer, req entity.ParseRequest) error {
	patternsJSON, err := json.Marshal(req.SecretPatterns)
	if err != nil {
		return err
	}
	fields := map[string]string{
		"mime_type":       req.MimeType,
		"chunk_size":      strconv.Itoa(positiveOr(req.ChunkSize, 1000)),
		"chunk_overlap":   strconv.Itoa(positiveOr(req.ChunkOverlap, 180)),
		"max_tokens":      strconv.Itoa(positiveOr(req.MaxTokens, 420)),
		"secret_patterns": string(patternsJSON),
	}
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			return err
		}
	}
	return nil
}

// EmbedTexts calls POST /embed with query or passage purpose.
func (c *Client) EmbedTexts(ctx context.Context, texts []string, purpose entity.EmbedPurpose) (entity.EmbedResult, error) {
	if len(texts) == 0 {
		return entity.EmbedResult{}, nil
	}
	if purpose == "" {
		purpose = entity.EmbedPurposePassage
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"texts":   texts,
		"purpose": string(purpose),
	})
	if err != nil {
		return entity.EmbedResult{}, fmt.Errorf("ingestion.EmbedTexts marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/embed", bytes.NewReader(bodyBytes))
	if err != nil {
		return entity.EmbedResult{}, fmt.Errorf("ingestion.EmbedTexts request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httputil.DoWithRetry(ctx, c.fastClient, req, 2)
	if err != nil {
		return entity.EmbedResult{}, fmt.Errorf("ingestion.EmbedTexts do: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return entity.EmbedResult{}, fmt.Errorf("ingestion.EmbedTexts status %d: %s", resp.StatusCode, string(rawErr))
	}
	var out entity.EmbedResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return entity.EmbedResult{}, fmt.Errorf("ingestion.EmbedTexts decode: %w", err)
	}
	return out, nil
}

// AnalyzeQuery calls POST /analyze-query to extract lemmatized terms for graph seeding.
func (c *Client) AnalyzeQuery(ctx context.Context, query string) (entity.QueryAnalysis, error) {
	bodyBytes, err := json.Marshal(map[string]string{"query": query})
	if err != nil {
		return entity.QueryAnalysis{}, fmt.Errorf("ingestion.AnalyzeQuery marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/analyze-query", bytes.NewReader(bodyBytes))
	if err != nil {
		return entity.QueryAnalysis{}, fmt.Errorf("ingestion.AnalyzeQuery request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.fastClient.Do(req)
	if err != nil {
		return entity.QueryAnalysis{}, fmt.Errorf("ingestion.AnalyzeQuery do: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return entity.QueryAnalysis{}, fmt.Errorf("ingestion.AnalyzeQuery status %d", resp.StatusCode)
	}
	var out entity.QueryAnalysis
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return entity.QueryAnalysis{}, fmt.Errorf("ingestion.AnalyzeQuery decode: %w", err)
	}
	return out, nil
}

func positiveOr(val, fallback int) int {
	if val <= 0 {
		return fallback
	}
	return val
}
