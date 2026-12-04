//go:build e2e

package e2e_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultE2EURL         = "http://127.0.0.1:8080"
	defaultE2EDatabaseURL = "postgres://raghub:raghub_secret@127.0.0.1:55432/raghub?sslmode=disable"
	defaultAdminEmail     = "admin@raghub.local"
	defaultAdminPassword  = "AdminPass123!"
)

type e2eConfig struct {
	BaseURL       string
	DatabaseURL   string
	AdminEmail    string
	AdminPassword string
	ExpectVector  string // auto | true | false
	SkipDB        bool
}

func loadE2EConfig() e2eConfig {
	return e2eConfig{
		BaseURL:       strings.TrimRight(envDefault("RAGHUB_E2E_URL", defaultE2EURL), "/"),
		DatabaseURL:   envDefault("RAGHUB_E2E_DATABASE_URL", defaultE2EDatabaseURL),
		AdminEmail:    envDefault("RAGHUB_E2E_ADMIN_EMAIL", defaultAdminEmail),
		AdminPassword: envDefault("RAGHUB_E2E_ADMIN_PASSWORD", defaultAdminPassword),
		ExpectVector:  strings.ToLower(envDefault("RAGHUB_E2E_EXPECT_VECTOR", "auto")),
		SkipDB:        strings.EqualFold(os.Getenv("RAGHUB_E2E_SKIP_DB"), "true"),
	}
}

func envDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

type authCreds struct {
	BearerJWT    string
	APIKey       string
	UserID       string
	ClientID     string
	Origin       string
	ExtraHeaders map[string]string
}

func credsJWT(jwt string) authCreds {
	return authCreds{BearerJWT: jwt}
}

func credsAgent(apiKey, userID, clientID string) authCreds {
	return authCreds{APIKey: apiKey, UserID: userID, ClientID: clientID}
}

type httpResp struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Elapsed    time.Duration
}

type e2eClient struct {
	baseURL    string
	http       *http.Client
	streamHTTP *http.Client
}

func newE2EClient(baseURL string) *e2eClient {
	return &e2eClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		http:       &http.Client{Timeout: 30 * time.Second},
		streamHTTP: &http.Client{Timeout: 0},
	}
}

func (c *e2eClient) doJSON(ctx context.Context, method, path string, creds authCreds, payload any) (httpResp, error) {
	var bodyBytes []byte
	if payload != nil {
		switch v := payload.(type) {
		case string:
			bodyBytes = []byte(v)
		case []byte:
			bodyBytes = v
		default:
			var err error
			bodyBytes, err = json.Marshal(payload)
			if err != nil {
				return httpResp{}, fmt.Errorf("marshal request: %w", err)
			}
		}
	}
	ct := ""
	if len(bodyBytes) > 0 {
		ct = "application/json"
	}
	return c.doRaw(ctx, method, path, creds, ct, bodyBytes)
}

func (c *e2eClient) doRaw(ctx context.Context, method, path string, creds authCreds, contentType string, body []byte) (httpResp, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return httpResp{}, fmt.Errorf("new request: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	applyAuthHeaders(req, creds)

	start := time.Now()
	resp, err := c.http.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return httpResp{Elapsed: elapsed}, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return httpResp{StatusCode: resp.StatusCode, Headers: resp.Header, Elapsed: elapsed}, err
	}
	return httpResp{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       respBytes,
		Elapsed:    elapsed,
	}, nil
}

func (c *e2eClient) doMultipart(
	ctx context.Context,
	path string,
	creds authCreds,
	fields map[string][]string,
	fileField string,
	filename string,
	fileMIME string,
	fileBytes []byte,
) (httpResp, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, vals := range fields {
		for _, v := range vals {
			if err := mw.WriteField(k, v); err != nil {
				return httpResp{}, err
			}
		}
	}
	if fileField != "" {
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, escapeQuotes(fileField), escapeQuotes(filename)))
		if fileMIME != "" {
			h.Set("Content-Type", fileMIME)
		} else {
			h.Set("Content-Type", "application/octet-stream")
		}
		part, err := mw.CreatePart(h)
		if err != nil {
			return httpResp{}, err
		}
		if _, err := part.Write(fileBytes); err != nil {
			return httpResp{}, err
		}
	}
	if err := mw.Close(); err != nil {
		return httpResp{}, err
	}
	return c.doRaw(ctx, http.MethodPost, path, creds, mw.FormDataContentType(), buf.Bytes())
}

func escapeQuotes(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

func applyAuthHeaders(req *http.Request, creds authCreds) {
	if creds.BearerJWT != "" {
		req.Header.Set("Authorization", "Bearer "+creds.BearerJWT)
	}
	if creds.APIKey != "" {
		req.Header.Set("X-API-Key", creds.APIKey)
	}
	if creds.UserID != "" {
		req.Header.Set("X-User-ID", creds.UserID)
	}
	if creds.ClientID != "" {
		req.Header.Set("X-Client-ID", creds.ClientID)
	}
	if creds.Origin != "" {
		req.Header.Set("Origin", creds.Origin)
	}
	for k, v := range creds.ExtraHeaders {
		req.Header.Set(k, v)
	}
}

// --- SSE Subscriber ---

type sseEvent struct {
	Event string
	Data  string
	ID    string
}

type sseSubscriber struct {
	Events <-chan sseEvent
	Err    <-chan error
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (s *sseSubscriber) Close() {
	s.cancel()
	s.wg.Wait()
}

func (c *e2eClient) openSSE(parentCtx context.Context, path string, creds authCreds) (*sseSubscriber, int, http.Header, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		cancel()
		return nil, 0, nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	applyAuthHeaders(req, creds)

	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		cancel()
		return nil, 0, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		return nil, resp.StatusCode, resp.Header, fmt.Errorf("unexpected SSE status %d", resp.StatusCode)
	}

	evCh := make(chan sseEvent, 64)
	errCh := make(chan error, 1)
	sub := &sseSubscriber{
		Events: evCh,
		Err:    errCh,
		cancel: cancel,
	}
	sub.wg.Add(1)
	go func() {
		defer sub.wg.Done()
		defer resp.Body.Close()
		defer close(evCh)
		defer close(errCh)

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		var cur sseEvent
		var dataLines []string

		flush := func() {
			if cur.Event != "" || len(dataLines) > 0 || cur.ID != "" {
				cur.Data = strings.Join(dataLines, "\n")
				select {
				case evCh <- cur:
				case <-ctx.Done():
				}
			}
			cur = sseEvent{}
			dataLines = nil
		}

		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				flush()
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				cur.Event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			} else if strings.HasPrefix(line, "id:") {
				cur.ID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			}
		}
		if err := scanner.Err(); err != nil && ctx.Err() == nil {
			errCh <- err
		}
	}()
	return sub, resp.StatusCode, resp.Header, nil
}

// --- MCP Streamable HTTP JSON-RPC 2.0 Client ---

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type mcpClient struct {
	http *e2eClient
}

func (m *mcpClient) callRPC(ctx context.Context, creds authCreds, sessionID string, id any, method string, params any) (httpResp, rpcResponse, error) {
	reqBody := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if id != nil {
		reqBody["id"] = id
	}
	if params != nil {
		reqBody["params"] = params
	}
	c := creds
	c.ExtraHeaders = copyHeaderMap(creds.ExtraHeaders)
	c.ExtraHeaders["Accept"] = "application/json, text/event-stream"
	if sessionID != "" {
		c.ExtraHeaders["Mcp-Session-Id"] = sessionID
	}
	resp, err := m.http.doJSON(ctx, http.MethodPost, "/mcp", c, reqBody)
	if err != nil {
		return resp, rpcResponse{}, err
	}
	var rpc rpcResponse
	if len(bytes.TrimSpace(resp.Body)) > 0 {
		if err := json.Unmarshal(resp.Body, &rpc); err != nil {
			return resp, rpcResponse{}, fmt.Errorf("decode MCP JSON-RPC response: %w; body=%s", err, truncateStr(string(resp.Body), 300))
		}
	}
	return resp, rpc, nil
}

func (m *mcpClient) initialize(ctx context.Context, creds authCreds) (httpResp, string, map[string]any, *rpcError, error) {
	resp, rpc, err := m.callRPC(ctx, creds, "", 1, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "e2e-test-client",
			"version": "1.0.0",
		},
	})
	if err != nil {
		return resp, "", nil, nil, err
	}
	sid := resp.Headers.Get("Mcp-Session-Id")
	var res map[string]any
	if len(rpc.Result) > 0 {
		if err := json.Unmarshal(rpc.Result, &res); err != nil {
			return resp, sid, nil, rpc.Error, fmt.Errorf("decode MCP initialize result: %w", err)
		}
	}
	return resp, sid, res, rpc.Error, nil
}

func (m *mcpClient) notificationsInitialized(ctx context.Context, creds authCreds, sessionID string) (httpResp, error) {
	c := creds
	c.ExtraHeaders = copyHeaderMap(creds.ExtraHeaders)
	c.ExtraHeaders["Accept"] = "application/json, text/event-stream"
	if sessionID != "" {
		c.ExtraHeaders["Mcp-Session-Id"] = sessionID
	}
	return m.http.doJSON(ctx, http.MethodPost, "/mcp", c, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
}

func (m *mcpClient) toolsList(ctx context.Context, creds authCreds, sessionID string) (httpResp, []map[string]any, *rpcError, error) {
	resp, rpc, err := m.callRPC(ctx, creds, sessionID, 2, "tools/list", map[string]any{})
	if err != nil {
		return resp, nil, nil, err
	}
	var parsed struct {
		Tools []map[string]any `json:"tools"`
	}
	if len(rpc.Result) > 0 {
		if err := json.Unmarshal(rpc.Result, &parsed); err != nil {
			return resp, nil, rpc.Error, fmt.Errorf("decode MCP tools/list result: %w", err)
		}
	}
	return resp, parsed.Tools, rpc.Error, nil
}

func (m *mcpClient) toolsCall(ctx context.Context, creds authCreds, sessionID, name string, args map[string]any) (httpResp, rpcResponse, map[string]any, string, bool, error) {
	if args == nil {
		args = map[string]any{}
	}
	resp, rpc, err := m.callRPC(ctx, creds, sessionID, 3, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if err != nil {
		return resp, rpc, nil, "", false, err
	}
	var res map[string]any
	if len(rpc.Result) > 0 {
		if err := json.Unmarshal(rpc.Result, &res); err != nil {
			return resp, rpc, nil, "", false, fmt.Errorf("decode MCP tools/call result: %w", err)
		}
	}
	isErr := boolVal(res, "isError")
	var textParts []string
	if content, ok := res["content"].([]any); ok {
		for _, item := range content {
			if mItem, ok := item.(map[string]any); ok {
				if t, ok := mItem["text"].(string); ok {
					textParts = append(textParts, t)
				}
			}
		}
	}
	return resp, rpc, res, strings.Join(textParts, "\n"), isErr, nil
}

func copyHeaderMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src)+2)
	for k, v := range src {
		out[k] = v
	}
	return out
}

// --- Password & Synthetic Document Builders ---

func hashPasswordPBKDF2(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 100000, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2_sha256$100000$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func buildTwoPagePDF(page1Lines, page2Lines []string) []byte {
	stream1 := buildPDFTextStream(page1Lines)
	stream2 := buildPDFTextStream(page2Lines)

	objs := []string{
		"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
		"2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n",
		"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
		"4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 7 0 R >>\nendobj\n",
		"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
		fmt.Sprintf("6 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(stream1), stream1),
		fmt.Sprintf("7 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(stream2), stream2),
	}

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs)+1)
	for i, obj := range objs {
		offsets[i+1] = buf.Len()
		buf.WriteString(obj)
	}
	xrefOffset := buf.Len()
	buf.WriteString(fmt.Sprintf("xref\n0 %d\n", len(objs)+1))
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= len(objs); i++ {
		buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}
	buf.WriteString(fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xrefOffset))
	return buf.Bytes()
}

func buildPDFTextStream(lines []string) string {
	var b strings.Builder
	b.WriteString("BT\n/F1 12 Tf\n72 720 Td\n")
	for i, line := range lines {
		if i > 0 {
			b.WriteString("0 -18 Td\n")
		}
		esc := strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`).Replace(line)
		b.WriteString("(")
		b.WriteString(esc)
		b.WriteString(") Tj\n")
	}
	b.WriteString("ET")
	return b.String()
}

func buildMinimalDOCX(heading, body string, table [][]string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	files := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`,
		"word/_rels/document.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`,
		"word/styles.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/></w:style>
</w:styles>`,
		"word/document.xml": buildDOCXDocumentXML(heading, body, table),
	}

	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(w, content); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildDOCXDocumentXML(heading, body string, table [][]string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)
	if heading != "" {
		b.WriteString(`<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>`)
		_ = xml.EscapeText(&b, []byte(heading))
		b.WriteString(`</w:t></w:r></w:p>`)
	}
	if body != "" {
		b.WriteString(`<w:p><w:r><w:t>`)
		_ = xml.EscapeText(&b, []byte(body))
		b.WriteString(`</w:t></w:r></w:p>`)
	}
	if len(table) > 0 {
		b.WriteString(`<w:tbl>`)
		for _, row := range table {
			b.WriteString(`<w:tr>`)
			for _, cell := range row {
				b.WriteString(`<w:tc><w:p><w:r><w:t>`)
				_ = xml.EscapeText(&b, []byte(cell))
				b.WriteString(`</w:t></w:r></w:p></w:tc>`)
			}
			b.WriteString(`</w:tr>`)
		}
		b.WriteString(`</w:tbl>`)
	}
	b.WriteString(`</w:body></w:document>`)
	return b.String()
}

// --- Out-of-Band DB Helper ---

type e2eDB struct {
	pool *pgxpool.Pool
}

func openE2EDB(ctx context.Context, cfg e2eConfig) (*e2eDB, error) {
	if cfg.SkipDB {
		return nil, nil
	}
	connCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(connCtx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(connCtx); err != nil {
		pool.Close()
		return nil, err
	}
	return &e2eDB{pool: pool}, nil
}

func (d *e2eDB) Close() {
	if d != nil && d.pool != nil {
		d.pool.Close()
	}
}

func (d *e2eDB) ensureAdminSeeded(ctx context.Context, email, password string) error {
	if d == nil || d.pool == nil {
		return fmt.Errorf("db pool unavailable for admin bootstrap")
	}
	hash, err := hashPasswordPBKDF2(password)
	if err != nil {
		return err
	}
	adminID := uuid.NewString()
	_, err = d.pool.Exec(ctx, `
		INSERT INTO users (id, email, full_name, password_hash, is_active)
		VALUES ($1::uuid, $2, 'E2E Bootstrap Admin', $3, TRUE)
		ON CONFLICT (email) DO NOTHING`,
		adminID, email, hash)
	if err != nil {
		return fmt.Errorf("insert admin user: %w", err)
	}
	_, err = d.pool.Exec(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		SELECT u.id, r.id
		FROM users u, roles r
		WHERE lower(u.email) = lower($1) AND r.name = 'platform_admin'
		ON CONFLICT DO NOTHING`, email)
	if err != nil {
		return fmt.Errorf("assign platform_admin role: %w", err)
	}
	return nil
}

func (d *e2eDB) assertZeroSecretLeak(t *testing.T, secrets ...string) {
	t.Helper()
	if d == nil || d.pool == nil {
		t.Skip("DB zero-leak assertion requires RAGHUB_E2E_DATABASE_URL; do not use RAGHUB_E2E_SKIP_DB for full security verification")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, sec := range secrets {
		if strings.TrimSpace(sec) == "" {
			continue
		}
		like := "%" + sec + "%"
		queries := []struct {
			table string
			sql   string
		}{
			{"audit_requests", `SELECT COUNT(*) FROM audit_requests WHERE COALESCE(query_text_redacted, '') LIKE $1 OR COALESCE(feedback_comment, '') LIKE $1 OR COALESCE(deny_reason, '') LIKE $1`},
			{"document_usage_events", `SELECT COUNT(*) FROM document_usage_events WHERE document_title_snapshot LIKE $1`},
			{"security_alerts", `SELECT COUNT(*) FROM security_alerts WHERE summary LIKE $1 OR details_json::text LIKE $1`},
			{"config_audit_logs", `SELECT COUNT(*) FROM config_audit_logs WHERE diff_json::text LIKE $1`},
			{"entities", `SELECT COUNT(*) FROM entities WHERE canonical_name LIKE $1 OR description LIKE $1`},
		}
		for _, q := range queries {
			var cnt int
			if err := d.pool.QueryRow(ctx, q.sql, like).Scan(&cnt); err != nil {
				t.Fatalf("db leak check %s failed: %v", q.table, err)
			}
			if cnt > 0 {
				t.Fatalf("ZERO-LEAK VIOLATION: raw secret %q found in %s (%d rows)", sec, q.table, cnt)
			}
		}
	}
}

// --- JSON & Assertion Helpers ---

func mustStatus(t *testing.T, resp httpResp, want ...int) {
	t.Helper()
	for _, w := range want {
		if resp.StatusCode == w {
			return
		}
	}
	t.Fatalf("unexpected HTTP status %d (want %v); body=%s", resp.StatusCode, want, truncateStr(string(resp.Body), 600))
}

func mustJSONMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("invalid JSON object: %v; body=%s", err, truncateStr(string(body), 600))
	}
	return m
}

func assertErrorCode(t *testing.T, resp httpResp, wantStatus int, wantCodeSubstr string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("expected HTTP %d (%s), got %d; body=%s", wantStatus, wantCodeSubstr, resp.StatusCode, truncateStr(string(resp.Body), 500))
	}
	if wantCodeSubstr != "" && !strings.Contains(string(resp.Body), wantCodeSubstr) {
		t.Fatalf("expected error body to contain %q, got %s", wantCodeSubstr, truncateStr(string(resp.Body), 500))
	}
}

func assertNoSecrets(t *testing.T, label, payload string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(payload, s) {
			t.Fatalf("%s: raw secret %q leaked in output: %s", label, s, truncateStr(payload, 500))
		}
	}
}

func assertUUID(t *testing.T, label, val string) {
	t.Helper()
	if _, err := uuid.Parse(val); err != nil {
		t.Fatalf("%s: expected valid UUID, got %q (%v)", label, val, err)
	}
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
}

func boolVal(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	v, _ := m[key].(bool)
	return v
}

func floatVal(m map[string]any, key string) float64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case json.Number:
		f, _ := v.Float64()
		return f
	default:
		return 0
	}
}

func intVal(m map[string]any, key string) int {
	return int(floatVal(m, key))
}

func mapVal(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

func sliceMapVal(m map[string]any, key string) []map[string]any {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if mm, ok := item.(map[string]any); ok {
			out = append(out, mm)
		}
	}
	return out
}

func sliceStrVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func extractDocID(m map[string]any) string {
	if id := strVal(m, "id"); id != "" {
		return id
	}
	if doc := mapVal(m, "document"); doc != nil {
		return strVal(doc, "id")
	}
	return ""
}

func extractAuditRecord(m map[string]any) map[string]any {
	if rec := mapVal(m, "record"); rec != nil {
		return rec
	}
	return m
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}

func parseMetricsCounter(metricsText, metricPrefix string) float64 {
	var total float64
	for _, line := range strings.Split(metricsText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, metricPrefix) {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseFloat(fields[len(fields)-1], 64); err == nil {
					total += v
				}
			}
		}
	}
	return total
}
