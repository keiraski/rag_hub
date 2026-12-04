package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/security/alerts"
	"rag-hub/internal/transport/rest"
)

const (
	ProtocolVersion20250326 = "2025-03-26"
	ProtocolVersion20250618 = "2025-06-18"
	maxRequestBodyBytes      = 1 << 20
)

// RetrievalService is implemented by retrieval.Service.
type RetrievalService interface {
	Search(ctx context.Context, actor entity.ActingUser, endpoint string, req entity.RetrieveRequest) (entity.RetrieveResult, error)
	ExploreGraphForActor(ctx context.Context, actor entity.ActingUser, endpoint string, req entity.GraphExploreRequest) (entity.GraphSubgraph, error)
}

// SourceRepository is the read-only source dependency used by list_sources.
type SourceRepository interface {
	ListActive(ctx context.Context) ([]entity.Source, error)
}

// DocumentRepository is the read-only document dependency used by get_document_section.
type DocumentRepository interface {
	GetByID(ctx context.Context, id string) (entity.Document, error)
	GetVersion(ctx context.Context, docID string, versionNum int) (entity.DocumentVersion, error)
}

// DLPRepository loads enabled output rules.
type DLPRepository interface {
	ListEnabled(ctx context.Context) ([]entity.DLPRule, error)
}

// Deps contains the production adapters required by Handler.
type Deps struct {
	Auth           *rest.Authenticator
	Retrieval      RetrievalService
	Sources        SourceRepository
	Documents      DocumentRepository
	Policy         ports.PolicyEngine
	DLPRepo        DLPRepository
	DLP            ports.DLPEngine
	Audit          ports.AuditRecorder
	Alerts         *alerts.Service
	AllowedOrigins []string
	Logger         *slog.Logger
}

// Handler serves the MCP Streamable HTTP endpoint using JSON responses.
type Handler struct {
	deps          Deps
	authenticated http.Handler
	sessions      *sessionStore
}

var _ http.Handler = (*Handler)(nil)

// NewHandler constructs an authenticated MCP handler suitable for mux.Handle("/mcp", h).
func NewHandler(deps Deps) *Handler {
	h := &Handler{deps: deps, sessions: newSessionStore()}
	h.authenticated = http.HandlerFunc(h.serveAuthenticated)
	if deps.Auth != nil {
		h.authenticated = deps.Auth.RequireAuth(h.authenticated)
	}
	return h
}

// ServeHTTP validates transport security before invoking the existing REST authenticator.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeRPCError(w, http.StatusMethodNotAllowed, nil, -32600, "Method not allowed")
		return
	}
	if !h.originAllowed(r) {
		writeRPCError(w, http.StatusForbidden, nil, -32000, "Forbidden origin")
		return
	}
	if !acceptsJSON(r.Header.Get("Accept")) {
		writeRPCError(w, http.StatusNotAcceptable, nil, -32000, "Client must accept application/json")
		return
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		writeRPCError(w, http.StatusUnsupportedMediaType, nil, -32000, "Content-Type must be application/json")
		return
	}
	h.authenticated.ServeHTTP(w, r)
}

func (h *Handler) serveAuthenticated(w http.ResponseWriter, r *http.Request) {
	actor, ok := rest.ActorFromContext(r.Context())
	if !ok || !actor.IsActive {
		writeRPCError(w, http.StatusUnauthorized, nil, -32000, "Authentication required")
		return
	}
	req, err := decodeRPCRequest(w, r)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, rpcErrorCode(err), "Invalid JSON-RPC request")
		return
	}
	if req.isNotification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	protocol, sessionID, ok := h.resolveSession(w, r, actor, req)
	if !ok {
		return
	}
	if sessionID != "" {
		w.Header().Set("Mcp-Session-Id", sessionID)
	}
	w.Header().Set("MCP-Protocol-Version", protocol)
	h.dispatch(w, r, actor, req, protocol)
}

func (h *Handler) dispatch(w http.ResponseWriter, r *http.Request, actor entity.ActingUser, req rpcRequest, protocol string) {
	switch req.Method {
	case "initialize":
		h.handleInitialize(w, actor, req)
	case "ping":
		writeRPCResult(w, http.StatusOK, req.ID, struct{}{})
	case "tools/list":
		writeRPCResult(w, http.StatusOK, req.ID, toolListResult{Tools: toolDefinitions()})
	case "tools/call":
		h.handleToolCall(w, r, actor, req, protocol)
	default:
		writeRPCError(w, http.StatusOK, req.ID, -32601, "Method not found")
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func (r rpcRequest) isNotification() bool {
	return len(r.ID) == 0
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func decodeRPCRequest(w http.ResponseWriter, r *http.Request) (rpcRequest, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return rpcRequest{}, errParse
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return rpcRequest{}, errParse
	}
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcRequest{}, errInvalid
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" || !validRPCID(req.ID) {
		return rpcRequest{}, errInvalid
	}
	return req, nil
}

var (
	errParse   = errors.New("json-rpc parse error")
	errInvalid = errors.New("json-rpc invalid request")
)

func rpcErrorCode(err error) int {
	if errors.Is(err, errParse) {
		return -32700
	}
	return -32600
}

func validRPCID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true
	}
	var value any
	dec := json.NewDecoder(strings.NewReader(string(id)))
	dec.UseNumber()
	if dec.Decode(&value) != nil {
		return false
	}
	switch value.(type) {
	case string, json.Number:
		return true
	default:
		return false
	}
}

func writeRPCResult(w http.ResponseWriter, status int, id json.RawMessage, result any) {
	writeRPCResponse(w, status, rpcResponse{JSONRPC: "2.0", ID: responseID(id), Result: result})
}

func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	writeRPCResponse(w, status, rpcResponse{JSONRPC: "2.0", ID: responseID(id), Error: &rpcError{Code: code, Message: message}})
}

func responseID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func writeRPCResponse(w http.ResponseWriter, status int, response rpcResponse) {
	payload, err := json.Marshal(response)
	if err != nil {
		status = http.StatusOK
		payload = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func acceptsJSON(header string) bool {
	if strings.TrimSpace(header) == "" {
		return true
	}
	for _, item := range strings.Split(header, ",") {
		mediaType := strings.TrimSpace(strings.SplitN(item, ";", 2)[0])
		if mediaType == "*/*" || mediaType == "application/*" || mediaType == "application/json" {
			return true
		}
	}
	return false
}

func isJSONContentType(header string) bool {
	mediaType := strings.TrimSpace(strings.SplitN(header, ";", 2)[0])
	return strings.EqualFold(mediaType, "application/json")
}
