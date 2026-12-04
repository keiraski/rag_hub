package mcp

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"rag-hub/internal/domain/entity"
)

const defaultSessionTTL = 30 * time.Minute

type mcpSession struct {
	ID              string
	UserID          string
	AgentID         string
	ProtocolVersion string
	LastSeen        time.Time
}

type sessionStore struct {
	mu       sync.RWMutex
	sessions map[string]mcpSession
	ttl      time.Duration
}

func newSessionStore() *sessionStore {
	return &sessionStore{
		sessions: make(map[string]mcpSession),
		ttl:      defaultSessionTTL,
	}
}

func (s *sessionStore) create(userID, agentID, protocol string) string {
	id := uuid.NewString()
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	for k, sess := range s.sessions {
		if now.Sub(sess.LastSeen) > s.ttl {
			delete(s.sessions, k)
		}
	}
	s.sessions[id] = mcpSession{
		ID:              id,
		UserID:          userID,
		AgentID:         agentID,
		ProtocolVersion: protocol,
		LastSeen:        now,
	}
	return id
}

func (s *sessionStore) lookup(id string) (mcpSession, bool) {
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return mcpSession{}, false
	}
	if now.Sub(sess.LastSeen) > s.ttl {
		delete(s.sessions, id)
		return mcpSession{}, false
	}
	sess.LastSeen = now
	s.sessions[id] = sess
	return sess, true
}

func (h *Handler) originAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	if strings.EqualFold(parsed.Host, r.Host) {
		return true
	}
	if isLoopbackHost(parsed.Hostname()) {
		return true
	}
	for _, allowed := range h.deps.AllowedOrigins {
		trimmed := strings.TrimRight(strings.TrimSpace(allowed), "/")
		if trimmed == "" {
			continue
		}
		if strings.EqualFold(trimmed, strings.TrimRight(origin, "/")) || strings.EqualFold(trimmed, parsed.Host) {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (h *Handler) resolveSession(
	w http.ResponseWriter,
	r *http.Request,
	actor entity.ActingUser,
	req rpcRequest,
) (string, string, bool) {
	if req.Method == "initialize" {
		protocol := negotiateInitializeProtocol(req.Params)
		sid := h.sessions.create(actor.UserID, actor.AgentID, protocol)
		return protocol, sid, true
	}

	sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	hdrProto := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	if hdrProto != "" && !isSupportedProtocol(hdrProto) {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32600, "Unsupported MCP-Protocol-Version")
		return "", "", false
	}

	if sid == "" {
		protocol := hdrProto
		if protocol == "" {
			protocol = ProtocolVersion20250618
		}
		return protocol, "", true
	}

	sess, ok := h.sessions.lookup(sid)
	if !ok {
		writeRPCError(w, http.StatusNotFound, req.ID, -32000, "Unknown or expired MCP session")
		return "", "", false
	}
	if sess.UserID != actor.UserID || sess.AgentID != actor.AgentID {
		writeRPCError(w, http.StatusForbidden, req.ID, -32000, "MCP session principal mismatch")
		return "", "", false
	}
	protocol := sess.ProtocolVersion
	if hdrProto != "" {
		protocol = hdrProto
	}
	return protocol, sid, true
}

func (h *Handler) handleInitialize(w http.ResponseWriter, _ entity.ActingUser, req rpcRequest) {
	protocol := negotiateInitializeProtocol(req.Params)
	result := map[string]any{
		"protocolVersion": protocol,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    "rag-hub",
			"version": "1.0.0",
		},
	}
	writeRPCResult(w, http.StatusOK, req.ID, result)
}

func negotiateInitializeProtocol(rawParams json.RawMessage) string {
	if len(rawParams) == 0 {
		return ProtocolVersion20250618
	}
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return ProtocolVersion20250618
	}
	if isSupportedProtocol(params.ProtocolVersion) {
		return params.ProtocolVersion
	}
	return ProtocolVersion20250618
}

func isSupportedProtocol(v string) bool {
	return v == ProtocolVersion20250326 || v == ProtocolVersion20250618
}
