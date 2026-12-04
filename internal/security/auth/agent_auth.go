package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/crypto"
	"rag-hub/pkg/logger"
)

var (
	ErrMissingCredentials = errors.New("auth: missing agent API key or X-User-ID")
	ErrInactivePrincipal  = errors.New("auth: agent or user is inactive")
)

// IsAgentRouteAllowed enforces the strict X-API-Key Allowlist from ARCHITECTURE.md §8.1.
func IsAgentRouteAllowed(method, path string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	p := strings.TrimSpace(path)
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	switch m + " " + p {
	case "POST /v1/retrieve",
		"POST /v1/answer",
		"GET /v1/sources",
		"POST /v1/graph/explore",
		"POST /v1/feedback",
		"POST /mcp":
		return true
	}
	if m == "GET" && strings.HasPrefix(p, "/v1/documents/") {
		rest := strings.TrimPrefix(p, "/v1/documents/")
		return rest != "" && rest != "trash" && !strings.Contains(rest, "/")
	}
	return false
}

// AgentAuthenticator validates X-API-Key + X-User-ID into an ActingUser context.
type AgentAuthenticator struct {
	agents ports.AgentRepository
	users  ports.UserRepository
	log    *slog.Logger
}

// NewAgentAuthenticator constructs an AgentAuthenticator.
func NewAgentAuthenticator(agents ports.AgentRepository, users ports.UserRepository, log *slog.Logger) *AgentAuthenticator {
	return &AgentAuthenticator{agents: agents, users: users, log: log}
}

// Authenticate verifies an external agent API key and active acting user.
func (a *AgentAuthenticator) Authenticate(ctx context.Context, rawAPIKey, userID, clientID string) (entity.ActingUser, error) {
	key := strings.TrimSpace(rawAPIKey)
	uid := strings.TrimSpace(userID)
	if key == "" || uid == "" {
		return entity.ActingUser{}, ErrMissingCredentials
	}
	hash := crypto.SHA256Hex([]byte(key))
	agent, err := a.agents.GetByKeyHash(ctx, hash)
	if err != nil {
		return entity.ActingUser{}, fmt.Errorf("auth.AgentAuthenticator.Authenticate agent: %w", err)
	}
	if !agent.IsActive {
		return entity.ActingUser{}, ErrInactivePrincipal
	}
	user, err := a.users.GetByID(ctx, uid)
	if err != nil {
		return entity.ActingUser{}, fmt.Errorf("auth.AgentAuthenticator.Authenticate user: %w", err)
	}
	if !user.IsActive {
		return entity.ActingUser{}, ErrInactivePrincipal
	}
	if err := a.agents.TouchLastUsed(ctx, agent.ID); err != nil {
		logger.FromContext(ctx, a.log).WarnContext(ctx, "failed to update agent last_used_at", slog.String("agent_id", agent.ID), slog.Any("error", err))
	}
	return entity.ActingUser{
		UserID:         user.ID,
		Roles:          user.Roles,
		IsActive:       true,
		AuthType:       entity.AuthTypeAPIKey,
		AgentID:        agent.ID,
		AgentSourceIDs: agent.AllowedSourceIDs,
		ClientID:       strings.TrimSpace(clientID),
	}, nil
}
