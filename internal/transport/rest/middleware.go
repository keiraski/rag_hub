package rest

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/security/auth"
)

type actorCtxKey struct{}
type jtiCtxKey struct{}

// ActorFromContext extracts the authenticated ActingUser from request context.
func ActorFromContext(ctx context.Context) (entity.ActingUser, bool) {
	actor, ok := ctx.Value(actorCtxKey{}).(entity.ActingUser)
	return actor, ok
}

// SessionJTIFromContext extracts the JWT JTI from request context for logout revocation.
func SessionJTIFromContext(ctx context.Context) string {
	jti, _ := ctx.Value(jtiCtxKey{}).(string)
	return jti
}

// Authenticator enforces JWT or X-API-Key authentication plus the strict X-API-Key Allowlist.
type Authenticator struct {
	tokens    ports.TokenService
	agentAuth *auth.AgentAuthenticator
}

// NewAuthenticator constructs an HTTP Authenticator middleware.
func NewAuthenticator(tokens ports.TokenService, agentAuth *auth.AgentAuthenticator) *Authenticator {
	return &Authenticator{tokens: tokens, agentAuth: agentAuth}
}

// RequireAuth authenticates either an agent (X-API-Key + X-User-ID) or a UI user (Bearer JWT).
func (a *Authenticator) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
			if !auth.IsAgentRouteAllowed(r.Method, r.URL.Path) {
				writeError(w, http.StatusForbidden, "agent_admin_forbidden", "API key access is restricted to allowlisted agent routes")
				return
			}
			if a.agentAuth == nil {
				writeError(w, http.StatusUnauthorized, "agent_auth_unavailable", "agent authenticator is not configured")
				return
			}
			actor, err := a.agentAuth.Authenticate(r.Context(), apiKey, r.Header.Get("X-User-ID"), r.Header.Get("X-Client-ID"))
			if err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, auth.ErrInactivePrincipal) {
					status = http.StatusForbidden
				}
				writeError(w, status, "agent_unauthorized", "invalid or inactive agent or X-User-ID")
				return
			}
			ctx := context.WithValue(r.Context(), actorCtxKey{}, actor)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		bearer := extractBearerToken(r.Header.Get("Authorization"))
		if bearer == "" || a.tokens == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing bearer token or X-API-Key")
			return
		}
		actor, jti, err := a.tokens.Verify(r.Context(), bearer)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid, expired, or revoked token")
			return
		}
		ctx := context.WithValue(r.Context(), actorCtxKey{}, actor)
		ctx = context.WithValue(ctx, jtiCtxKey{}, jti)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireRoles restricts a route to actors holding at least one of the allowed roles.
func RequireRoles(allowedRoles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := ActorFromContext(r.Context())
			if !ok || !actor.IsActive {
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			if !hasAnyRole(actor.Roles, allowedRoles...) {
				writeError(w, http.StatusForbidden, "forbidden", "insufficient role permissions")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func hasAnyRole(userRoles []string, allowed ...string) bool {
	for _, r := range allowed {
		if slices.Contains(userRoles, r) {
			return true
		}
	}
	return false
}

func extractBearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}
