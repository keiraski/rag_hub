package entity

import "time"

// User represents a platform or end user in RBAC and ownership checks.
type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	FullName     string    `json:"full_name"`
	PasswordHash string    `json:"-"`
	IsActive     bool      `json:"is_active"`
	Roles        []string  `json:"roles,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// Role describes a system or custom RBAC role.
type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
}

// AuthType distinguishes user JWT sessions from service-principal API keys.
type AuthType string

const (
	AuthTypeJWT    AuthType = "jwt"
	AuthTypeAPIKey AuthType = "api_key"
)

// ActingUser identifies the effective user and optional agent context for policy checks.
type ActingUser struct {
	UserID          string   `json:"user_id"`
	Roles           []string `json:"roles"`
	IsActive        bool     `json:"is_active"`
	AuthType        AuthType `json:"auth_type"`
	AgentID         string   `json:"agent_id,omitempty"`
	AgentSourceIDs  []string `json:"agent_source_ids,omitempty"`
	ClientID        string   `json:"client_id,omitempty"`
}

// Agent represents an external AI client authenticated via X-API-Key.
type Agent struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	APIKeyPrefix     string     `json:"api_key_prefix"`
	APIKeyHash       string     `json:"-"`
	AllowedSourceIDs []string   `json:"allowed_source_ids,omitempty"`
	IsActive         bool       `json:"is_active"`
	CreatedBy        string     `json:"created_by,omitempty"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// Session tracks revocable JWT sessions.
type Session struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	TokenJTI  string     `json:"token_jti"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// AccessDecision is the deterministic result returned by PolicyEngine.
type AccessDecision struct {
	Allowed         bool     `json:"allowed"`
	PolicyDecision  string   `json:"policy_decision"` // allow | partial_deny | deny
	AllowedDocIDs   []string `json:"allowed_doc_ids"`
	DeniedDocIDs    []string `json:"denied_doc_ids,omitempty"`
	MatchedRuleID   string   `json:"matched_rule_id,omitempty"`
	DenyReason      string   `json:"deny_reason,omitempty"`
	AdminIsolated   bool     `json:"admin_isolated,omitempty"`
}
