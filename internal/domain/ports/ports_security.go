package ports

import (
	"context"

	"rag-hub/internal/domain/entity"
)

// PolicyEngine enforces deny-by-default RBAC, User ∩ AgentScope, and admin isolation.
type PolicyEngine interface {
	ResolveAllowedSources(ctx context.Context, actor entity.ActingUser, action string) ([]string, error)
	ResolveAllowedDocuments(ctx context.Context, actor entity.ActingUser, sourceIDs []string, action string) (entity.AccessDecision, error)
	CheckDocumentAccess(ctx context.Context, actor entity.ActingUser, docID string, action string) (entity.AccessDecision, error)
}

// DLPEngine applies linear RE2 masking, static regex linting, and injection detection.
type DLPEngine interface {
	ResolveEffectiveRules(docID string, docFlags []string, rules []entity.DLPRule) []entity.DLPRule
	Sanitize(ctx context.Context, text string, docID string, docFlags []string, rules []entity.DLPRule) (entity.DLPResult, error)
	SanitizeQuery(ctx context.Context, query string, globalRules []entity.DLPRule) (entity.DLPResult, error)
	DetectInjection(query string) []entity.InjectionMatch
	LintPattern(pattern string, sample string) []entity.RegexWarning
	TestSample(text string, rule entity.DLPRule) (entity.DLPTestResult, error)
}

// TokenService issues and validates revocable JWT tokens for the Control Plane UI.
type TokenService interface {
	Issue(ctx context.Context, user entity.User) (token string, jti string, err error)
	Verify(ctx context.Context, token string) (entity.ActingUser, string, error)
}

// SecretCipher encrypts and decrypts connector credentials using AES-256-GCM.
type SecretCipher interface {
	Encrypt(plaintext []byte) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
}
