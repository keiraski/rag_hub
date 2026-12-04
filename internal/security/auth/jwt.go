package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/crypto"
)

var (
	ErrInvalidToken = errors.New("auth: invalid or expired JWT")
	ErrRevokedToken = errors.New("auth: session has been revoked")
)

// SessionChecker checks whether a JWT JTI session is still active in storage.
type SessionChecker interface {
	IsSessionActive(ctx context.Context, jti string) (bool, error)
}

// JWTService issues and verifies revocable HS256 JWT tokens using Go stdlib.
type JWTService struct {
	secret   []byte
	ttl      time.Duration
	sessions SessionChecker
}

type jwtClaims struct {
	Sub   string   `json:"sub"`
	Roles []string `json:"roles"`
	JTI   string   `json:"jti"`
	Iat   int64    `json:"iat"`
	Exp   int64    `json:"exp"`
}

// NewJWTService creates an HS256 JWT token service with optional session revocation checks.
func NewJWTService(secret string, ttl time.Duration, sessions SessionChecker) *JWTService {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if strings.TrimSpace(secret) == "" {
		secret = "rag-hub-dev-jwt-secret"
	}
	return &JWTService{
		secret:   []byte(secret),
		ttl:      ttl,
		sessions: sessions,
	}
}

// Issue signs a JWT token for an active user and returns the token string and JTI.
func (s *JWTService) Issue(_ context.Context, user entity.User) (string, string, error) {
	if !user.IsActive {
		return "", "", errors.New("auth: cannot issue token for inactive user")
	}
	now := time.Now().UTC()
	jti := uuid.NewString()
	headerJSON, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	claimsJSON, err := json.Marshal(jwtClaims{
		Sub:   user.ID,
		Roles: user.Roles,
		JTI:   jti,
		Iat:   now.Unix(),
		Exp:   now.Add(s.ttl).Unix(),
	})
	if err != nil {
		return "", "", fmt.Errorf("auth.Issue: marshal claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := s.sign(signingInput)
	return signingInput + "." + sig, jti, nil
}

// Verify validates signature, expiration, and revocable session state.
func (s *JWTService) Verify(ctx context.Context, token string) (entity.ActingUser, string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return entity.ActingUser{}, "", ErrInvalidToken
	}
	expectedSig := s.sign(parts[0] + "." + parts[1])
	if !crypto.ConstantTimeEqual(parts[2], expectedSig) {
		return entity.ActingUser{}, "", ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return entity.ActingUser{}, "", ErrInvalidToken
	}
	var claims jwtClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return entity.ActingUser{}, "", ErrInvalidToken
	}
	if claims.Sub == "" || claims.JTI == "" || time.Now().UTC().Unix() >= claims.Exp {
		return entity.ActingUser{}, "", ErrInvalidToken
	}
	if s.sessions != nil {
		active, err := s.sessions.IsSessionActive(ctx, claims.JTI)
		if err != nil {
			return entity.ActingUser{}, "", fmt.Errorf("auth.Verify: check session: %w", err)
		}
		if !active {
			return entity.ActingUser{}, "", ErrRevokedToken
		}
	}
	roles := claims.Roles
	if lookup, ok := s.sessions.(interface {
		GetByID(context.Context, string) (entity.User, error)
	}); ok {
		user, err := lookup.GetByID(ctx, claims.Sub)
		if err != nil || !user.IsActive {
			return entity.ActingUser{}, "", ErrInvalidToken
		}
		roles = user.Roles
	}
	return entity.ActingUser{
		UserID:   claims.Sub,
		Roles:    roles,
		IsActive: true,
		AuthType: entity.AuthTypeJWT,
	}, claims.JTI, nil
}

func (s *JWTService) sign(input string) string {
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(input))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
