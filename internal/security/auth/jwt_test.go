package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/auth"
)

type stubSessions struct{ revoked map[string]bool }

func (s stubSessions) IsSessionActive(_ context.Context, jti string) (bool, error) {
	return !s.revoked[jti], nil
}

func TestJWT_IssueVerifyAndRevoke(t *testing.T) {
	sessions := stubSessions{revoked: make(map[string]bool)}
	svc := auth.NewJWTService("super-secret-signing-key", time.Hour, sessions)

	token, jti, err := svc.Issue(context.Background(), entity.User{
		ID: "user-1", IsActive: true, Roles: []string{"knowledge_owner"},
	})
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	actor, verifiedJTI, err := svc.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if actor.UserID != "user-1" || verifiedJTI != jti || actor.AuthType != entity.AuthTypeJWT {
		t.Fatalf("unexpected verified actor: %+v jti=%s", actor, verifiedJTI)
	}

	sessions.revoked[jti] = true
	if _, _, err := svc.Verify(context.Background(), token); !errors.Is(err, auth.ErrRevokedToken) {
		t.Fatalf("expected ErrRevokedToken, got %v", err)
	}
}
