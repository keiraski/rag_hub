package auth_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/security/auth"
	"rag-hub/pkg/crypto"
	"rag-hub/pkg/logger"
)

type stubAgentRepo struct {
	byHash   map[string]entity.Agent
	touched  bool
	touchErr error
}

func (s *stubAgentRepo) GetByKeyHash(_ context.Context, keyHash string) (entity.Agent, error) {
	a, ok := s.byHash[keyHash]
	if !ok {
		return entity.Agent{}, errors.New("not found")
	}
	return a, nil
}
func (s *stubAgentRepo) List(context.Context) ([]entity.Agent, error)                { return nil, nil }
func (s *stubAgentRepo) Create(context.Context, entity.Agent) (entity.Agent, error) { return entity.Agent{}, nil }
func (s *stubAgentRepo) Update(context.Context, entity.Agent) error                 { return nil }
func (s *stubAgentRepo) RotateKey(context.Context, string, string, string) error    { return nil }
func (s *stubAgentRepo) Delete(context.Context, string) error                       { return nil }
func (s *stubAgentRepo) TouchLastUsed(context.Context, string) error {
	s.touched = true
	return s.touchErr
}

type stubUserRepo struct {
	byID map[string]entity.User
}

func (s *stubUserRepo) GetByID(_ context.Context, id string) (entity.User, error) {
	u, ok := s.byID[id]
	if !ok {
		return entity.User{}, errors.New("not found")
	}
	return u, nil
}
func (s *stubUserRepo) GetByEmail(context.Context, string) (entity.User, error)             { return entity.User{}, nil }
func (s *stubUserRepo) List(context.Context) ([]entity.User, error)                         { return nil, nil }
func (s *stubUserRepo) Create(context.Context, entity.User, []string) (entity.User, error)  { return entity.User{}, nil }
func (s *stubUserRepo) SetActive(context.Context, string, bool) error                       { return nil }
func (s *stubUserRepo) SetRoles(context.Context, string, []string, string) error            { return nil }
func (s *stubUserRepo) ListRoles(context.Context) ([]entity.Role, error)                    { return nil, nil }
func (s *stubUserRepo) CreateRole(context.Context, entity.Role) (entity.Role, error)        { return entity.Role{}, nil }
func (s *stubUserRepo) SaveSession(context.Context, entity.Session) error                   { return nil }
func (s *stubUserRepo) IsSessionActive(context.Context, string) (bool, error)               { return true, nil }
func (s *stubUserRepo) RevokeSession(context.Context, string) error                         { return nil }

type errSessionChecker struct{}

func (errSessionChecker) IsSessionActive(context.Context, string) (bool, error) {
	return false, errors.New("db offline")
}

func TestPassword_HashAndVerify(t *testing.T) {
	if _, err := auth.HashPassword("  "); err == nil {
		t.Fatal("expected error for empty password")
	}
	hash, err := auth.HashPassword("S3cur3P@ss!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !auth.VerifyPassword("S3cur3P@ss!", hash) {
		t.Fatal("expected valid password to verify")
	}
	if auth.VerifyPassword("wrong", hash) {
		t.Fatal("expected wrong password to fail")
	}
	for _, bad := range []string{"", "bcrypt$10$a$b", "pbkdf2_sha256$100$a$b", "pbkdf2_sha256$100000$!!!$b", "pbkdf2_sha256$100000$AAAA$!!!"} {
		if auth.VerifyPassword("x", bad) {
			t.Fatalf("expected malformed hash %q to fail", bad)
		}
	}
}

func TestJWT_EdgeCases(t *testing.T) {
	svc := auth.NewJWTService("", 0, nil)
	if _, _, err := svc.Issue(context.Background(), entity.User{ID: "u1", IsActive: false}); err == nil {
		t.Fatal("expected inactive user error")
	}
	tok, _, err := svc.Issue(context.Background(), entity.User{ID: "u1", IsActive: true, Roles: []string{"reader"}})
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if _, _, err := svc.Verify(context.Background(), tok+"tampered"); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered token, got %v", err)
	}
	if _, _, err := svc.Verify(context.Background(), "not.a.valid.jwt"); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for malformed segments, got %v", err)
	}
	expiredSvc := auth.NewJWTService("k", time.Millisecond, nil)
	expTok, _, _ := expiredSvc.Issue(context.Background(), entity.User{ID: "u1", IsActive: true})
	time.Sleep(1100 * time.Millisecond)
	if _, _, err := expiredSvc.Verify(context.Background(), expTok); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for expired token, got %v", err)
	}
	errSvc := auth.NewJWTService("k", time.Hour, errSessionChecker{})
	tok2, _, _ := errSvc.Issue(context.Background(), entity.User{ID: "u1", IsActive: true})
	if _, _, err := errSvc.Verify(context.Background(), tok2); err == nil || !strings.Contains(err.Error(), "db offline") {
		t.Fatalf("expected session error propagation, got %v", err)
	}
}

func TestIsAgentRouteAllowed(t *testing.T) {
	allowed := [][2]string{
		{"POST", "/v1/retrieve"},
		{"POST", "/v1/answer"},
		{"GET", "/v1/documents/1234-uuid"},
		{"GET", "/v1/sources"},
		{"POST", "/v1/graph/explore"},
		{"POST", "/v1/feedback"},
		{"POST", "/mcp"},
	}
	for _, tc := range allowed {
		if !auth.IsAgentRouteAllowed(tc[0], tc[1]) {
			t.Fatalf("expected %s %s to be allowed", tc[0], tc[1])
		}
	}
	denied := [][2]string{
		{"GET", "/v1/admin/sources"},
		{"POST", "/v1/admin/users"},
		{"GET", "/v1/acl/rules"},
		{"POST", "/v1/dlp/rules"},
		{"GET", "/v1/documents"},
		{"GET", "/v1/documents/trash"},
		{"DELETE", "/v1/documents/1234-uuid"},
		{"PATCH", "/v1/documents/1234-uuid/flags"},
		{"GET", "/v1/documents/1234-uuid/chunks"},
		{"GET", "/v1/monitoring/audit"},
		{"GET", "/v1/security/report"},
		{"POST", "/v1/copilot/security-summary"},
		{"GET", "/mcp"},
	}
	for _, tc := range denied {
		if auth.IsAgentRouteAllowed(tc[0], tc[1]) {
			t.Fatalf("expected %s %s to be denied", tc[0], tc[1])
		}
	}
}

func TestAgentAuthenticator(t *testing.T) {
	rawKey := "rh_test_agent_secret"
	hash := crypto.SHA256Hex([]byte(rawKey))
	agents := &stubAgentRepo{byHash: map[string]entity.Agent{
		hash:                {ID: "ag-1", IsActive: true, AllowedSourceIDs: []string{"src-1"}},
		crypto.SHA256Hex([]byte("inactive")): {ID: "ag-2", IsActive: false},
	}}
	users := &stubUserRepo{byID: map[string]entity.User{
		"u-1":        {ID: "u-1", IsActive: true, Roles: []string{"reader"}},
		"u-inactive": {ID: "u-inactive", IsActive: false, Roles: []string{"reader"}},
	}}
	authn := auth.NewAgentAuthenticator(agents, users, logger.New("error", io.Discard))

	actor, err := authn.Authenticate(context.Background(), rawKey, "u-1", "cli-bot")
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	if actor.UserID != "u-1" || actor.AgentID != "ag-1" || actor.ClientID != "cli-bot" || !agents.touched {
		t.Fatalf("unexpected actor: %+v touched=%v", actor, agents.touched)
	}
	if _, err := authn.Authenticate(context.Background(), "", "u-1", ""); !errors.Is(err, auth.ErrMissingCredentials) {
		t.Fatalf("expected ErrMissingCredentials, got %v", err)
	}
	if _, err := authn.Authenticate(context.Background(), "inactive", "u-1", ""); !errors.Is(err, auth.ErrInactivePrincipal) {
		t.Fatalf("expected ErrInactivePrincipal for agent, got %v", err)
	}
	if _, err := authn.Authenticate(context.Background(), rawKey, "u-inactive", ""); !errors.Is(err, auth.ErrInactivePrincipal) {
		t.Fatalf("expected ErrInactivePrincipal for user, got %v", err)
	}
	if _, err := authn.Authenticate(context.Background(), "unknown", "u-1", ""); err == nil {
		t.Fatal("expected error for unknown agent key")
	}
	if _, err := authn.Authenticate(context.Background(), rawKey, "u-missing", ""); err == nil {
		t.Fatal("expected error for unknown user")
	}
}
