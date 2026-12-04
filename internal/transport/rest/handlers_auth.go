package rest

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/security/auth"
)

// AuthHandlers serves authentication, user management, and role management endpoints.
type AuthHandlers struct {
	users  ports.UserRepository
	tokens ports.TokenService
	ttl    time.Duration
}

// NewAuthHandlers constructs AuthHandlers.
func NewAuthHandlers(users ports.UserRepository, tokens ports.TokenService, ttl time.Duration) *AuthHandlers {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &AuthHandlers{users: users, tokens: tokens, ttl: ttl}
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (h *AuthHandlers) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	user, err := h.users.GetByEmail(r.Context(), strings.TrimSpace(req.Email))
	if err != nil || !user.IsActive || !auth.VerifyPassword(req.Password, user.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid email or password")
		return
	}
	token, jti, err := h.tokens.Issue(r.Context(), user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_issue_failed", "failed to issue token")
		return
	}
	sess := entity.Session{
		ID:        uuid.NewString(),
		UserID:    user.ID,
		TokenJTI:  jti,
		ExpiresAt: time.Now().UTC().Add(h.ttl),
	}
	if err := h.users.SaveSession(r.Context(), sess); err != nil {
		writeError(w, http.StatusInternalServerError, "session_save_failed", "failed to persist session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": token,
		"user":  user,
	})
}

func (h *AuthHandlers) Logout(w http.ResponseWriter, r *http.Request) {
	jti := SessionJTIFromContext(r.Context())
	if jti != "" {
		if err := h.users.RevokeSession(r.Context(), jti); err != nil {
			writeError(w, http.StatusInternalServerError, "logout_failed", "failed to revoke session")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (h *AuthHandlers) Me(w http.ResponseWriter, r *http.Request) {
	actor, ok := ActorFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	user, err := h.users.GetByID(r.Context(), actor.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *AuthHandlers) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.users.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "users_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

type createUserRequest struct {
	Email    string   `json:"email"`
	FullName string   `json:"full_name"`
	Password string   `json:"password"`
	Roles    []string `json:"roles"`
	IsActive *bool    `json:"is_active"`
}

func (h *AuthHandlers) CreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Email) == "" || strings.TrimSpace(req.FullName) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "email and full_name are required")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "password cannot be empty")
		return
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	created, err := h.users.Create(r.Context(), entity.User{
		Email:        strings.TrimSpace(req.Email),
		FullName:     strings.TrimSpace(req.FullName),
		PasswordHash: hash,
		IsActive:     active,
	}, req.Roles)
	if err != nil {
		writeError(w, http.StatusConflict, "user_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

type patchUserRequest struct {
	IsActive *bool `json:"is_active"`
}

func (h *AuthHandlers) PatchUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req patchUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.IsActive == nil {
		writeError(w, http.StatusBadRequest, "validation_error", "is_active is required")
		return
	}
	if err := h.users.SetActive(r.Context(), id, *req.IsActive); err != nil {
		writeError(w, http.StatusNotFound, "user_update_failed", err.Error())
		return
	}
	user, err := h.users.GetByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "user_not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, user)
}

type setRolesRequest struct {
	Roles []string `json:"roles"`
}

func (h *AuthHandlers) SetUserRoles(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	id := r.PathValue("id")
	var req setRolesRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := h.users.SetRoles(r.Context(), id, req.Roles, actor.UserID); err != nil {
		writeError(w, http.StatusBadRequest, "roles_update_failed", err.Error())
		return
	}
	user, err := h.users.GetByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "user_not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *AuthHandlers) ListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.users.ListRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "roles_list_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": roles})
}

type createRoleRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (h *AuthHandlers) CreateRole(w http.ResponseWriter, r *http.Request) {
	var req createRoleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "role name is required")
		return
	}
	role, err := h.users.CreateRole(r.Context(), entity.Role{
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		IsSystem:    false,
	})
	if err != nil {
		writeError(w, http.StatusConflict, "role_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, role)
}
