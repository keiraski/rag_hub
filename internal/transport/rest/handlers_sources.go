package rest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rag-hub/internal/connectors"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

// SourceHandlers exposes user-scoped source listing and platform_admin source management.
type SourceHandlers struct {
	sources       ports.SourceRepository
	policy        ports.PolicyEngine
	registry      *connectors.Registry
	cipher        ports.SecretCipher
	syncScheduler ports.SyncScheduler
	retentionDays int
}

// NewSourceHandlers constructs SourceHandlers.
func NewSourceHandlers(
	sources ports.SourceRepository,
	policy ports.PolicyEngine,
	registry *connectors.Registry,
	cipher ports.SecretCipher,
	syncScheduler ports.SyncScheduler,
	retentionDays int,
) *SourceHandlers {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	return &SourceHandlers{
		sources:       sources,
		policy:        policy,
		registry:      registry,
		cipher:        cipher,
		syncScheduler: syncScheduler,
		retentionDays: retentionDays,
	}
}

func (h *SourceHandlers) ListAllowedSources(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	allowedIDs, err := h.policy.ResolveAllowedSources(r.Context(), actor, "read")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sources_policy_failed", err.Error())
		return
	}
	all, err := h.sources.ListActive(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sources_list_failed", err.Error())
		return
	}
	allowedSet := make(map[string]struct{}, len(allowedIDs))
	for _, id := range allowedIDs {
		allowedSet[id] = struct{}{}
	}
	items := make([]entity.Source, 0, len(allowedIDs))
	for _, s := range all {
		if s.DeletedAt != nil {
			continue
		}
		if _, ok := allowedSet[s.ID]; ok {
			items = append(items, s)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *SourceHandlers) AdminListSources(w http.ResponseWriter, r *http.Request) {
	items, err := h.sources.ListActive(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sources_list_failed", err.Error())
		return
	}
	if items == nil {
		items = []entity.Source{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *SourceHandlers) AdminGetSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "invalid source id")
		return
	}
	src, err := h.sources.GetByID(r.Context(), id)
	if err != nil || src.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "source not found")
		return
	}
	writeJSON(w, http.StatusOK, src)
}

type createSourceRequest struct {
	Name         string              `json:"name"`
	SourceType   entity.SourceType   `json:"source_type"`
	Config       entity.SourceConfig `json:"config"`
	SyncSchedule string              `json:"sync_schedule"`
}

func (h *SourceHandlers) AdminCreateSource(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req createSourceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" || !isValidSourceType(req.SourceType) {
		writeError(w, http.StatusBadRequest, "validation_error", "valid name and source_type are required")
		return
	}
	enc, err := h.encryptSourceConfig(req.Config)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "source_encrypt_failed", err.Error())
		return
	}
	created, err := h.sources.Create(r.Context(), entity.Source{
		Name:            strings.TrimSpace(req.Name),
		Type:            req.SourceType,
		ConfigEncrypted: enc,
		SyncSchedule:    strings.TrimSpace(req.SyncSchedule),
		CreatedBy:       actor.UserID,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "source_create_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

type patchSourceRequest struct {
	Name         *string              `json:"name"`
	Config       *entity.SourceConfig `json:"config"`
	SyncSchedule *string              `json:"sync_schedule"`
}

func (h *SourceHandlers) AdminPatchSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "invalid source id")
		return
	}
	existing, err := h.sources.GetByID(r.Context(), id)
	if err != nil || existing.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "source not found")
		return
	}
	var req patchSourceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			writeError(w, http.StatusBadRequest, "validation_error", "name cannot be empty")
			return
		}
		existing.Name = trimmed
	}
	if req.SyncSchedule != nil {
		existing.SyncSchedule = strings.TrimSpace(*req.SyncSchedule)
	}
	if req.Config != nil {
		enc, encErr := h.encryptSourceConfig(*req.Config)
		if encErr != nil {
			writeError(w, http.StatusInternalServerError, "source_encrypt_failed", encErr.Error())
			return
		}
		existing.ConfigEncrypted = enc
	} else {
		// Preserve existing encrypted credentials when PATCH omits config.
		existing.ConfigEncrypted = nil
	}
	if err := h.sources.Update(r.Context(), existing); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "source_not_found", "source not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "source_update_failed", err.Error())
		return
	}
	updated, err := h.sources.GetByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "source_fetch_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *SourceHandlers) AdminDeleteSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "invalid source id")
		return
	}
	src, err := h.sources.GetByID(r.Context(), id)
	if err != nil || src.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "source not found")
		return
	}
	if err := h.sources.SoftDelete(r.Context(), id, h.retentionDays); err != nil {
		writeError(w, http.StatusInternalServerError, "source_delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": "deleted"})
}

type browseSourceRequest struct {
	SourceID   string               `json:"source_id,omitempty"`
	SourceType entity.SourceType    `json:"source_type,omitempty"`
	Config     *entity.SourceConfig `json:"config,omitempty"`
	Path       string               `json:"path,omitempty"`
	Owner      string               `json:"owner,omitempty"`
	Repo       string               `json:"repo,omitempty"`
	Kind       string               `json:"kind,omitempty"`
}

func (h *SourceHandlers) AdminBrowseSource(w http.ResponseWriter, r *http.Request) {
	var req browseSourceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	srcType, cfg, status, code, err := h.resolveConnectorInput(r.Context(), req.SourceID, req.SourceType, req.Config)
	if err != nil {
		writeError(w, status, code, err.Error())
		return
	}
	conn, err := h.registry.Get(srcType)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unsupported_source_type", err.Error())
		return
	}
	items, err := conn.Browse(r.Context(), cfg, entity.BrowseRequest{
		Path:  req.Path,
		Owner: req.Owner,
		Repo:  req.Repo,
		Kind:  req.Kind,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, "source_browse_failed", err.Error())
		return
	}
	if items == nil {
		items = []entity.RemoteResource{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type testSourceRequest struct {
	SourceID   string               `json:"source_id,omitempty"`
	SourceType entity.SourceType    `json:"source_type,omitempty"`
	Config     *entity.SourceConfig `json:"config,omitempty"`
}

func (h *SourceHandlers) AdminTestSourceConfig(w http.ResponseWriter, r *http.Request) {
	var req testSourceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	srcType, cfg, status, code, err := h.resolveConnectorInput(r.Context(), req.SourceID, req.SourceType, req.Config)
	if err != nil {
		writeError(w, status, code, err.Error())
		return
	}
	conn, err := h.registry.Get(srcType)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unsupported_source_type", err.Error())
		return
	}
	info, err := conn.TestConnection(r.Context(), cfg)
	if err != nil {
		writeError(w, http.StatusBadGateway, "source_test_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (h *SourceHandlers) AdminTestSourceByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	srcType, cfg, status, code, err := h.resolveConnectorInput(r.Context(), id, "", nil)
	if err != nil {
		writeError(w, status, code, err.Error())
		return
	}
	conn, err := h.registry.Get(srcType)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unsupported_source_type", err.Error())
		return
	}
	info, err := conn.TestConnection(r.Context(), cfg)
	if err != nil {
		writeError(w, http.StatusBadGateway, "source_test_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (h *SourceHandlers) AdminSyncSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "invalid source id")
		return
	}
	src, err := h.sources.GetByID(r.Context(), id)
	if err != nil || src.DeletedAt != nil {
		writeError(w, http.StatusNotFound, "source_not_found", "source not found")
		return
	}
	if h.syncScheduler == nil {
		writeError(w, http.StatusServiceUnavailable, "sync_unavailable", "sync scheduler is not configured")
		return
	}
	if err := h.syncScheduler.TriggerSync(r.Context(), id, "manual"); err != nil {
		if strings.Contains(err.Error(), "sync already running") {
			writeError(w, http.StatusConflict, "sync_already_running", err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, "sync_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"source_id": id, "status": "ok"})
}

func (h *SourceHandlers) AdminDemoSeed(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	if h.syncScheduler == nil {
		writeError(w, http.StatusServiceUnavailable, "sync_unavailable", "sync scheduler is not configured")
		return
	}
	src, err := EnsureDemoSeedSource(r.Context(), h.sources, actor.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "demo_seed_failed", err.Error())
		return
	}
	if err := h.syncScheduler.TriggerSync(r.Context(), src.ID, "manual"); err != nil && !strings.Contains(err.Error(), "sync already running") {
		writeError(w, http.StatusBadGateway, "demo_seed_sync_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"source_id": src.ID,
		"source":    src,
		"status":    "seeded",
	})
}

// EnsureDemoSeedSource returns the active demo_seed source or creates one idempotently.
func EnsureDemoSeedSource(ctx context.Context, sources ports.SourceRepository, ownerID string) (entity.Source, error) {
	existing, err := sources.ListActive(ctx)
	if err != nil {
		return entity.Source{}, err
	}
	for _, s := range existing {
		if s.Type == entity.SourceDemoSeed && s.DeletedAt == nil {
			return s, nil
		}
	}
	return sources.Create(ctx, entity.Source{
		Name:            "Demo Knowledge Base",
		Type:            entity.SourceDemoSeed,
		ConfigEncrypted: []byte{},
		CreatedBy:       ownerID,
	})
}

func (h *SourceHandlers) resolveConnectorInput(
	ctx context.Context,
	sourceID string,
	explicitType entity.SourceType,
	explicitCfg *entity.SourceConfig,
) (entity.SourceType, entity.SourceConfig, int, string, error) {
	var srcType entity.SourceType
	var cfg entity.SourceConfig
	if sourceID != "" {
		if _, err := uuid.Parse(sourceID); err != nil {
			return "", cfg, http.StatusNotFound, "source_not_found", errors.New("invalid source id")
		}
		src, err := h.sources.GetByID(ctx, sourceID)
		if err != nil || src.DeletedAt != nil {
			return "", cfg, http.StatusNotFound, "source_not_found", errors.New("source not found")
		}
		srcType = src.Type
		dec, err := h.decryptSourceConfig(src.ConfigEncrypted)
		if err != nil {
			return "", cfg, http.StatusInternalServerError, "source_decrypt_failed", err
		}
		cfg = dec
	}
	if explicitType != "" {
		srcType = explicitType
	}
	if explicitCfg != nil {
		cfg = *explicitCfg
	}
	if !isValidSourceType(srcType) {
		return "", cfg, http.StatusBadRequest, "validation_error", errors.New("invalid source_type")
	}
	return srcType, cfg, 0, "", nil
}

func (h *SourceHandlers) encryptSourceConfig(cfg entity.SourceConfig) ([]byte, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if h.cipher == nil {
		return raw, nil
	}
	return h.cipher.Encrypt(raw)
}

func (h *SourceHandlers) decryptSourceConfig(enc []byte) (entity.SourceConfig, error) {
	if len(enc) == 0 {
		return entity.SourceConfig{}, nil
	}
	plain := enc
	if h.cipher != nil {
		var err error
		plain, err = h.cipher.Decrypt(enc)
		if err != nil {
			return entity.SourceConfig{}, err
		}
	}
	var cfg entity.SourceConfig
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &cfg); err != nil {
			return entity.SourceConfig{}, err
		}
	}
	return cfg, nil
}

func isValidSourceType(t entity.SourceType) bool {
	switch t {
	case entity.SourceYandexDisk, entity.SourceGitHub, entity.SourceUpload, entity.SourceDemoSeed:
		return true
	default:
		return false
	}
}
