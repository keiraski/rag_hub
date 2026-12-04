package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/jackc/pgx/v5/pgxpool"
	raghub "rag-hub"
	"rag-hub/internal/connectors"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/ingestion"
	"rag-hub/internal/llm"
	"rag-hub/internal/monitoring"
	"rag-hub/internal/retrieval"
	"rag-hub/internal/scheduler"
	"rag-hub/internal/security/alerts"
	"rag-hub/internal/security/auth"
	"rag-hub/internal/security/dlp"
	"rag-hub/internal/security/rbac"
	"rag-hub/internal/storage/postgres"
	"rag-hub/internal/transport/mcp"
	"rag-hub/internal/transport/rest"
	pkgcrypto "rag-hub/pkg/crypto"
	"rag-hub/pkg/logger"
)

func main() {
	healthFlag := flag.Bool("healthcheck", false, "run local healthcheck and exit")
	flag.Parse()

	port := envOrDefault("APP_PORT", "8080")
	if *healthFlag {
		os.Exit(runHealthcheck(port))
	}

	log := logger.New(envOrDefault("LOG_LEVEL", "info"), os.Stdout)
	if err := runServer(log, port); err != nil {
		log.Error("rag-hub terminated with error", slog.Any("error", err))
		os.Exit(1)
	}
}

func runServer(log *slog.Logger, port string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := connectDatabase(ctx, log)
	if err != nil {
		return err
	}
	defer pool.Close()

	metrics := monitoring.NewMetrics()
	mux, ddWorker, cleanup, err := buildMux(ctx, pool, metrics, log)
	if err != nil {
		return err
	}
	defer cleanup()

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           logger.TraceMiddleware(countRequests(metrics, mux)),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("rag-hub HTTP server listening", slog.String("addr", srv.Addr))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if ddWorker != nil {
			_ = ddWorker.Stop(shutdownCtx)
		}
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func connectDatabase(ctx context.Context, log *slog.Logger) (*pgxpool.Pool, error) {
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		return nil, errors.New("DATABASE_URL is required")
	}
	connCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	pool, err := pgxpool.New(connCtx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(connCtx); err != nil {
		pool.Close()
		return nil, err
	}
	if err := postgres.RunMigrations(connCtx, pool, log); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

func buildMux(
	ctx context.Context,
	pool *pgxpool.Pool,
	metrics *monitoring.Metrics,
	log *slog.Logger,
) (*http.ServeMux, *retrieval.DeniedDemandWorker, func(), error) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		hCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(hCtx); err != nil {
			http.Error(w, `{"status":"db_unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"rag-hub"}`))
	})
	mux.Handle("GET /metrics", metrics.Handler())

	ddWorker, err := registerAppRoutes(ctx, mux, pool, metrics, log)
	if err != nil {
		return nil, nil, func() {}, err
	}

	webFS, err := raghub.WebDistFS()
	if err != nil {
		return nil, nil, func() {}, err
	}
	mux.Handle("/", spaHandler(webFS))
	cleanup := func() {
		if ddWorker != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = ddWorker.Stop(stopCtx)
		}
	}
	return mux, ddWorker, cleanup, nil
}

func registerAppRoutes(
	ctx context.Context,
	mux *http.ServeMux,
	pool *pgxpool.Pool,
	metrics *monitoring.Metrics,
	log *slog.Logger,
) (*retrieval.DeniedDemandWorker, error) {
	userRepo := postgres.NewUserRepo(pool)
	agentRepo := postgres.NewAgentRepo(pool)
	srcRepo := postgres.NewSourceRepo(pool)
	docRepo := postgres.NewDocumentRepo(pool)
	aclRepo := postgres.NewACLRepo(pool)
	dlpRepo := postgres.NewDLPRepo(pool)
	alertRepo := postgres.NewAlertRepo(pool)
	auditRepo := postgres.NewAuditRepo(pool, alertRepo)
	monRepo := postgres.NewMonitoringRepo(pool, auditRepo)

	cipher, err := initCipher(log)
	if err != nil {
		return nil, err
	}

	ingClient, err := ingestion.NewClient(envOrDefault("INGESTION_WORKER_URL", "http://ingestion-worker:8081"))
	if err != nil {
		return nil, fmt.Errorf("init ingestion client: %w", err)
	}
	ghConn, err := connectors.NewGitHubConnector("")
	if err != nil {
		return nil, fmt.Errorf("init github connector: %w", err)
	}
	ydConn, err := connectors.NewYandexDiskConnector("")
	if err != nil {
		return nil, fmt.Errorf("init yandex disk connector: %w", err)
	}
	demoConn := connectors.NewDemoSeedConnector(envOrDefault("DEMO_DATA_DIR", "demo_data"))
	registry := connectors.NewRegistry(ghConn, ydConn, demoConn)

	jwtTTL := 24 * time.Hour
	tokens := auth.NewJWTService(os.Getenv("JWT_SECRET"), jwtTTL, userRepo)
	agentAuth := auth.NewAgentAuthenticator(agentRepo, userRepo, log)
	authenticator := rest.NewAuthenticator(tokens, agentAuth)
	policy := rbac.NewEngine(srcRepo, docRepo, aclRepo)
	dlpEngine := dlp.NewEngine(os.Getenv("DLP_HASH_SALT"))
	alertSvc := alerts.NewService(alertRepo, docRepo, auditRepo, dlpRepo, dlpEngine, log)

	orchestrator := ingestion.NewOrchestrator(
		ingestion.OrchestratorConfig{ChunkSize: 1000, ChunkOverlap: 180, MaxTokens: 420},
		ingClient, docRepo, dlpRepo, alertSvc.ScanIngestedDocument, log,
	)

	retentionDays := envIntOrDefault("SOFT_DELETE_RETENTION_DAYS", 30)
	syncMgr := scheduler.NewSyncManager(srcRepo, docRepo, registry, orchestrator, cipher, retentionDays, log)
	retRunner := scheduler.NewRetentionRunner(docRepo, log)
	go func() {
		if err := syncMgr.Start(ctx); err != nil {
			log.Warn("sync scheduler stopped with error", slog.Any("error", err))
		}
	}()
	go retRunner.Start(ctx)

	hub := monitoring.NewEventStreamHub(64)
	retCfg := retrieval.DefaultConfig()
	pgStore := retrieval.NewPGStore(pool)
	ddWorker := retrieval.NewDeniedDemandWorker(pgStore, auditRepo, dlpRepo, dlpEngine, retCfg, log)
	ddWorker.Start()

	retEngine := retrieval.NewEngineWithStore(pgStore, ingClient, dlpRepo, dlpEngine, retCfg, log)
	retSvc := retrieval.NewService(retEngine, policy, dlpRepo, dlpEngine, auditRepo, alertSvc, hub, metrics, ddWorker, retCfg, log)
	llmProvider := llm.NewProvider(llm.ConfigFromEnv(log), nil)

	rest.RegisterRoutes(mux, rest.RouterDeps{
		Auth:       authenticator,
		AuthH:      rest.NewAuthHandlers(userRepo, tokens, jwtTTL),
		AgentH:     rest.NewAgentHandlers(agentRepo),
		ACLH:       rest.NewACLHandlers(aclRepo, userRepo, srcRepo, docRepo, agentRepo, policy),
		DLPH:       rest.NewDLPHandlers(dlpRepo, dlpRepo, docRepo, dlpEngine, alertSvc),
		SecH:       rest.NewSecurityHandlers(alertRepo, alertSvc, docRepo, alertRepo, auditRepo),
		RetrievalH: rest.NewRetrievalHandlers(retSvc, llmProvider, dlpRepo, dlpEngine, auditRepo),
		SourceH:    rest.NewSourceHandlers(srcRepo, policy, registry, cipher, syncMgr, retentionDays),
		DocH:       rest.NewDocumentHandlers(docRepo, srcRepo, policy, dlpRepo, dlpEngine, auditRepo, alertSvc, orchestrator, retentionDays, log),
		MonH:       rest.NewMonitoringHandlers(monRepo, hub),
		DocsH:      rest.NewDocsHandlers(raghub.OpenAPIYAML()),
	})

	mcpHandler := mcp.NewHandler(mcp.Deps{
		Auth:      authenticator,
		Retrieval: retSvc,
		Sources:   srcRepo,
		Documents: docRepo,
		Policy:    policy,
		DLPRepo:   dlpRepo,
		DLP:       dlpEngine,
		Audit:     auditRepo,
		Alerts:    alertSvc,
		Logger:    log,
	})
	mux.Handle("/mcp", mcpHandler)

	if strings.EqualFold(envOrDefault("DEMO_SEED_ON_START", "false"), "true") {
		go seedDemoOnStart(ctx, log, ingClient, userRepo, srcRepo, syncMgr)
	}
	return ddWorker, nil
}

func initCipher(log *slog.Logger) (ports.SecretCipher, error) {
	rawKey := strings.TrimSpace(os.Getenv("MASTER_ENCRYPTION_KEY"))
	if rawKey == "" {
		log.Warn("MASTER_ENCRYPTION_KEY is empty; using ephemeral dev key")
		rawKey = "raghub-dev-ephemeral-master-key!"
	}
	cipher, err := pkgcrypto.NewAESCipher(rawKey)
	if err != nil {
		return nil, fmt.Errorf("init MASTER_ENCRYPTION_KEY cipher: %w", err)
	}
	return cipher, nil
}

func seedDemoOnStart(
	ctx context.Context,
	log *slog.Logger,
	ingClient *ingestion.Client,
	userRepo ports.UserRepository,
	srcRepo ports.SourceRepository,
	syncMgr ports.SyncScheduler,
) {
	users, err := userRepo.List(ctx)
	if err != nil {
		log.Warn("demo_seed list users failed", slog.Any("error", err))
		return
	}
	ownerID := ""
	for _, u := range users {
		if u.IsActive {
			ownerID = u.ID
			break
		}
	}
	if ownerID == "" {
		log.Info("demo_seed on start skipped: no active users yet")
		return
	}

	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		if _, err := ingClient.Health(ctx); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
		}
	}
	src, err := rest.EnsureDemoSeedSource(ctx, srcRepo, ownerID)
	if err != nil {
		log.Warn("demo_seed source ensure failed", slog.Any("error", err))
		return
	}
	if err := syncMgr.TriggerSync(ctx, src.ID, "startup"); err != nil && !strings.Contains(err.Error(), "sync already running") {
		log.Warn("demo_seed startup sync failed", slog.Any("error", err))
		return
	}
	log.Info("demo_seed startup sync completed", slog.String("source_id", src.ID))
}

func spaHandler(webFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path != "" {
			if _, err := fs.Stat(webFS, path); err == nil {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		fileServer.ServeHTTP(w, r2)
	})
}

func countRequests(m *monitoring.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.HTTPRequestsTotal.Add(1)
		next.ServeHTTP(w, r)
	})
}

func runHealthcheck(port string) int {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/health")
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
