package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/jackc/pgx/v5/pgxpool"
	raghub "rag-hub"
	"rag-hub/internal/monitoring"
	"rag-hub/internal/storage/postgres"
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
	mux, err := buildMux(pool, metrics)
	if err != nil {
		return err
	}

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

func buildMux(pool *pgxpool.Pool, metrics *monitoring.Metrics) (*http.ServeMux, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			http.Error(w, `{"status":"db_unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"rag-hub"}`))
	})
	mux.Handle("GET /metrics", metrics.Handler())

	webFS, err := raghub.WebDistFS()
	if err != nil {
		return nil, err
	}
	mux.Handle("/", spaHandler(webFS))
	return mux, nil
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
