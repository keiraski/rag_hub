package httputil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// ClientConfig defines timeout and custom CA settings for outbound HTTP clients.
type ClientConfig struct {
	Timeout      time.Duration
	CABundlePath string
}

// NewTLSConfig builds a tls.Config trusting system CAs plus an optional PEM bundle.
func NewTLSConfig(caBundlePath string) (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	trimmed := strings.TrimSpace(caBundlePath)
	if trimmed != "" {
		pemBytes, readErr := os.ReadFile(trimmed)
		if readErr != nil {
			return nil, fmt.Errorf("httputil.NewTLSConfig: read %s: %w", trimmed, readErr)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("httputil.NewTLSConfig: no valid certificates in %s", trimmed)
		}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}, nil
}

// NewClient constructs an HTTP client with bounded timeouts and optional custom CA trust.
func NewClient(cfg ClientConfig) (*http.Client, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tlsCfg, err := NewTLSConfig(cfg.CABundlePath)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       tlsCfg,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}, nil
}

// DoWithRetry executes req up to maxAttempts on transient transport/429/5xx failures.
func DoWithRetry(ctx context.Context, client *http.Client, req *http.Request, maxAttempts int) (*http.Response, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		cloned, err := cloneRequest(ctx, req, attempt)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(cloned)
		if err == nil && !shouldRetryStatus(resp.StatusCode) {
			return resp, nil
		}
		if err == nil {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("httputil.DoWithRetry: upstream status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		if attempt == maxAttempts || !isRetryable(err) {
			break
		}
		if waitErr := sleepBackoff(ctx, attempt); waitErr != nil {
			return nil, waitErr
		}
	}
	return nil, fmt.Errorf("httputil.DoWithRetry: %w", lastErr)
}

func cloneRequest(ctx context.Context, req *http.Request, attempt int) (*http.Request, error) {
	cloned := req.Clone(ctx)
	if attempt > 1 && req.Body != nil {
		if req.GetBody == nil {
			return nil, errors.New("httputil.DoWithRetry: request body cannot be replayed")
		}
		body, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("httputil.DoWithRetry: rewind body: %w", err)
		}
		cloned.Body = body
	}
	return cloned, nil
}

func shouldRetryStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
}

func isRetryable(err error) bool {
	if err == nil {
		return true
	}
	return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

func sleepBackoff(ctx context.Context, attempt int) error {
	delay := time.Duration(attempt*attempt) * 50 * time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("httputil.sleepBackoff: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}
