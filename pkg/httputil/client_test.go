package httputil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewTLSConfigWithCustomAndRealCA(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "raghub-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	pemPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	cfg, err := NewTLSConfig(pemPath)
	if err != nil || cfg.RootCAs == nil {
		t.Fatalf("expected valid TLS config, got err=%v", err)
	}

	realCert := filepath.Join("..", "..", "certs", "russian_trusted_root_ca.pem")
	if _, statErr := os.Stat(realCert); statErr == nil {
		if _, err := NewTLSConfig(realCert); err != nil {
			t.Fatalf("expected downloaded MinTsifry CA to parse cleanly: %v", err)
		}
	}

	badPath := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badPath, []byte("not-a-cert"), 0o600)
	if _, err := NewTLSConfig(badPath); err == nil {
		t.Fatal("expected error for invalid PEM bundle")
	}
	if _, err := NewClient(ClientConfig{CABundlePath: filepath.Join(t.TempDir(), "missing.pem")}); err == nil {
		t.Fatal("expected error for missing CA bundle path")
	}
}

func TestDoWithRetryAndReplayBody(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) != "hello" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if hits.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, bytes.NewReader([]byte("hello")))
	if err != nil {
		t.Fatalf("NewRequestWithContext failed: %v", err)
	}
	resp, err := DoWithRetry(t.Context(), client, req, 3)
	if err != nil {
		t.Fatalf("expected success on 3rd attempt, got %v", err)
	}
	_ = resp.Body.Close()

	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	reqCancel, _ := http.NewRequestWithContext(cancelCtx, http.MethodGet, srv.URL, nil)
	if _, err := DoWithRetry(cancelCtx, client, reqCancel, 0); err == nil {
		t.Fatal("expected error on canceled context")
	}

	hits.Store(0)
	reqNoReplay, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, io.NopCloser(bytes.NewBufferString("hello")))
	reqNoReplay.GetBody = nil
	if _, err := DoWithRetry(t.Context(), client, reqNoReplay, 2); err == nil {
		t.Fatal("expected error when body cannot be replayed on retry")
	}
}
