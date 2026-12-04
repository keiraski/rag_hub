package crypto_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	"rag-hub/internal/domain/ports"
	"rag-hub/pkg/crypto"
)

var _ ports.SecretCipher = (*crypto.AESCipher)(nil)

func TestAESCipherConstructorsAndRoundTrip(t *testing.T) {
	rawKey := bytes.Repeat([]byte("a"), 32)
	keys := []string{
		string(rawKey),
		base64.StdEncoding.EncodeToString(rawKey),
		hex.EncodeToString(rawKey),
	}

	for _, k := range keys {
		c, err := crypto.NewAESCipher(k)
		if err != nil {
			t.Fatalf("NewAESCipher(%q) failed: %v", k, err)
		}
		plain := []byte(`{"token":"ghp_secret_123"}`)
		enc, err := c.Encrypt(plain)
		if err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		dec, err := c.Decrypt(enc)
		if err != nil {
			t.Fatalf("Decrypt failed: %v", err)
		}
		if !bytes.Equal(dec, plain) {
			t.Fatalf("expected %q, got %q", plain, dec)
		}
	}

	// Empty plaintext round-trip.
	c, err := crypto.NewAESCipherFromBytes(rawKey)
	if err != nil {
		t.Fatalf("NewAESCipherFromBytes failed: %v", err)
	}
	// Mutating original slice must not affect defensive copy inside AESCipher.
	mutKey := append([]byte(nil), rawKey...)
	cCopy, err := crypto.NewAESCipherFromBytes(mutKey)
	if err != nil {
		t.Fatalf("NewAESCipherFromBytes copy failed: %v", err)
	}
	mutKey[0] ^= 0xff

	encEmpty, err := cCopy.Encrypt(nil)
	if err != nil {
		t.Fatalf("Encrypt empty failed: %v", err)
	}
	decEmpty, err := c.Decrypt(encEmpty)
	if err != nil || len(decEmpty) != 0 {
		t.Fatalf("expected empty plaintext with original key, got len=%d err=%v", len(decEmpty), err)
	}
}

func TestAESCipherErrorsAndNilReceiver(t *testing.T) {
	if _, err := crypto.NewAESCipher("too-short"); !errors.Is(err, crypto.ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength, got %v", err)
	}
	if _, err := crypto.NewAESCipherFromBytes([]byte("short")); !errors.Is(err, crypto.ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength, got %v", err)
	}

	var nilCipher *crypto.AESCipher
	if _, err := nilCipher.Encrypt([]byte("abc")); !errors.Is(err, crypto.ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength on nil Encrypt, got %v", err)
	}
	if _, err := nilCipher.Decrypt([]byte("abc")); !errors.Is(err, crypto.ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength on nil Decrypt, got %v", err)
	}

	c1, _ := crypto.NewAESCipherFromBytes(bytes.Repeat([]byte("1"), 32))
	c2, _ := crypto.NewAESCipherFromBytes(bytes.Repeat([]byte("2"), 32))
	enc, err := c1.Encrypt([]byte("secret"))
	if err != nil {
		t.Fatalf("c1.Encrypt failed: %v", err)
	}
	if _, err := c2.Decrypt(enc); err == nil {
		t.Fatal("expected decryption failure with wrong AESCipher")
	}
	if _, err := c1.Decrypt([]byte("short")); !errors.Is(err, crypto.ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload, got %v", err)
	}
}
