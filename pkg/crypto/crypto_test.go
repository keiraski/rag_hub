package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

func TestAESGCMRoundTripAndErrors(t *testing.T) {
	rawKey := bytes.Repeat([]byte("k"), 32)
	b64Key := base64.StdEncoding.EncodeToString(rawKey)
	hexKey := hex.EncodeToString(rawKey)

	if k, err := ParseAESKey(string(rawKey)); err != nil || len(k) != 32 {
		t.Fatalf("ParseAESKey raw failed: %v", err)
	}
	if k, err := ParseAESKey(hexKey); err != nil || len(k) != 32 {
		t.Fatalf("ParseAESKey hex failed: %v", err)
	}

	key, err := ParseAESKey(b64Key)
	if err != nil {
		t.Fatalf("ParseAESKey failed: %v", err)
	}

	secret := []byte(`{"token":"oauth-12345"}`)
	enc, err := EncryptAESGCM(key, secret)
	if err != nil {
		t.Fatalf("EncryptAESGCM failed: %v", err)
	}
	dec, err := DecryptAESGCM(key, enc)
	if err != nil {
		t.Fatalf("DecryptAESGCM failed: %v", err)
	}
	if !bytes.Equal(dec, secret) {
		t.Fatalf("expected %q, got %q", secret, dec)
	}

	wrongKey := bytes.Repeat([]byte("x"), 32)
	if _, err := DecryptAESGCM(wrongKey, enc); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
	if _, err := EncryptAESGCM([]byte("short"), secret); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength on encrypt, got %v", err)
	}
	if _, err := DecryptAESGCM([]byte("short"), enc); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength on decrypt, got %v", err)
	}
	if _, err := ParseAESKey("short"); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength, got %v", err)
	}
	if _, err := DecryptAESGCM(key, []byte("tiny")); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload, got %v", err)
	}
}

func TestHashesAndAPIKey(t *testing.T) {
	h1 := HMACSHA256Short("salt-1", "ivan@example.ru", 0)
	h2 := HMACSHA256Short("salt-1", "ivan@example.ru", 6)
	h3 := HMACSHA256Short("salt-2", "ivan@example.ru", 6)
	if len(h1) != 6 || h1 != h2 || h1 == h3 {
		t.Fatalf("unexpected HMAC results: %q %q %q", h1, h2, h3)
	}

	raw, pfx, hash, err := GenerateAPIKey("")
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}
	if len(pfx) != 8 || raw[:3] != "rh_" || hash != SHA256Hex([]byte(raw)) {
		t.Fatalf("unexpected key metadata: prefix=%q hash=%q", pfx, hash)
	}
	if !ConstantTimeEqual(hash, SHA256Hex([]byte(raw))) || ConstantTimeEqual(hash, "nope") {
		t.Fatal("ConstantTimeEqual mismatch")
	}
}
