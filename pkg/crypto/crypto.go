package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	ErrInvalidKeyLength = errors.New("crypto: AES-256 key must be exactly 32 bytes")
	ErrInvalidPayload   = errors.New("crypto: invalid encrypted payload")
)

// SHA256Hex returns the lowercase hex-encoded SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HMACSHA256Short computes a deterministic truncated hex HMAC-SHA256 for DLP pseudonymization.
func HMACSHA256Short(salt, value string, hexChars int) string {
	if hexChars <= 0 || hexChars > 64 {
		hexChars = 6
	}
	mac := hmac.New(sha256.New, []byte(salt))
	_, _ = mac.Write([]byte(value))
	digest := hex.EncodeToString(mac.Sum(nil))
	return digest[:hexChars]
}

// ParseAESKey parses a 32-byte key from base64, hex, or raw 32-byte input.
func ParseAESKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 32 {
		return []byte(trimmed), nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, ErrInvalidKeyLength
}

// EncryptAESGCM encrypts plaintext using AES-256-GCM with a random 12-byte nonce prefix.
func EncryptAESGCM(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto.EncryptAESGCM: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto.EncryptAESGCM: new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto.EncryptAESGCM: nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// DecryptAESGCM decrypts an AES-256-GCM payload created by EncryptAESGCM.
func DecryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto.DecryptAESGCM: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto.DecryptAESGCM: new gcm: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, ErrInvalidPayload
	}
	nonce, body := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plain, err := gcm.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("crypto.DecryptAESGCM: open: %w", err)
	}
	return plain, nil
}

// GenerateAPIKey generates a random agent API key with an 8-character prefix and SHA-256 hash.
func GenerateAPIKey(prefix string) (rawKey, keyPrefix, keyHash string, err error) {
	var buf [24]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", "", "", fmt.Errorf("crypto.GenerateAPIKey: %w", err)
	}
	if prefix == "" {
		prefix = "rh_"
	}
	rawKey = prefix + base64.RawURLEncoding.EncodeToString(buf[:])
	keyPrefix = rawKey
	if len(keyPrefix) > 8 {
		keyPrefix = keyPrefix[:8]
	}
	keyHash = SHA256Hex([]byte(rawKey))
	return rawKey, keyPrefix, keyHash, nil
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
