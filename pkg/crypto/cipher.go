package crypto

// AESCipher implements AES-256-GCM encryption and decryption using a defensive 32-byte key copy.
type AESCipher struct {
	key []byte
}

// NewAESCipher constructs an AESCipher from a raw 32-byte, base64, or hex key string.
func NewAESCipher(rawKey string) (*AESCipher, error) {
	key, err := ParseAESKey(rawKey)
	if err != nil {
		return nil, err
	}
	return NewAESCipherFromBytes(key)
}

// NewAESCipherFromBytes constructs an AESCipher from an exact 32-byte key slice.
func NewAESCipherFromBytes(key []byte) (*AESCipher, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKeyLength
	}
	cp := make([]byte, 32)
	copy(cp, key)
	return &AESCipher{key: cp}, nil
}

// Encrypt encrypts plaintext using AES-256-GCM.
func (c *AESCipher) Encrypt(plaintext []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidKeyLength
	}
	return EncryptAESGCM(c.key, plaintext)
}

// Decrypt decrypts an AES-256-GCM ciphertext produced by Encrypt.
func (c *AESCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidKeyLength
	}
	return DecryptAESGCM(c.key, ciphertext)
}
