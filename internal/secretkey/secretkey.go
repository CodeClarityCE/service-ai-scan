// Package secretkey loads the instance's secrets key, shared with the API.
package secretkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// Load reads SECRETS_ENCRYPTION_KEY: 64 hex characters, 32 bytes.
func Load(getenv func(string) string) ([]byte, error) {
	v := strings.TrimSpace(getenv("SECRETS_ENCRYPTION_KEY"))
	if v == "" {
		return nil, errors.New("SECRETS_ENCRYPTION_KEY is not set")
	}
	key, err := hex.DecodeString(v)
	if err != nil || len(key) != 32 {
		return nil, errors.New("SECRETS_ENCRYPTION_KEY must be 64 hex characters")
	}
	return key, nil
}

// Sealed is a secret as the API stores it: base64 nonce and ciphertext (GCM tag appended), and its key id.
type Sealed struct {
	KeyID      string
	Nonce      string
	Ciphertext string
}

// KeyID names a key the way the API does: the first 8 bytes of its SHA-256, in hex.
func KeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// ErrDecrypt is the failure to open a sealed secret; it never says why, so nothing leaks.
var ErrDecrypt = errors.New("the secret cannot be decrypted with the configured key")

// Decrypt opens a secret the API sealed with AES-256-GCM under key, bound to context.
func Decrypt(key []byte, s Sealed, context string) (string, error) {
	if s.KeyID != KeyID(key) {
		return "", ErrDecrypt
	}
	nonce, err1 := base64.StdEncoding.DecodeString(s.Nonce)
	body, err2 := base64.StdEncoding.DecodeString(s.Ciphertext)
	if err1 != nil || err2 != nil {
		return "", ErrDecrypt
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", ErrDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return "", ErrDecrypt
	}
	plain, err := gcm.Open(nil, nonce, body, []byte(context))
	if err != nil {
		return "", ErrDecrypt
	}
	return string(plain), nil
}
