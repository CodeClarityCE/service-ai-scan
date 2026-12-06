// Package secretkey loads the instance's secrets key, shared with the API.
package secretkey

import (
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
