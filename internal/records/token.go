// Package records serves scan records to the API, which has no access to the records volume.
package records

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// purpose separates download tokens from every other use of the secrets key.
const purpose = "codeclarity ai-scan record download v1"

// MaxTokenLife caps how far ahead a token may expire, so a leaked one is short-lived.
const MaxTokenLife = 5 * time.Minute

func mac(key []byte, org, scan uuid.UUID, exp int64) []byte {
	sub := hmac.New(sha256.New, key)
	sub.Write([]byte(purpose))
	m := hmac.New(sha256.New, sub.Sum(nil))
	m.Write([]byte(org.String() + "." + scan.String() + "." + strconv.FormatInt(exp, 10)))
	return m.Sum(nil)
}

// Sign makes a token that lets its holder download one scan's record until exp: "<unix exp>.<hex mac>".
func Sign(key []byte, org, scan uuid.UUID, exp time.Time) string {
	return strconv.FormatInt(exp.Unix(), 10) + "." + hex.EncodeToString(mac(key, org, scan, exp.Unix()))
}

// Verify checks a token was signed for this organization and scan and is still valid at now.
func Verify(key []byte, token string, org, scan uuid.UUID, now time.Time) bool {
	expText, sig, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expText, 10, 64)
	if err != nil || now.Unix() >= exp || exp > now.Add(MaxTokenLife).Unix() {
		return false
	}
	got, err := hex.DecodeString(sig)
	return err == nil && hmac.Equal(got, mac(key, org, scan, exp))
}
