package records

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
)

var (
	vectorKey  = bytes.Repeat([]byte{0x11}, 32)
	vectorOrg  = uuid.MustParse("0b7f3c1e-5a2d-4c8e-9f10-2a3b4c5d6e7f")
	vectorScan = uuid.MustParse("7d9e8f1a-2b3c-4d5e-8f60-718293a4b5c6")
	vectorExp  = time.Unix(1796558400, 0)
)

// The API signs the same vector (api ai-scan-record-token.spec.ts); the value comes from openssl.
const vectorToken = "1796558400.1a6c91539ec05770f0ed178b7d4ce1dedb5fd47a6b2a5082e183773a4daf9f15" //nolint:gosec // a public test vector signed with a fixed test key

func TestSignMatchesTheSharedVector(t *testing.T) {
	if got := Sign(vectorKey, vectorOrg, vectorScan, vectorExp); got != vectorToken {
		t.Fatalf("Sign = %s", got)
	}
}

func TestVerify(t *testing.T) {
	before := vectorExp.Add(-time.Second)
	if !Verify(vectorKey, vectorToken, vectorOrg, vectorScan, before) {
		t.Fatal("a valid token was refused")
	}
	other := bytes.Repeat([]byte{0x22}, 32)
	for name, ok := range map[string]bool{
		"expired":    Verify(vectorKey, vectorToken, vectorOrg, vectorScan, vectorExp.Add(time.Second)),
		"other scan": Verify(vectorKey, vectorToken, vectorOrg, uuid.New(), before),
		"other org":  Verify(vectorKey, vectorToken, uuid.New(), vectorScan, before),
		"other key":  Verify(other, vectorToken, vectorOrg, vectorScan, before),
		"empty":      Verify(vectorKey, "", vectorOrg, vectorScan, before),
		"no mac":     Verify(vectorKey, "1796558400", vectorOrg, vectorScan, before),
		"later exp":  Verify(vectorKey, "1796558500"+vectorToken[10:], vectorOrg, vectorScan, before),
		"far future": Verify(vectorKey, Sign(vectorKey, vectorOrg, vectorScan, before.Add(time.Hour)), vectorOrg, vectorScan, before),
	} {
		if ok {
			t.Fatalf("%s token was accepted", name)
		}
	}
}
