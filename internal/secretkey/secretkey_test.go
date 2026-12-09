package secretkey

import (
	"bytes"
	"testing"
)

func TestLoadReadsTheHexKey(t *testing.T) {
	env := map[string]string{"SECRETS_ENCRYPTION_KEY": " " + "ab" + string(bytes.Repeat([]byte("01"), 31)) + "\n"}
	key, err := Load(func(n string) string { return env[n] })
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 || key[0] != 0xab || key[31] != 0x01 {
		t.Fatalf("key = %x", key)
	}
}

func TestLoadRefusesAMissingOrMalformedKey(t *testing.T) {
	for _, v := range []string{"", "abc", string(bytes.Repeat([]byte("zz"), 32))} {
		if _, err := Load(func(string) string { return v }); err == nil {
			t.Fatalf("Load accepted %q", v)
		}
	}
}

// The API's shared vector (api secrets-cipher.spec.ts): the made-up key 0011..eeff twice.
func TestDecryptOpensWhatTheAPISealed(t *testing.T) {
	key, _ := Load(func(string) string { return string(bytes.Repeat([]byte("00112233445566778899aabbccddeeff"), 2)) })
	sealed := Sealed{KeyID: "4773d12e2371bb93", Nonce: "AAECAwQFBgcICQoL", Ciphertext: "ZXOYVy494MKsSBvRR7AHWwFHM/M3Vc/HRQTfJqbH+wwh7w=="}
	got, err := Decrypt(key, sealed, "ai_scan_endpoint.key:42")
	if err != nil || got != "sk-ant-test-vector" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := Decrypt(key, sealed, "ai_scan_endpoint.key:43"); err == nil {
		t.Fatal("decrypted under another context")
	}
	other := sealed
	other.KeyID = "0000000000000000"
	if _, err := Decrypt(key, other, "ai_scan_endpoint.key:42"); err == nil {
		t.Fatal("decrypted a value tagged with another key")
	}
}
