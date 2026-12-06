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
