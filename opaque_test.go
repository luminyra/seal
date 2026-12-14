package seal

import (
	"encoding/base64"
	"testing"
)

func TestGenerateOpaqueToken(t *testing.T) {
	a, hashA := GenerateOpaqueToken()
	b, hashB := GenerateOpaqueToken()
	if a == b || hashA == hashB {
		t.Fatalf("two tokens alike: %q, %q", a, b)
	}
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if len(a) != 43 || err != nil || len(raw) != 32 {
		t.Fatalf("token %q is not 32 bytes of URL-safe base64: %v", a, err)
	}
	if HashOpaqueToken(a) != hashA || HashOpaqueToken(b) == hashA {
		t.Fatal("the hash does not identify the token")
	}
	// Tokens longer than the stack buffer hash the same way.
	long := string(make([]byte, 300))
	if HashOpaqueToken(long) != HashAPIKey(long) {
		t.Fatal("long tokens hash differently")
	}
}

func BenchmarkHashOpaqueToken(b *testing.B) {
	token, _ := GenerateOpaqueToken()
	b.ReportAllocs()
	for b.Loop() {
		HashOpaqueToken(token)
	}
}
