package otp

import (
	"errors"
	"strings"
	"testing"
)

func TestGenerateRecoveryCodes(t *testing.T) {
	codes, err := GenerateRecoveryCodes(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != DefaultRecoveryCount {
		t.Fatalf("got %d codes, want %d", len(codes), DefaultRecoveryCount)
	}
	seen := make(map[string]bool, len(codes))
	for _, code := range codes {
		parts := strings.Split(code, "-")
		if len(parts) != 4 {
			t.Fatalf("expected 4 hyphenated groups, got %q", code)
		}
		for _, p := range parts {
			if len(p) != 4 {
				t.Fatalf("expected 4 chars per group, got %q", code)
			}
		}
		norm, err := NormalizeRecoveryCode(code)
		if err != nil || len(norm) != RecoveryCodeLength {
			t.Fatalf("normalize %q: (%q, %v)", code, norm, err)
		}
		if seen[norm] {
			t.Fatalf("duplicate recovery code %q", code)
		}
		seen[norm] = true
	}

	three, err := GenerateRecoveryCodes(3)
	if err != nil || len(three) != 3 {
		t.Fatalf("count=3: len=%d err=%v", len(three), err)
	}
	if _, err := GenerateRecoveryCodes(-1); err == nil {
		t.Fatal("accepted negative recovery code count")
	}
}

func TestNormalizeRecoveryCode(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"7G4K-9M2P-Q8VX-3WNR", "7G4K9M2PQ8VX3WNR"},
		{"7g4k 9m2p q8vx 3wnr", "7G4K9M2PQ8VX3WNR"},
		{"\t7g4k-9m2p\n q8vx-3wnr\r\n", "7G4K9M2PQ8VX3WNR"},
		{"oIlL-0123-4567-89AB", "01110123456789AB"},
		{"Oill0123", "01110123"},
	} {
		got, err := NormalizeRecoveryCode(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeRecoveryCode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "   ", "----", "UUUU-1234-5678-9ABC", "7G4K!9M2P"} {
		if _, err := NormalizeRecoveryCode(bad); !errors.Is(err, ErrInvalidRecoveryCode) {
			t.Errorf("NormalizeRecoveryCode(%q): got %v, want ErrInvalidRecoveryCode", bad, err)
		}
	}
}

func TestRecoveryHashAndVerify(t *testing.T) {
	codes, err := GenerateRecoveryCodes(5)
	if err != nil {
		t.Fatal(err)
	}
	stored := make([]RecoveryDigest, len(codes))
	for i, c := range codes {
		stored[i], err = HashRecoveryCode(c)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !stored[0].Equal(stored[0]) || stored[0].Equal(stored[1]) {
		t.Fatal("RecoveryDigest.Equal mismatch")
	}

	// Verify each code with varied formatting (lowercase + spaces).
	for i, c := range codes {
		mangled := strings.ReplaceAll(strings.ToLower(c), "-", " ")
		idx, err := VerifyRecoveryCode(mangled, stored)
		if err != nil || idx != i {
			t.Fatalf("code %d: got (%d, %v), want (%d, nil)", i, idx, err, i)
		}
	}

	// Duplicate stored digest returns the first matching index.
	dups := []RecoveryDigest{stored[2], stored[0], stored[0]}
	if idx, err := VerifyRecoveryCode(codes[0], dups); err != nil || idx != 1 {
		t.Fatalf("duplicate digest: got (%d, %v), want (1, nil)", idx, err)
	}

	// Non-matching, malformed, and empty store cases.
	unused := GenerateRecoveryCode()
	if idx, err := VerifyRecoveryCode(unused, stored); idx != -1 || !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("unused code: got (%d, %v)", idx, err)
	}
	if idx, err := VerifyRecoveryCode("!!!", stored); idx != -1 || !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("malformed code: got (%d, %v)", idx, err)
	}
	if idx, err := VerifyRecoveryCode(codes[0], nil); idx != -1 || !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("empty store: got (%d, %v)", idx, err)
	}
	if _, err := HashRecoveryCode("!!!"); !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("HashRecoveryCode invalid: %v", err)
	}
}

func TestRecoveryKeyedHashAndVerify(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	otherKey := []byte("fedcba9876543210fedcba9876543210")

	codes, err := GenerateRecoveryCodes(4)
	if err != nil {
		t.Fatal(err)
	}
	stored := make([]RecoveryDigest, len(codes))
	for i, c := range codes {
		stored[i], err = HashRecoveryCodeKeyed(c, key)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Keyed digest differs from unkeyed digest.
	unkeyed, _ := HashRecoveryCode(codes[0])
	if stored[0].Equal(unkeyed) {
		t.Fatal("keyed digest matched unkeyed digest")
	}

	idx, err := VerifyRecoveryCodeKeyed(strings.ToLower(codes[2]), key, stored)
	if err != nil || idx != 2 {
		t.Fatalf("VerifyRecoveryCodeKeyed: got (%d, %v), want (2, nil)", idx, err)
	}
	// Wrong key must fail.
	if idx, err := VerifyRecoveryCodeKeyed(codes[2], otherKey, stored); idx != -1 || !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("wrong key: got (%d, %v)", idx, err)
	}
	// Empty key returns ErrInvalidSecret.
	if _, err := HashRecoveryCodeKeyed(codes[0], nil); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty key hash: %v", err)
	}
	if idx, err := VerifyRecoveryCodeKeyed(codes[0], nil, stored); idx != -1 || !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty key verify: got (%d, %v)", idx, err)
	}
	if _, err := HashRecoveryCodeKeyed("!!!", key); !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("invalid code keyed hash: %v", err)
	}
}

func FuzzNormalizeRecoveryCode(f *testing.F) {
	f.Add("7G4K-9M2P-Q8VX-3WNR")
	f.Add("oill-0123")
	f.Add("bad!code")
	f.Fuzz(func(t *testing.T, s string) {
		norm, err := NormalizeRecoveryCode(s)
		if err != nil {
			return
		}
		again, err := NormalizeRecoveryCode(norm)
		if err != nil || again != norm {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", s, norm, again, err)
		}
	})
}
