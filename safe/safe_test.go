package safe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, KeySize) }

func ring(t *testing.T, keys ...Key) *Keyring {
	t.Helper()
	k, err := NewKeyring(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestBinaryRoundTripAndRotation(t *testing.T) {
	old := ring(t, Key{Secret: key(1)})
	sealed := old.Seal([]byte("totp secret"), []byte("user-1"))
	if len(sealed) != 4+12+len("totp secret")+16 {
		t.Fatal(len(sealed))
	}
	rotated := ring(t, Key{Secret: key(2)}, Key{Secret: key(1)})
	for _, k := range []*Keyring{old, rotated} {
		plain, err := k.Open(sealed, []byte("user-1"))
		if err != nil || string(plain) != "totp secret" {
			t.Fatal(plain, err)
		}
	}
	if old.Stale(sealed) || !rotated.Stale(sealed) || rotated.Stale(rotated.Seal(nil, nil)) || rotated.Stale(nil) || !rotated.Stale([]byte{1}) {
		t.Fatal("stale")
	}
	if plain, err := old.Open(old.Seal(nil, nil), nil); err != nil || plain == nil || len(plain) != 0 {
		t.Fatal(plain, err)
	}
	if bytes.Equal(old.Seal([]byte("x"), nil), old.Seal([]byte("x"), nil)) {
		t.Fatal("nonce repeated")
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	for _, tc := range []struct {
		k      *Keyring
		sealed []byte
		ad     string
	}{
		{old, sealed, "user-2"},
		{old, tampered, "user-1"},
		{old, sealed[:3], "user-1"},
		{old, sealed[:20], "user-1"},
		{ring(t, Key{Secret: key(2)}), sealed, "user-1"},
	} {
		if _, err := tc.k.Open(tc.sealed, []byte(tc.ad)); !errors.Is(err, ErrOpen) {
			t.Errorf("%x opened: %v", tc.sealed, err)
		}
	}
}

func TestStringRoundTripAndRotation(t *testing.T) {
	old := ring(t, Key{ID: "1", Secret: key(1)})
	sealed := old.SealString("sk-provider", "provider-9")
	if !strings.HasPrefix(sealed, "seal1:1:") {
		t.Fatal(sealed)
	}
	rotated := ring(t, Key{ID: "2", Secret: key(2)}, Key{ID: "1", Secret: key(1)})
	for _, k := range []*Keyring{old, rotated} {
		if plain, err := k.OpenString(sealed, "provider-9"); err != nil || plain != "sk-provider" {
			t.Fatal(plain, err)
		}
	}
	if old.StaleString(sealed) || !rotated.StaleString(sealed) || rotated.StaleString("") || !rotated.StaleString("plain text") {
		t.Fatal("stale")
	}
	if old.SealString("", "x") != "" {
		t.Fatal("empty did not seal to empty")
	}
	if plain, err := old.OpenString("", "x"); err != nil || plain != "" {
		t.Fatal(plain, err)
	}
	unnamed := ring(t, Key{Secret: key(1)})
	sum := sha256.Sum256(key(1))
	if s := unnamed.SealString("x", ""); !strings.HasPrefix(s, "seal1:"+hex.EncodeToString(sum[:4])+":") {
		t.Fatal(s)
	}
	for _, bad := range []string{
		"plain text", "seal1:1", "seal2:1:" + strings.TrimPrefix(sealed, "seal1:1:"), "seal1:3:" + strings.TrimPrefix(sealed, "seal1:1:"),
		"seal1:1:***", sealed[:len(sealed)-2], sealed + "A",
	} {
		if _, err := old.OpenString(bad, "provider-9"); !errors.Is(err, ErrOpen) {
			t.Errorf("%q opened: %v", bad, err)
		}
	}
	if _, err := old.OpenString(sealed, "provider-8"); !errors.Is(err, ErrOpen) {
		t.Fatal("opened for another owner")
	}
}

func TestWithScheme(t *testing.T) {
	k := ring(t, Key{ID: "1", Secret: key(1)})
	w := k.WithScheme("wenc1")
	sealed := w.SealString("x", "o")
	if !strings.HasPrefix(sealed, "wenc1:1:") || w.StaleString(sealed) || !w.StaleString(k.SealString("x", "o")) {
		t.Fatal(sealed)
	}
	if plain, err := w.OpenString(k.SealString("y", "o"), "o"); err != nil || plain != "y" {
		t.Fatal("did not open the default scheme", err)
	}
	if _, err := k.OpenString(sealed, "o"); !errors.Is(err, ErrOpen) {
		t.Fatal("the default keyring opened another scheme")
	}
	for _, bad := range []string{"", "a:b", "a b"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("accepted scheme %q", bad)
				}
			}()
			k.WithScheme(bad)
		}()
	}
}

func TestNewKeyring(t *testing.T) {
	for _, keys := range [][]Key{
		nil,
		{{Secret: key(1)[:31]}},
		{{ID: "a:b", Secret: key(1)}},
		{{ID: "a b", Secret: key(1)}},
		{{ID: "a", Secret: key(1)}, {ID: "a", Secret: key(2)}},
		{{ID: "a", Secret: key(1)}, {ID: "b", Secret: key(1)}},
	} {
		if _, err := NewKeyring(keys...); err == nil {
			t.Errorf("accepted %v", keys)
		}
	}
	secret := key(1)
	k := ring(t, Key{Secret: secret})
	secret[0] = 9
	if _, err := ring(t, Key{Secret: key(1)}).Open(k.Seal([]byte("x"), nil), nil); err != nil {
		t.Fatal("the key was not copied by the cipher", err)
	}
}

func TestParseKeyring(t *testing.T) {
	a, b := GenerateKey(), base64.RawURLEncoding.EncodeToString(key(2))
	k, err := ParseKeyring("\n 2:" + b + "\n" + a + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if s := k.SealString("x", ""); !strings.HasPrefix(s, "seal1:2:") {
		t.Fatal(s)
	}
	aKey, _ := ParseKey(a)
	old := ring(t, Key{Secret: aKey})
	if plain, err := k.Open(old.Seal([]byte("x"), nil), nil); err != nil || string(plain) != "x" {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "  ", "not-base64!", ":" + a, base64.StdEncoding.EncodeToString(key(1)[:16]), a + " " + a} {
		if _, err := ParseKeyring(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := ParseKey(" " + enc.EncodeToString(key(0xfb)) + "\n"); err != nil || !bytes.Equal(b, key(0xfb)) {
			t.Fatal(err)
		}
	}
	if g, _ := ParseKey(GenerateKey()); len(g) != KeySize || GenerateKey() == GenerateKey() {
		t.Fatal("GenerateKey")
	}
}

// wardSeal is how ward's secretbox sealed: the first four bytes of the
// SHA-256 of the key, then NewGCMWithRandomNonce's nonce and ciphertext.
func wardSeal(secret, plain, owner []byte) []byte {
	block, _ := aes.NewCipher(secret)
	aead, _ := cipher.NewGCMWithRandomNonce(block)
	sum := sha256.Sum256(secret)
	return aead.Seal(sum[:4:4], nil, plain, owner)
}

// weirSeal is how weir's internal/secret sealed.
func weirSeal(id string, secret []byte, plain, owner string) string {
	block, _ := aes.NewCipher(secret)
	aead, _ := cipher.NewGCM(block)
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	return "wenc1:" + id + ":" + base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(plain), []byte(owner)))
}

func TestCompatibility(t *testing.T) {
	// ward configured its keys as base64 separated by whitespace.
	wardKeys := base64.StdEncoding.EncodeToString(key(3)) + "\n" + base64.StdEncoding.EncodeToString(key(4))
	ward, err := ParseKeyring(wardKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{key(3), key(4)} {
		if plain, err := ward.Open(wardSeal(secret, []byte("JBSWY3DPEHPK3PXP"), []byte("user")), []byte("user")); err != nil || string(plain) != "JBSWY3DPEHPK3PXP" {
			t.Fatal(err)
		}
	}
	// What safe seals, ward's secretbox opened the same way.
	sealed := ward.Seal([]byte("JBSWY3DPEHPK3PXP"), []byte("user"))
	sum := sha256.Sum256(key(3))
	block, _ := aes.NewCipher(key(3))
	aead, _ := cipher.NewGCMWithRandomNonce(block)
	if !bytes.Equal(sealed[:4], sum[:4]) {
		t.Fatal("fingerprint")
	}
	if plain, err := aead.Open(nil, nil, sealed[4:], []byte("user")); err != nil || string(plain) != "JBSWY3DPEHPK3PXP" {
		t.Fatal(err)
	}

	weir := ring(t, Key{ID: "2", Secret: key(5)}, Key{ID: "1", Secret: key(6)}).WithScheme("wenc1")
	for id, secret := range map[string][]byte{"2": key(5), "1": key(6)} {
		value := weirSeal(id, secret, "sk-live", "provider-1")
		if plain, err := weir.OpenString(value, "provider-1"); err != nil || plain != "sk-live" {
			t.Fatal(err)
		}
		if weir.StaleString(value) != (id == "1") {
			t.Fatal("stale", id)
		}
	}
	// What safe seals, weir's internal/secret opened the same way.
	value := weir.SealString("sk-live", "provider-1")
	rest, _ := strings.CutPrefix(value, "wenc1:2:")
	raw, _ := base64.RawURLEncoding.DecodeString(rest)
	block, _ = aes.NewCipher(key(5))
	gcm, _ := cipher.NewGCM(block)
	if plain, err := gcm.Open(nil, raw[:12], raw[12:], []byte("provider-1")); err != nil || string(plain) != "sk-live" {
		t.Fatal(err)
	}
}

func BenchmarkSealString(b *testing.B) {
	k, _ := NewKeyring(Key{ID: "1", Secret: key(1)})
	for b.Loop() {
		k.SealString("a provider API key of some length", "provider-1")
	}
}

func TestAuthenticatedEmptyString(t *testing.T) {
	k := ring(t, Key{ID: "1", Secret: key(1)})
	strict := k
	v := strict.SealStringStrict("", "a")
	if plain, err := strict.OpenStringStrict(v, "a"); err != nil || plain != "" {
		t.Fatal(plain, err)
	}
	for _, in := range []string{v, ""} {
		if _, err := strict.OpenStringStrict(in, "b"); !errors.Is(err, ErrOpen) {
			t.Fatal(err)
		}
	}
}

func TestResealStrict(t *testing.T) {
	old, active := Key{Secret: key(1)}, Key{Secret: key(2)}
	keys := ring(t, active, old)
	for _, plain := range []string{"", "value"} {
		legacy := ring(t, old).SealStringStrict(plain, "owner")
		fresh, changed, err := keys.ResealStringStrict(legacy, "owner")
		if err != nil || !changed || keys.StaleString(fresh) {
			t.Fatal(changed, err)
		}
		if got, err := ring(t, active).OpenStringStrict(fresh, "owner"); err != nil || got != plain {
			t.Fatal(err)
		}
		if got, changed, err := keys.ResealStringStrict(fresh, "owner"); err != nil || changed || got != fresh {
			t.Fatal("repeated rotation", err)
		}
		for _, wrong := range []string{"", legacy, fresh, fresh + "!"} {
			if got, changed, err := keys.ResealStringStrict(wrong, "other"); err != ErrOpen || changed || got != "" {
				t.Fatal("unauthenticated result")
			}
		}
	}
}
