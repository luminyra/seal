package box

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The keys of RFC 7748 §6.1: Bob receives, Alice's key is the ephemeral
// one, and the nonce counts up. The output is the one an iOS client with
// CryptoKit and a TypeScript server with node:crypto agreed on.
func TestVector(t *testing.T) {
	bob, err := ParsePrivateKey(unhex(t, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(bob.PublicKey().Bytes()); got != "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f" {
		t.Fatal(got)
	}
	r := io.MultiReader(bytes.NewReader(unhex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")),
		bytes.NewReader(unhex(t, "000102030405060708090a0b")))
	msg := []byte(`{"password":"s3cret-Value-42","username":"terry"}`)
	info, aad := []byte("voice-servant vault v1"), []byte("cred:v1:u-test:cr-0123456789ab")
	sealed, err := seal(r, bob.PublicKey().Bytes(), msg, info, aad)
	if err != nil {
		t.Fatal(err)
	}
	want := "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmoAAQIDBAUGBwgJCguh8PqLX/sMRRgBDMiNdvnjaz2CfWXI/R0lB1I3vWUwyphoiiTlvU+gC+NiI7GoH2nyhbW/jc7hZ9ZQL2RrdwwM7Q=="
	if got := base64.StdEncoding.EncodeToString(sealed); got != want {
		t.Fatalf("sealed\n%s\nwant\n%s", got, want)
	}
	if len(sealed) != len(msg)+Overhead {
		t.Fatal(len(sealed))
	}
	plain, err := OpenString(bob, want, string(info), string(aad))
	if err != nil || plain != string(msg) {
		t.Fatal(plain, err)
	}
	if _, err := Open(bob, sealed, info, []byte("cred:v1:u-test:cr-other")); !errors.Is(err, ErrOpen) {
		t.Fatal(err)
	}
}

func TestRoundTripAndRefusals(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := GenerateKey()
	pub := key.PublicKey().Bytes()
	sealed, err := SealString(pub, "hunter2", "info", "aad")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := SealString(pub, "hunter2", "info", "aad")
	if sealed == again {
		t.Fatal("the ephemeral key or nonce repeated")
	}
	if got, err := OpenString(key, sealed, "info", "aad"); err != nil || got != "hunter2" {
		t.Fatal(got, err)
	}
	url := base64.RawURLEncoding.EncodeToString(must(DecodeBase64(sealed)))
	if got, err := OpenString(key, url, "info", "aad"); err != nil || got != "hunter2" {
		t.Fatal(got, err)
	}
	raw := must(DecodeBase64(sealed))
	tampered := bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 1
	for name, tc := range map[string]struct {
		key            *ecdh.PrivateKey
		sealed         []byte
		info, aad      string
		wantErr        error
		stringSealed   string
		useStringInput bool
	}{
		"another key":  {key: other, sealed: raw, info: "info", aad: "aad", wantErr: ErrOpen},
		"another info": {key: key, sealed: raw, info: "x", aad: "aad", wantErr: ErrOpen},
		"another aad":  {key: key, sealed: raw, info: "info", aad: "x", wantErr: ErrOpen},
		"tampered":     {key: key, sealed: tampered, info: "info", aad: "aad", wantErr: ErrOpen},
		"short":        {key: key, sealed: raw[:Overhead-1], info: "info", aad: "aad", wantErr: ErrOpen},
		"zero eph":     {key: key, sealed: append(make([]byte, KeySize), raw[KeySize:]...), info: "info", aad: "aad", wantErr: ErrOpen},
		"nil key":      {key: nil, sealed: raw, info: "info", aad: "aad", wantErr: ErrKey},
		"not base64":   {key: key, stringSealed: "%%%", useStringInput: true, info: "info", aad: "aad", wantErr: ErrOpen},
	} {
		var err error
		if tc.useStringInput {
			_, err = OpenString(tc.key, tc.stringSealed, tc.info, tc.aad)
		} else {
			_, err = Open(tc.key, tc.sealed, []byte(tc.info), []byte(tc.aad))
		}
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p256, _ := ecdh.P256().GenerateKey(strings.NewReader(strings.Repeat("k", 64)))
	if _, err := Open(p256, raw, nil, nil); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	if _, err := Seal(pub[:31], nil, nil, nil); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	if _, err := SealString(make([]byte, 31), "", "", ""); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	if _, err := Seal(make([]byte, KeySize), []byte("x"), nil, nil); !errors.Is(err, ErrKey) {
		t.Fatal("a low-order public key must be refused:", err)
	}
	if _, err := ParsePrivateKey(make([]byte, 5)); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	if _, err := seal(bytes.NewReader(nil), pub, nil, nil, nil); err == nil {
		t.Fatal("an empty reader must fail")
	}
	if _, err := seal(bytes.NewReader(make([]byte, KeySize)), pub, nil, nil, nil); err == nil {
		t.Fatal("a reader without a nonce must fail")
	}
	if _, err := DecodeBase64("%%"); err == nil {
		t.Fatal("not base64")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func FuzzOpen(f *testing.F) {
	key, _ := GenerateKey()
	sealed, _ := Seal(key.PublicKey().Bytes(), []byte("m"), []byte("i"), []byte("a"))
	f.Add(sealed)
	f.Fuzz(func(t *testing.T, b []byte) {
		if msg, err := Open(key, b, []byte("i"), []byte("a")); err == nil && !bytes.Equal(b, sealed) {
			t.Fatalf("opened a forged message %q", msg)
		}
	})
}
