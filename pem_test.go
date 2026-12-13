package seal

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"
)

func pemKey(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestParseKeyRing(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	big, _ := rsa.GenerateKey(rand.Reader, 2048)
	ring, err := ParseKeyRing(append(append(pemKey(t, ec), pemKey(t, ed)...), pemKey(t, big)...))
	if err != nil {
		t.Fatal(err)
	}
	var jwks struct{ Keys []struct{ Kid, Alg string } }
	if err := json.Unmarshal(ring.JWKS(), &jwks); err != nil || len(jwks.Keys) != 3 {
		t.Fatalf("JWKS: %s, %v", ring.JWKS(), err)
	}
	algs := map[string]string{}
	for _, k := range jwks.Keys {
		algs[k.Kid] = k.Alg
	}
	if algs[ring.Active()] != "ES256" || len(algs) != 3 {
		t.Fatalf("active %s of %v, want the first key, ES256", ring.Active(), algs)
	}

	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ec)
	for name, data := range map[string][]byte{
		"empty":       nil,
		"not PEM":     []byte("nope"),
		"SEC 1 block": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}),
		"garbled":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}),
		"small RSA":   pemKey(t, small),
		"P-384":       pemKey(t, p384),
		"X25519":      pemKey(t, mustX25519(t)),
		"duplicate":   append(pemKey(t, ec), pemKey(t, ec)...),
	} {
		if _, err := ParseKeyRing(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustX25519(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
