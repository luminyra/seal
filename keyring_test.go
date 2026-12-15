package seal

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type wrappedSigner struct {
	crypto.Signer
	err error
}

func (s *wrappedSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Signer.Sign(r, digest, opts)
}

type fixedSigner struct {
	crypto.Signer
	signature []byte
}

func (s fixedSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return s.signature, nil
}

type messageSigner struct {
	crypto.Signer
	messages [][]byte
}

func (s *messageSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("digest API is unavailable")
}

func (s *messageSigner) SignMessage(r io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.messages = append(s.messages, slices.Clone(message))
	digest := sha256.Sum256(message)
	return s.Signer.Sign(r, digest[:], opts)
}

func TestGenerateKey(t *testing.T) {
	rsaKey := generatedKey(t, "RS256")
	if bits := rsaKey.Signer.(*rsa.PrivateKey).N.BitLen(); bits != 3072 {
		t.Fatal(bits)
	}
	for _, key := range []SigningKey{rsaKey, generatedKey(t, "ES256"), generatedKey(t, "EdDSA")} {
		id := key.ID
		key.ID = ""
		if got := newRing(t, key).Active(); got != id {
			t.Fatalf("%s ID: %q, want %q", key.Algorithm, got, id)
		}
	}
	first, second := generatedKey(t, "HS256"), generatedKey(t, "HS256")
	if first.ID == second.ID || bytes.Equal(first.Secret, second.Secret) || len(first.Secret) != 32 ||
		len(vectorBytes(t, first.ID)) != 16 || first.Signer != nil {
		t.Fatal("unexpected generated HS256 keys")
	}
	if _, err := GenerateKey("none"); err == nil {
		t.Fatal("generated an unsupported algorithm")
	}
}

func TestKeyRingKeyValidation(t *testing.T) {
	shortRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := generatedKey(t, "EdDSA")
	for _, test := range []struct {
		name string
		key  SigningKey
	}{
		{"short RSA", SigningKey{Algorithm: "RS256", Signer: shortRSA}},
		{"P-384", SigningKey{Algorithm: "ES256", Signer: p384}},
		{"short secret", SigningKey{Algorithm: "HS256", ID: "key", Secret: make([]byte, 31)}},
		{"missing HS256 ID", SigningKey{Algorithm: "HS256", Secret: []byte(secret)}},
		{"HS256 with signer", SigningKey{Algorithm: "HS256", ID: "key", Secret: []byte(secret), Signer: valid.Signer}},
		{"invalid kid characters", SigningKey{Algorithm: "EdDSA", ID: "invalid/key", Signer: valid.Signer}},
		{"kid too long", SigningKey{Algorithm: "EdDSA", ID: strings.Repeat("a", 129), Signer: valid.Signer}},
		{"public key mismatch", SigningKey{Algorithm: "RS256", Signer: valid.Signer}},
		{"unsupported algorithm", SigningKey{Algorithm: "none", Signer: valid.Signer}},
		{"asymmetric secret", SigningKey{Algorithm: "EdDSA", Signer: valid.Signer, Secret: []byte(secret)}},
		{"missing signer", SigningKey{Algorithm: "RS256"}},
		{"typed nil signer", SigningKey{Algorithm: "RS256", Signer: (*rsa.PrivateKey)(nil)}},
		{"malformed ed25519", SigningKey{Algorithm: "EdDSA", Signer: ed25519.PrivateKey{1}}},
		{"bad probe signature", SigningKey{Algorithm: "EdDSA", Signer: fixedSigner{valid.Signer, make([]byte, 64)}}},
		{"bad probe signer", SigningKey{Algorithm: "EdDSA", Signer: &wrappedSigner{valid.Signer, errors.New("offline")}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ring := newRing(t, valid)
			if _, err := NewKeyRing(test.key); err == nil {
				t.Fatal("NewKeyRing accepted invalid key")
			}
			before := ring.JWKS()
			if err := ring.Add(test.key); err == nil || ring.Active() != valid.ID || !bytes.Equal(before, ring.JWKS()) {
				t.Fatalf("invalid Add modified the ring or succeeded: %v", err)
			}
		})
	}
	ring := newRing(t, valid)
	if err := ring.Add(valid); err == nil {
		t.Fatal("accepted a duplicate kid")
	}
	key := SigningKey{ID: strings.Repeat("aZ9._-", 21) + "zx", Algorithm: "EdDSA", Signer: valid.Signer}
	if err := ring.Add(key); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{valid.ID, "RS256"}, {"unknown", "EdDSA"}} {
		if _, err := ring.Key(t.Context(), pair[0], pair[1]); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal(err)
		}
	}
}

func TestKeyRingClonesSecretsAndJWKS(t *testing.T) {
	original := []byte(secret)
	ring := newRing(t, SigningKey{ID: "local", Algorithm: "HS256", Secret: original})
	original[0] ^= 1
	key, err := ring.Key(t.Context(), "local", "HS256")
	if err != nil || string(key.([]byte)) != secret {
		t.Fatalf("secret was not copied: %v", err)
	}
	key.([]byte)[0] ^= 1
	key, err = ring.Key(t.Context(), "local", "HS256")
	if err != nil || string(key.([]byte)) != secret {
		t.Fatalf("verification key changed: %v", err)
	}
	data := ring.JWKS()
	data[0] = '!'
	if got := string(ring.JWKS()); got != `{"keys":[]}` {
		t.Fatal(got)
	}
}

func TestSignerKMS(t *testing.T) {
	backendErr := errors.New("KMS unavailable")
	for _, key := range []SigningKey{
		{Algorithm: "RS256", Signer: rsaVector(t)},
		generatedKey(t, "ES256"),
		generatedKey(t, "EdDSA"),
	} {
		t.Run(key.Algorithm, func(t *testing.T) {
			wrapper := &wrappedSigner{Signer: key.Signer}
			key.Signer = wrapper
			ring := newRing(t, key)
			s := newSigner(t, signerConfig(ring))
			raw := mustSign(t, s, signingToken())
			v := signedVerifier(t, ring, key.Algorithm)
			if _, err := v.Verify(t.Context(), raw); err != nil {
				t.Fatal(err)
			}
			wrapper.err = backendErr
			if _, err := s.Sign(t.Context(), signingToken()); !errors.Is(err, backendErr) ||
				errors.Is(err, ErrInvalidToken) || !strings.HasPrefix(err.Error(), "seal: sign: ") {
				t.Fatalf("unexpected KMS error: %v", err)
			}
		})
	}
	for _, key := range []SigningKey{
		{Algorithm: "RS256", Signer: rsaVector(t)},
		generatedKey(t, "ES256"),
	} {
		t.Run(key.Algorithm+" message", func(t *testing.T) {
			wrapper := &messageSigner{Signer: key.Signer}
			key.Signer = wrapper
			ring := newRing(t, key)
			if len(wrapper.messages) != 1 || string(wrapper.messages[0]) != "seal: signing key probe" {
				t.Fatalf("probe did not receive the original message: %q", wrapper.messages)
			}
			s := newSigner(t, signerConfig(ring))
			raw := mustSign(t, s, signingToken())
			input, _, _ := strings.CutLast(raw, ".")
			if len(wrapper.messages) != 2 || string(wrapper.messages[1]) != input {
				t.Fatal("KMS did not receive the original signing input")
			}
			if _, err := signedVerifier(t, ring, key.Algorithm).Verify(t.Context(), raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestES256RejectsMalformedDER(t *testing.T) {
	one := big.NewInt(1)
	order := elliptic.P256().Params().N
	for _, pair := range [][2]*big.Int{{big.NewInt(0), one}, {one, big.NewInt(-1)}, {order, one}, {one, order}} {
		der, err := asn1.Marshal(struct{ R, S *big.Int }{pair[0], pair[1]})
		if err != nil {
			t.Fatal(err)
		}
		_, err = sign(signingKey{Algorithm: "ES256", Signer: fixedSigner{signature: der}}, nil)
		if err == nil {
			t.Fatalf("accepted invalid scalars: %v", pair)
		}
	}
	valid := []byte{0x30, 0x06, 2, 1, 1, 2, 1, 1}
	for _, der := range [][]byte{
		nil, valid[:5], append(slices.Clone(valid), 0),
		{0x30, 0x09, 2, 1, 1, 2, 1, 1, 2, 1, 1},
	} {
		_, err := sign(signingKey{Algorithm: "ES256", Signer: fixedSigner{signature: der}}, nil)
		if err == nil {
			t.Fatalf("accepted invalid DER: %x", der)
		}
	}
}

func serveKeys(handler http.Handler, method, tag string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/keys", nil)
	if tag != "" {
		req.Header.Set("If-None-Match", tag)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func expectedTag(jwks []byte) string {
	digest := sha256.Sum256(jwks)
	return `"` + b64(digest[:16]) + `"`
}

func TestKeyRingHandler(t *testing.T) {
	rsaKey := SigningKey{ID: "z", Algorithm: "RS256", Signer: rsaVector(t)}
	ed := generatedKey(t, "EdDSA")
	ec := generatedKey(t, "ES256")
	ed.ID, ec.ID = "a", "c"
	ring := newRing(t, rsaKey)
	second := newRing(t, ed)
	for target, keys := range map[*KeyRing][]SigningKey{
		ring: {ed, ec, generatedKey(t, "HS256")}, second: {ec, rsaKey},
	} {
		for _, key := range keys {
			if err := target.Add(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	raw := ring.JWKS()
	if !bytes.Equal(raw, second.JWKS()) {
		t.Fatal("JWKS should be independent of insertion order, active key and HS256 keys")
	}
	var set struct{ Keys []map[string]json.RawMessage }
	if err := json.Unmarshal(raw, &set); err != nil || len(set.Keys) != 3 {
		t.Fatalf("invalid key set: %s: %v", raw, err)
	}
	for i, key := range set.Keys {
		if string(key["kid"]) != []string{`"a"`, `"c"`, `"z"`}[i] ||
			string(key["kty"]) != []string{`"OKP"`, `"EC"`, `"RSA"`}[i] ||
			string(key["alg"]) != []string{`"EdDSA"`, `"ES256"`, `"RS256"`}[i] ||
			string(key["use"]) != `"sig"` {
			t.Fatalf("invalid key: %s", key)
		}
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, exists := key[private]; exists {
				t.Fatalf("published a private member: %s", private)
			}
		}
	}
	tag := expectedTag(raw)
	for _, tc := range []struct {
		method, ifNoneMatch string
		status              int
	}{
		{"GET", "", 200},
		{"HEAD", "", 200},
		{"GET", `"stale"`, 200},
		{"GET", tag, 304},
		{"HEAD", tag, 304},
		{"GET", `"stale", ` + tag, 304},
		{"GET", "W/" + tag, 304},
		{"GET", "*", 304},
		{"GET", `W/"stale"`, 200},
		{"POST", tag, 405},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.method, tc.status), func(t *testing.T) {
			w := serveKeys(ring.Handler(0), tc.method, tc.ifNoneMatch)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
			if tc.status == 405 {
				if w.Header().Get("Allow") != "GET, HEAD" {
					t.Fatalf("Allow: %v", w.Header())
				}
				return
			}
			if w.Header().Get("Content-Type") != "application/jwk-set+json" ||
				w.Header().Get("Cache-Control") != "public, max-age=300" || w.Header().Get("ETag") != tag {
				t.Fatalf("headers: %v", w.Header())
			}
			if tc.status == 200 && w.Header().Get("Content-Length") != strconv.Itoa(len(raw)) {
				t.Fatalf("Content-Length: %v", w.Header())
			}
			if tc.method == "GET" && tc.status == 200 {
				if !bytes.Equal(w.Body.Bytes(), raw) {
					t.Fatal("wrong response body")
				}
			} else if w.Body.Len() != 0 {
				t.Fatal("unexpected response body")
			}
		})
	}
	if got := serveKeys(ring.Handler(23*time.Second), "GET", "").Header().Get("Cache-Control"); got != "public, max-age=23" {
		t.Fatal(got)
	}
}

func TestKeyRingRotation(t *testing.T) {
	old, next := generatedKey(t, "EdDSA"), generatedKey(t, "EdDSA")
	ring := newRing(t, old)
	s := newSigner(t, signerConfig(ring))
	v := signedVerifier(t, ring, "EdDSA")
	h := ring.Handler(time.Minute)
	initial := serveKeys(h, "GET", "")
	oldToken := mustSign(t, s, signingToken())
	if err := ring.Activate(next.ID); err == nil {
		t.Fatal("activated unknown key")
	}
	if err := ring.Remove(next.ID); err == nil {
		t.Fatal("removed unknown key")
	}
	if err := ring.Remove(old.ID); err == nil {
		t.Fatal("removed active key")
	}
	if err := ring.Add(next); err != nil {
		t.Fatal(err)
	}
	published := serveKeys(h, "GET", initial.Header().Get("ETag"))
	if published.Code != 200 || ring.Active() != old.ID || bytes.Equal(published.Body.Bytes(), initial.Body.Bytes()) ||
		published.Header().Get("ETag") == initial.Header().Get("ETag") || mustSign(t, s, signingToken()) != oldToken {
		t.Fatal("Add did not publish the next key while retaining the active key")
	}
	if err := ring.Activate(next.ID); err != nil {
		t.Fatal(err)
	}
	if ring.Active() != next.ID || serveKeys(h, "GET", published.Header().Get("ETag")).Code != 304 {
		t.Fatal("Activate did not preserve the published key set")
	}
	nextToken := mustSign(t, s, signingToken())
	if nextToken == oldToken {
		t.Fatal("activation did not change the signing key")
	}
	for _, raw := range []string{oldToken, nextToken} {
		if _, err := v.Verify(t.Context(), raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := ring.Remove(old.ID); err != nil {
		t.Fatal(err)
	}
	after := serveKeys(h, "GET", published.Header().Get("ETag"))
	if after.Code != 200 || bytes.Contains(after.Body.Bytes(), []byte(old.ID)) ||
		after.Header().Get("ETag") == published.Header().Get("ETag") {
		t.Fatal("removed key is still published")
	}
	if _, err := v.Verify(t.Context(), oldToken); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("retired token: %v", err)
	}
	if _, err := v.Verify(t.Context(), nextToken); err != nil {
		t.Fatal(err)
	}
}

func TestKeyRingConcurrent(t *testing.T) {
	old := generatedKey(t, "EdDSA")
	ring := newRing(t, old)
	s := newSigner(t, signerConfig(ring))
	v := signedVerifier(t, ring, "EdDSA")
	h := ring.Handler(0)
	start, done := make(chan struct{}), make(chan struct{})
	var readers sync.WaitGroup
	var inFlight sync.RWMutex
	for range 4 {
		readers.Go(func() {
			<-start
			for {
				inFlight.RLock()
				raw, err := s.Sign(t.Context(), signingToken())
				if err == nil {
					_, err = v.Verify(t.Context(), raw)
				}
				inFlight.RUnlock()
				if err != nil {
					t.Error(err)
					return
				}
				w := serveKeys(h, "GET", "")
				if w.Code != http.StatusOK || w.Header().Get("ETag") != expectedTag(w.Body.Bytes()) {
					t.Error("JWKS body and ETag do not belong to the same snapshot")
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		})
	}
	close(start)
	defer func() {
		close(done)
		readers.Wait()
	}()
	for range 24 {
		next := generatedKey(t, "EdDSA")
		if err := ring.Add(next); err != nil {
			t.Fatal(err)
		}
		if err := ring.Activate(next.ID); err != nil {
			t.Fatal(err)
		}
		// Allow requests that used the old key to finish before retiring it.
		inFlight.Lock()
		err := ring.Remove(old.ID)
		inFlight.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		old = next
	}
}

func BenchmarkKeyRingKey(b *testing.B) {
	key := generatedKey(b, "EdDSA")
	ring := newRing(b, key)
	ctx := b.Context()
	for b.Loop() {
		if _, err := ring.Key(ctx, key.ID, key.Algorithm); err != nil {
			b.Fatal(err)
		}
	}
}

func TestZeroKeyRing(t *testing.T) {
	var ring KeyRing
	if ring.Active() != "" || string(ring.JWKS()) != `{"keys":[]}` {
		t.Fatalf("zero ring: active %q, JWKS %s", ring.Active(), ring.JWKS())
	}
	if _, err := ring.Key(t.Context(), "kid", "EdDSA"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("Key: %v", err)
	}
	if w := serveKeys(ring.Handler(0), "GET", ""); w.Code != 200 || w.Body.String() != `{"keys":[]}` {
		t.Fatalf("Handler: %d %s", w.Code, w.Body)
	}
	key := generatedKey(t, "EdDSA")
	for name, err := range map[string]error{
		"Add": ring.Add(key), "Activate": ring.Activate(key.ID), "Remove": ring.Remove(key.ID),
	} {
		if !errors.Is(err, errZeroKeyRing) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := NewSigner(SignerConfig{Issuer: "https://issuer.example", Keys: &ring}); err == nil {
		t.Fatal("NewSigner accepted a zero ring")
	}
}

func TestIncompleteCurvePoint(t *testing.T) {
	if _, err := publicJWK("ES256", &ecdsa.PublicKey{Curve: elliptic.P256()}); err == nil {
		t.Fatal("missing coordinates accepted")
	}
}
