package seal

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestJWKSCacheHitUnknownKIDRefreshAndMinRefresh(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/keys" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Connection", "close")
		id := calls.Add(1)
		fmt.Fprintf(w, `{"keys":[{"kty":"oct","kid":"%d","k":%q}]}`, id, b64([]byte(secret)))
	}))
	defer srv.Close()
	synctest.Test(t, func(t *testing.T) {
		s := JWKS(srv.URL+"/keys", JWKSConfig{Client: srv.Client()})
		lookup := func(kid, alg string, want bool) {
			t.Helper()
			_, err := s.Key(t.Context(), kid, alg)
			if (err == nil) != want {
				t.Fatalf("lookup %s/%s: %v", kid, alg, err)
			}
		}
		lookup("1", "HS256", true)
		lookup("1", "HS256", true)
		lookup("1", "RS256", false)
		lookup("2", "HS256", false)
		if calls.Load() != 1 {
			t.Fatal(calls.Load())
		}
		time.Sleep(time.Minute)
		lookup("2", "HS256", true)
		lookup("1", "HS256", false)
		if calls.Load() != 2 {
			t.Fatal(calls.Load())
		}
	})
}

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestJWKSEffectiveTTLAndConcurrentMisses(t *testing.T) {
	for _, cfg := range []struct {
		header    string
		ttl, want time.Duration
	}{
		{"public, max-age=3", time.Hour, 3 * time.Second}, {`max-age="100"`, 5 * time.Second, 5 * time.Second},
		{"max-age=bad", 7 * time.Second, 7 * time.Second}, {"no-store", time.Hour, 0},
	} {
		t.Run(cfg.header, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var count atomic.Int32
				started := make(chan struct{})
				resume := make(chan struct{})
				client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
					if count.Add(1) == 1 {
						close(started)
						<-resume
					}
					w := httptest.NewRecorder()
					w.Header().Set("Cache-Control", cfg.header)
					fmt.Fprintf(w, `{"keys":[{"kty":"oct","kid":"orders","k":%q}]}`, b64([]byte(secret)))
					return w.Result(), nil
				})}
				s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, TTL: cfg.ttl, MinRefresh: time.Nanosecond})
				lookup := func() error { _, err := s.Key(t.Context(), "orders", "HS256"); return err }
				result := make(chan error, 2)
				go func() { result <- lookup() }()
				<-started
				cancelled, cancel := context.WithCancel(t.Context())
				cancel()
				if _, err := s.Key(cancelled, "orders", "HS256"); !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				go func() { result <- lookup() }()
				synctest.Wait()
				close(resume)
				e1, e2 := <-result, <-result
				if cfg.want == 0 {
					if (e1 == nil) == (e2 == nil) {
						t.Fatalf("uncached: %v, %v", e1, e2)
					}
					time.Sleep(time.Nanosecond)
				} else {
					if e1 != nil || e2 != nil {
						t.Fatalf("%v %v", e1, e2)
					}
					time.Sleep(cfg.want - time.Nanosecond)
					if err := lookup(); err != nil || count.Load() != 1 {
						t.Fatalf("before expiry %v calls %d", err, count.Load())
					}
					time.Sleep(time.Nanosecond)
				}
				if err := lookup(); err != nil || count.Load() != 2 {
					t.Fatalf("expired %v calls %d", err, count.Load())
				}
			})
		})
	}
}

func TestJWKSPublicKeysAndInvalidResponses(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	point, _ := e.PublicKey.Bytes()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		j   jwk
		alg string
	}{
		{jwk{KTY: "RSA", N: b64(r.N.Bytes()), E: b64(big.NewInt(int64(r.E)).Bytes())}, "RS256"},
		{jwk{KTY: "EC", Crv: "P-256", X: b64(point[1:33]), Y: b64(point[33:])}, "ES256"},
		{jwk{KTY: "OKP", Crv: "Ed25519", X: b64(pub), Alg: "EdDSA", Use: "sig", KeyOps: []string{"verify"}}, "EdDSA"},
		{jwk{KTY: "OKP", Crv: "Ed25519", X: b64(pub), Alg: "RS256"}, ""},
		{jwk{KTY: "oct", Use: "enc"}, ""}, {jwk{KTY: "oct", KeyOps: []string{"sign"}}, ""},
		{jwk{KTY: "EC", Crv: "P-256", X: b64(bytes.Repeat([]byte{0xff}, 32)), Y: b64(bytes.Repeat([]byte{0xff}, 32))}, ""},
	} {
		k := tc.j.verificationKey()
		if k.alg != tc.alg {
			t.Fatal(tc.j, k)
		}
	}
	one, _ := json.Marshal(jwk{KTY: "oct", K: b64([]byte(secret))})
	for _, body := range []string{"{}", strings.Repeat("x", 1<<20+1), fmt.Sprintf(`{"keys":[%s,%s]}`, one, one)} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
		_, err := JWKS(srv.URL, JWKSConfig{}).Key(t.Context(), "", "HS256")
		srv.Close()
		if err == nil {
			t.Fatal("invalid key set")
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	if _, err := JWKS(srv.URL, JWKSConfig{}).Key(t.Context(), "", "RS256"); err == nil {
		t.Fatal("accepted 404")
	}
	srv.Close()
	for _, url := range []string{srv.URL, ":bad"} {
		if _, err := JWKS(url, JWKSConfig{}).Key(t.Context(), "", "RS256"); err == nil {
			t.Fatal(url)
		}
	}
}

func TestJWKSCancelledLookupDoesNotConsumeRefreshWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			w := httptest.NewRecorder()
			fmt.Fprintf(w, `{"keys":[{"kty":"oct","kid":"orders","k":%q}]}`, b64([]byte(secret)))
			return w.Result(), nil
		})}
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client})
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		for range 50 {
			if _, err := s.Key(cancelled, "orders", "HS256"); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled lookup returned %v", err)
			}
		}
		if calls.Load() != 0 {
			t.Fatal("cancelled lookup contacted issuer")
		}
		if _, err := s.Key(t.Context(), "orders", "HS256"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Key(cancelled, "orders", "HS256"); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled cached lookup returned %v", err)
		}
	})
}

func TestJWKSFailedRefreshPreservesFreshKeysAndThrottlesAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int32
		started := make(chan struct{})
		client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			if requests.Add(1) > 1 {
				close(started)
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			w := httptest.NewRecorder()
			fmt.Fprintf(w, `{"keys":[{"kty":"oct","kid":"current","k":%q}]}`, b64([]byte(secret)))
			return w.Result(), nil
		})}
		source := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, MinRefresh: time.Minute, TTL: 2 * time.Minute})
		if _, err := source.Key(t.Context(), "current", "HS256"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() { _, err := source.Key(ctx, "next", "HS256"); result <- err }()
		<-started
		if _, err := source.Key(t.Context(), "current", "HS256"); err != nil {
			t.Fatal("fresh key unavailable during refresh", err)
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if _, err := source.Key(t.Context(), "next", "HS256"); err != ErrUnauthenticated {
			t.Fatal(err)
		}
		if _, err := source.Key(t.Context(), "current", "HS256"); err != nil {
			t.Fatal("lost fresh key after cancellation", err)
		}
		if requests.Load() != 2 {
			t.Fatal(requests.Load())
		}
	})
}
