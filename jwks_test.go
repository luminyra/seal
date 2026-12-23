package seal

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// jwksKey is the Ed25519 key that the test key sets publish.
var jwksKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

// okp returns the public JWK of jwksKey with the given key ID.
func okp(kid string) string {
	return fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","kid":%q,"x":%q}`, kid, b64(jwksKey.Public().(ed25519.PublicKey)))
}

func TestJWKSCacheHitUnknownKIDRefreshAndMinRefresh(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/keys" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Connection", "close")
		id := calls.Add(1)
		fmt.Fprintf(w, `{"keys":[%s]}`, okp(fmt.Sprint(id)))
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
		lookup("1", "EdDSA", true)
		lookup("1", "EdDSA", true)
		lookup("1", "RS256", false)
		lookup("2", "EdDSA", false)
		if calls.Load() != 1 {
			t.Fatal(calls.Load())
		}
		time.Sleep(time.Minute)
		lookup("2", "EdDSA", true)
		lookup("1", "EdDSA", false)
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
		{"max-age=bad", 7 * time.Second, 7 * time.Second}, {"no-store", time.Hour, time.Nanosecond},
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
					fmt.Fprintf(w, `{"keys":[%s]}`, okp("orders"))
					return w.Result(), nil
				})}
				s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, TTL: cfg.ttl, MinRefresh: time.Nanosecond})
				lookup := func() error { _, err := s.Key(t.Context(), "orders", "EdDSA"); return err }
				result := make(chan error, 2)
				go func() { result <- lookup() }()
				<-started
				cancelled, cancel := context.WithCancel(t.Context())
				cancel()
				if _, err := s.Key(cancelled, "orders", "EdDSA"); !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				go func() { result <- lookup() }()
				synctest.Wait()
				close(resume)
				if e1, e2 := <-result, <-result; e1 != nil || e2 != nil {
					t.Fatalf("%v %v", e1, e2)
				}
				time.Sleep(cfg.want - time.Nanosecond)
				if err := lookup(); err != nil || count.Load() != 1 {
					t.Fatalf("before expiry %v calls %d", err, count.Load())
				}
				time.Sleep(time.Nanosecond)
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
	for _, body := range []string{"{}", strings.Repeat("x", 1<<20+1)} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
		_, err := JWKS(srv.URL, JWKSConfig{}).Key(t.Context(), "", "EdDSA")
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
			fmt.Fprintf(w, `{"keys":[%s]}`, okp("orders"))
			return w.Result(), nil
		})}
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client})
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		for range 50 {
			if _, err := s.Key(cancelled, "orders", "EdDSA"); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled lookup returned %v", err)
			}
		}
		if calls.Load() != 0 {
			t.Fatal("cancelled lookup contacted issuer")
		}
		if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Key(cancelled, "orders", "EdDSA"); !errors.Is(err, context.Canceled) {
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
			fmt.Fprintf(w, `{"keys":[%s]}`, okp("current"))
			return w.Result(), nil
		})}
		source := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, MinRefresh: time.Minute, TTL: 2 * time.Minute})
		if _, err := source.Key(t.Context(), "current", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() { _, err := source.Key(ctx, "next", "EdDSA"); result <- err }()
		<-started
		if _, err := source.Key(t.Context(), "current", "EdDSA"); err != nil {
			t.Fatal("fresh key unavailable during refresh", err)
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		// The request outlives the caller that started it; later callers
		// join it and see it time out.
		if _, err := source.Key(t.Context(), "next", "EdDSA"); err == nil || err == ErrUnauthenticated {
			t.Fatal(err)
		}
		// Until a fetch succeeds, lookups the key set cannot answer report
		// the failure rather than claim the key does not exist.
		if _, err := source.Key(t.Context(), "next", "EdDSA"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		if _, err := source.Key(t.Context(), "current", "EdDSA"); err != nil {
			t.Fatal("lost fresh key after cancellation", err)
		}
		if requests.Load() != 2 {
			t.Fatal(requests.Load())
		}
	})
}

// jwksServer answers key-set requests with fail, or else one key "orders"
// and the given Cache-Control header, counting the requests.
func jwksServer(header string, fail func(*http.Request) error) (*http.Client, *atomic.Int32) {
	var count atomic.Int32
	return &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		count.Add(1)
		if fail != nil {
			if err := fail(r); err != nil {
				return nil, err
			}
		}
		w := httptest.NewRecorder()
		if header != "" {
			w.Header().Set("Cache-Control", header)
		}
		fmt.Fprintf(w, `{"keys":[%s]}`, okp("orders"))
		return w.Result(), nil
	})}, &count
}

func TestJWKSShortCacheLifetimeHasFloorAndNoLockout(t *testing.T) {
	for _, header := range []string{"no-cache", "no-store", "max-age=1", "max-age=0"} {
		t.Run(header, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, count := jwksServer(header, nil)
				s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client})
				for i := range 10 {
					if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
						t.Fatalf("lookup %d: %v", i, err)
					}
					time.Sleep(30 * time.Second)
				}
				// Ten lookups over five minutes, with a one-minute floor.
				if got := count.Load(); got != 5 {
					t.Fatalf("requests %d", got)
				}
			})
		})
	}
}

func TestJWKSKeyRingHandlerWithShortMaxAge(t *testing.T) {
	key, err := GenerateKey("EdDSA")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyRing(key)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		handler := ring.Handler(30 * time.Second)
		client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			return w.Result(), nil
		})}
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client})
		for i := range 20 {
			if _, err := s.Key(t.Context(), key.ID, "EdDSA"); err != nil {
				t.Fatalf("lookup %d: %v", i, err)
			}
			time.Sleep(7 * time.Second)
		}
	})
}

func TestJWKSCancelledRefreshAfterExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var aborted atomic.Bool
		var calls atomic.Int32
		client, count := jwksServer("max-age=60", func(r *http.Request) error {
			if calls.Add(1) == 2 {
				close(started)
				<-release
				aborted.Store(r.Context().Err() != nil)
			}
			return nil
		})
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client})
		if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() { _, err := s.Key(ctx, "orders", "EdDSA"); result <- err }()
		<-started
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		close(release)
		if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
			t.Fatal("healthy issuer rejected after a cancelled refresh:", err)
		}
		if aborted.Load() || count.Load() != 2 {
			t.Fatalf("aborted %v requests %d", aborted.Load(), count.Load())
		}
	})
}

func TestJWKSFailedRefreshServesStaleKeysAndRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var failing atomic.Bool
		client, count := jwksServer("", func(*http.Request) error {
			if failing.Load() {
				return errors.New("connection reset")
			}
			return nil
		})
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, TTL: time.Minute})
		lookup := func(kid string) error { _, err := s.Key(t.Context(), kid, "EdDSA"); return err }
		if err := lookup("orders"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		failing.Store(true)
		if err := lookup("orders"); err != nil || count.Load() != 2 {
			t.Fatalf("stale key %v requests %d", err, count.Load())
		}
		if err := lookup("orders"); err != nil || count.Load() != 2 {
			t.Fatalf("retry before delay %v requests %d", err, count.Load())
		}
		if err := lookup("unknown"); err == nil || errors.Is(err, ErrUnauthenticated) || count.Load() != 2 {
			t.Fatalf("unknown key during backoff %v requests %d", err, count.Load())
		}
		failing.Store(false)
		time.Sleep(jwksRetryDelay)
		if err := lookup("orders"); err != nil || count.Load() != 3 {
			t.Fatalf("retry %v requests %d", err, count.Load())
		}
		time.Sleep(time.Minute - time.Nanosecond)
		if err := lookup("orders"); err != nil || count.Load() != 3 {
			t.Fatalf("refreshed key %v requests %d", err, count.Load())
		}
	})
}

func TestJWKSUnknownKeyIDsAreRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, count := jwksServer("", nil)
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client})
		var wg sync.WaitGroup
		for i := range 100 {
			wg.Go(func() {
				if _, err := s.Key(t.Context(), fmt.Sprint("random-", i), "EdDSA"); err != ErrUnauthenticated {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		for i := range 59 {
			time.Sleep(time.Second)
			if _, err := s.Key(t.Context(), fmt.Sprint("later-", i), "EdDSA"); err != ErrUnauthenticated {
				t.Fatal(err)
			}
		}
		if count.Load() != 1 {
			t.Fatalf("requests %d", count.Load())
		}
		time.Sleep(time.Second)
		if _, err := s.Key(t.Context(), "after", "EdDSA"); err != ErrUnauthenticated || count.Load() != 2 {
			t.Fatalf("%v requests %d", err, count.Load())
		}
	})
}

func TestJWKSConcurrentExpiredLookupsShareOneRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, count := jwksServer("", nil)
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, TTL: time.Minute})
		if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if count.Load() != 2 {
			t.Fatalf("requests %d", count.Load())
		}
	})
}

func TestJWKSMaxStale(t *testing.T) {
	var clock atomic.Int64
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	advance := func(d time.Duration) { clock.Add(int64(d)) }
	failure := errors.New("unavailable")
	for _, tc := range []struct {
		maxStale, want time.Duration
	}{{0, time.Hour}, {10 * time.Minute, 10 * time.Minute}, {-1, 0}} {
		t.Run(fmt.Sprint(tc.maxStale), func(t *testing.T) {
			clock.Store(0)
			var failing atomic.Bool
			client, _ := jwksServer("", func(*http.Request) error {
				if failing.Load() {
					return failure
				}
				return nil
			})
			s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, TTL: time.Minute, MaxStale: tc.maxStale, Now: now})
			lookup := func() error { _, err := s.Key(t.Context(), "orders", "EdDSA"); return err }
			if err := lookup(); err != nil {
				t.Fatal(err)
			}
			failing.Store(true)
			advance(time.Minute)
			if tc.want > 0 {
				if err := lookup(); err != nil {
					t.Fatal("stale key rejected at expiry:", err)
				}
				advance(tc.want - time.Nanosecond)
				if err := lookup(); err != nil {
					t.Fatal("stale key rejected before MaxStale:", err)
				}
				advance(time.Nanosecond)
				// Within the retry delay: no request, no usable keys, and
				// the last fetch error.
				if err := lookup(); !errors.Is(err, failure) {
					t.Fatal("stale key accepted after MaxStale:", err)
				}
				advance(jwksRetryDelay)
			}
			if err := lookup(); !errors.Is(err, failure) {
				t.Fatal("expected the fetch error, got", err)
			}
		})
	}
}

func TestJWKSRejectsInsecureURLsAndRedirects(t *testing.T) {
	cfg := testConfig()
	for _, tc := range []struct {
		url   string
		allow bool
		ok    bool
	}{
		{"https://issuer.example/keys", false, true},
		{"http://127.0.0.1:8080/keys", false, true},
		{"http://[::1]/keys", false, true},
		{"http://localhost/keys", false, true},
		{"http://issuer.internal/keys", true, true},
		{"http://issuer.internal/keys", false, false},
		{"ftp://issuer.example/keys", true, false},
		{"/keys", true, false},
		{":bad", true, false},
	} {
		cfg.Keys = JWKS(tc.url, JWKSConfig{AllowHTTP: tc.allow})
		if _, err := NewVerifier(cfg); (err == nil) != tc.ok {
			t.Errorf("%s allow %v: %v", tc.url, tc.allow, err)
		}
		if !tc.ok {
			if _, err := cfg.Keys.Key(t.Context(), "", "EdDSA"); err == nil || errors.Is(err, ErrUnauthenticated) {
				t.Errorf("%s fetched: %v", tc.url, err)
			}
		}
	}

	var plain atomic.Int32
	insecure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plain.Add(1)
		fmt.Fprintf(w, `{"keys":[%s]}`, okp("orders"))
	}))
	defer insecure.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			http.Redirect(w, r, "/moved", http.StatusFound)
			return
		}
		// 10.0.0.1 is not a loopback address, but the request reaches
		// the plain server through the test transport.
		http.Redirect(w, r, "http://10.0.0.1/keys", http.StatusFound)
	}))
	defer secure.Close()
	client := secure.Client()
	base := client.Transport.(*http.Transport).Clone()
	client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "10.0.0.1" {
			r = r.Clone(r.Context())
			r.URL.Host = strings.TrimPrefix(insecure.URL, "http://")
		}
		return base.RoundTrip(r)
	})
	for _, allow := range []bool{false, true} {
		s := JWKS(secure.URL+"/keys", JWKSConfig{Client: client, AllowHTTP: allow})
		_, err := s.Key(t.Context(), "orders", "EdDSA")
		if (err == nil) != allow {
			t.Fatalf("redirect to http, allow %v: %v", allow, err)
		}
	}
	if plain.Load() != 1 {
		t.Fatalf("plain requests %d", plain.Load())
	}
	stop := errors.New("no redirects")
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return stop }
	if _, err := JWKS(secure.URL+"/keys", JWKSConfig{Client: client}).Key(t.Context(), "orders", "EdDSA"); !errors.Is(err, stop) {
		t.Fatal("ignored the client's redirect policy:", err)
	}
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/again", http.StatusFound)
	}))
	defer loop.Close()
	if _, err := JWKS(loop.URL, JWKSConfig{}).Key(t.Context(), "orders", "EdDSA"); err == nil || !strings.Contains(err.Error(), "10 redirects") {
		t.Fatal(err)
	}
}

func TestJWKSIgnoresSymmetricKeys(t *testing.T) {
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		fmt.Fprintf(w, `{"keys":[{"kty":"oct","kid":"shared","k":%q},%s]}`, b64([]byte(secret)), okp("orders"))
		return w.Result(), nil
	})}
	s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client})
	if _, err := s.Key(t.Context(), "shared", "HS256"); err != ErrUnauthenticated {
		t.Fatal("accepted a fetched HS256 secret:", err)
	}
	if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
		t.Fatal(err)
	}
}

// Keys sharing an identifier are dropped; the rest of the set still works.
func TestJWKSDropsAmbiguousKeyIDs(t *testing.T) {
	body := fmt.Sprintf(`{"keys":[%s,%s,%s,%s,%s]}`, okp(""), okp(""), okp("dup"), okp("dup"), okp("orders"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	s := JWKS(srv.URL, JWKSConfig{Client: srv.Client()})
	if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"", "dup"} {
		if _, err := s.Key(t.Context(), kid, "EdDSA"); err != ErrUnauthenticated {
			t.Fatal(kid, err)
		}
	}
}

// While the issuer hangs, a known key is used after at most a second,
// counted from the start of the refresh, and a single request is under way.
func TestJWKSHangingRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var hanging atomic.Bool
		client, count := jwksServer("", func(r *http.Request) error {
			if hanging.Load() {
				<-r.Context().Done()
				return r.Context().Err()
			}
			return nil
		})
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, TTL: time.Minute})
		lookup := func(ctx context.Context, kid, alg string) (time.Duration, error) {
			start := time.Now()
			_, err := s.Key(ctx, kid, alg)
			return time.Since(start), err
		}
		if _, err := lookup(t.Context(), "orders", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		hanging.Store(true)
		short, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if d, err := lookup(short, "orders", "EdDSA"); err != nil || d != time.Second {
			t.Fatalf("first lookup: %v after %v, want the old key after 1s", err, d)
		}
		if d, err := lookup(t.Context(), "orders", "EdDSA"); err != nil || d != 0 {
			t.Fatalf("second lookup: %v after %v, want the old key at once", err, d)
		}
		// Neither a key ID nor an algorithm that is new can be answered
		// before the refresh ends, 10 seconds after it started.
		if d, err := lookup(t.Context(), "unknown", "EdDSA"); !errors.Is(err, context.DeadlineExceeded) || d != 9*time.Second {
			t.Fatalf("unknown key: %v after %v, want the fetch error after 9s", err, d)
		}
		time.Sleep(jwksRetryDelay)
		if d, err := lookup(t.Context(), "orders", "ES256"); !errors.Is(err, ErrUnauthenticated) || d != jwksRequestTimeout {
			t.Fatalf("other algorithm: %v after %v", err, d)
		}
		if count.Load() != 3 {
			t.Fatalf("requests %d, want 3", count.Load())
		}
		// Past MaxStale the old key is not used, so a lookup waits.
		time.Sleep(time.Hour)
		if d, err := lookup(t.Context(), "orders", "EdDSA"); !errors.Is(err, context.DeadlineExceeded) || d != jwksRequestTimeout {
			t.Fatalf("after MaxStale: %v after %v", err, d)
		}
	})
}

// A key that the issuer has withdrawn is refused as soon as a refresh that
// takes less than a second says so.
func TestJWKSSlowRefreshWithdrawsKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kid, delay := "orders", time.Duration(0)
		client := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			name := kid
			time.Sleep(delay)
			w := httptest.NewRecorder()
			fmt.Fprintf(w, `{"keys":[%s]}`, okp(name))
			return w.Result(), nil
		})}
		s := JWKS("https://issuer.example/keys", JWKSConfig{Client: client, TTL: time.Minute})
		if _, err := s.Key(t.Context(), "orders", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		kid, delay = "next", 999*time.Millisecond
		if _, err := s.Key(t.Context(), "orders", "EdDSA"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("withdrawn key: %v", err)
		}
		if _, err := s.Key(t.Context(), "next", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		// One that takes longer goes on in the background.
		time.Sleep(time.Minute)
		kid, delay = "last", 3*time.Second
		if _, err := s.Key(t.Context(), "next", "EdDSA"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if _, err := s.Key(t.Context(), "next", "EdDSA"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("withdrawn key after the refresh: %v", err)
		}
		if _, err := s.Key(t.Context(), "last", "EdDSA"); err != nil {
			t.Fatal(err)
		}
	})
}
