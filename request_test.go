package seal

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type authFunc func(*http.Request) (context.Context, error)

func (f authFunc) AuthenticateRequest(r *http.Request) (context.Context, error) { return f(r) }

func TestAuthenticated(t *testing.T) {
	for _, tc := range []struct {
		err       error
		challenge string
		status    int
	}{
		{nil, "Bearer", 204},
		{ErrUnauthenticated, "Bearer", 401},
		{fmt.Errorf("%w: wrapped", ErrUnauthenticated), "", 401},
		{fmt.Errorf("%w: not allowed", ErrForbidden), "Bearer", 403},
		{unavailable(errors.New("down")), "Bearer", 503},
	} {
		h := Authenticated(authFunc(func(r *http.Request) (context.Context, error) {
			return WithClaims(r.Context(), &Claims{Subject: "s"}), tc.err
		}), tc.challenge, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c, _ := FromContext(r.Context()); c.Subject != "s" {
				t.Error("claims not passed on")
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		wantChallenge := ""
		if tc.status == 401 {
			wantChallenge = tc.challenge
		}
		if w.Code != tc.status || w.Header().Get("WWW-Authenticate") != wantChallenge {
			t.Errorf("%v: %d %q", tc.err, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
	// unavailable does not wrap twice.
	err := unavailable(errors.New("down"))
	if unavailable(err) != err {
		t.Fatal("wrapped twice")
	}
}

// Every authenticator in seal fits the interface.
var _ = []RequestAuthenticator{(*Verifier)(nil), (*APIKeyVerifier)(nil), (*HMACVerifier)(nil), (*Introspector)(nil), (*MTLS)(nil)}

func TestVerifierAuthenticateRequest(t *testing.T) {
	v := verifier(t, testConfig())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token([]byte(secret), header, payload))
	ctx, err := v.AuthenticateRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := FromContext(ctx); c.Subject != "customer-7" {
		t.Fatal(c)
	}
}

func TestCache(t *testing.T) {
	clk := newClock()
	var loads atomic.Int32
	c := newCache(2, 0, time.Second, clk.Now, func(_ context.Context, key string) (string, time.Duration, error) {
		loads.Add(1)
		if key == "bad" {
			return "", time.Minute, errors.New("bad key")
		}
		return "v" + key, time.Minute, nil
	})
	c.keep = func(k string) string { return k + "" }
	get := func(key, want string) {
		t.Helper()
		v, err := c.get(t.Context(), key)
		if err != nil || v != want {
			t.Fatalf("%s: %q %v", key, v, err)
		}
	}
	get("a", "va")
	get("a", "va")
	get("b", "vb")
	if loads.Load() != 2 {
		t.Fatal(loads.Load())
	}
	// A full cache evicts an entry for a new one.
	get("c", "vc")
	if len(c.entries) != 2 {
		t.Fatal(len(c.entries))
	}
	// Errors are not cached.
	for range 2 {
		if _, err := c.get(t.Context(), "bad"); err == nil {
			t.Fatal("no error")
		}
	}
	if loads.Load() != 5 {
		t.Fatal(loads.Load())
	}
	clk.Add(time.Minute)
	get("c", "vc")
	if loads.Load() != 6 {
		t.Fatal(loads.Load())
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.get(cancelled, "z"); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrKeysUnavailable) {
		t.Fatal(err)
	}
	// Expired entries are dropped first when the cache is full.
	clk.Add(time.Minute)
	get("d", "vd")
	get("e", "ve")
	if len(c.entries) != 2 {
		t.Fatal(len(c.entries))
	}
}

func TestCacheWaiterCancelledAfterLoad(t *testing.T) {
	release := make(chan struct{})
	c := newCache(1, 0, time.Second, time.Now, func(ctx context.Context, key string) (int, time.Duration, error) {
		<-release
		return 1, time.Minute, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { _, err := c.get(ctx, "k"); done <- err }()
	waitFor(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.calls) == 1
	})
	cancel()
	close(release)
	if err := <-done; !errors.Is(err, context.Canceled) || !errors.Is(err, ErrKeysUnavailable) {
		t.Fatal(err)
	}
	if v, err := c.get(t.Context(), "k"); err != nil || v != 1 {
		t.Fatal(v, err)
	}
}

func TestBoundedCredentialLookups(t *testing.T) {
	var active, peak atomic.Int32
	release := make(chan struct{})
	c := newCache(4, 3, time.Second, time.Now, func(ctx context.Context, key int) (*int, time.Duration, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		<-release
		return &key, time.Minute, nil
	})
	done := make(chan struct{}, 64)
	for i := range 64 {
		go func() { c.get(t.Context(), i); done <- struct{}{} }()
	}
	waitFor(t, func() bool { return active.Load() >= 3 })
	time.Sleep(20 * time.Millisecond)
	close(release)
	for range 64 {
		<-done
	}
	if peak.Load() > 3 {
		t.Fatal(peak.Load())
	}
}

func TestNegativesCannotEvictCredentials(t *testing.T) {
	loads := 0
	c := newCache(1, 0, time.Second, time.Now, func(ctx context.Context, key int) (*int, time.Duration, error) {
		if key != 1 {
			return nil, time.Minute, nil
		}
		loads++
		return &key, time.Minute, nil
	})
	for _, k := range []int{1, 2, 3, 4, 1} {
		if _, err := c.get(t.Context(), k); err != nil {
			t.Fatal(err)
		}
	}
	if loads != 1 {
		t.Fatalf("credential fetched %d times", loads)
	}
}
