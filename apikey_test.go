package seal

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clock is a settable time source for tests.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *clock { return &clock{now: time.Unix(1_800_000_000, 0)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// countingAPIKeys counts lookups and can fail them.
type countingAPIKeys struct {
	APIKeyStore
	calls atomic.Int32
	err   error
}

func (s *countingAPIKeys) APIKey(ctx context.Context, id string) (*APIKey, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.APIKeyStore.APIKey(ctx, id)
}

func newAPIKey(t testing.TB, prefix string) (string, APIKey) {
	t.Helper()
	key, record, err := GenerateAPIKey(prefix)
	if err != nil {
		t.Fatal(err)
	}
	record.Subject, record.Tenant, record.Scopes = "partner-7", "store-7", []string{"orders:read"}
	return key, record
}

func apiKeyVerifier(t testing.TB, cfg APIKeyConfig) *APIKeyVerifier {
	t.Helper()
	v, err := NewAPIKeyVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestGenerateAPIKey(t *testing.T) {
	key, record, err := GenerateAPIKey("ordk")
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != len("ordk_")+apiKeyBodyLen || !strings.HasPrefix(key, "ordk_"+record.ID+"_") || len(record.ID) != apiKeyIDLen {
		t.Fatal(key, record.ID)
	}
	if record.Hash != HashAPIKey(key) {
		t.Fatal("hash")
	}
	if id, ok := apiKeyID(key, "ordk"); !ok || string(id[:]) != record.ID {
		t.Fatal("generated key does not parse")
	}
	other, _, _ := GenerateAPIKey("ordk")
	if other == key {
		t.Fatal("keys repeat")
	}
	for _, prefix := range []string{"", "Ordk", "1ordk", "or_dk", "ord-k", strings.Repeat("k", 17)} {
		if _, _, err := GenerateAPIKey(prefix); err == nil {
			t.Errorf("prefix %q accepted", prefix)
		}
	}
	if _, _, err := GenerateAPIKey(strings.Repeat("k", 16)); err != nil {
		t.Fatal(err)
	}
}

func TestAPIKeyIDRejectsMalformedKeys(t *testing.T) {
	key, _ := newAPIKey(t, "ordk")
	flip := func(i int) string {
		b := []byte(key)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		return string(b)
	}
	for _, bad := range []string{
		"", "ordk", "ordk_", key[:len(key)-1], key + "0", "ordx" + key[4:], "ord_" + key[5:],
		flip(6), flip(20), flip(len(key) - 1), // checksum mismatch
		strings.Replace(key, "_", "-", 2), key[:5] + "!" + key[6:],
		key[:5+apiKeyIDLen] + "x" + key[6+apiKeyIDLen:],
	} {
		if _, ok := apiKeyID(bad, "ordk"); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAPIKeyVerify(t *testing.T) {
	key, record := newAPIKey(t, "ordk")
	expired, expiredRecord := newAPIKey(t, "ordk")
	clk := newClock()
	expiredRecord.ExpiresAt = clk.Now()
	unknown, _ := newAPIKey(t, "ordk")
	stolen, stolenRecord := newAPIKey(t, "ordk")
	stolenRecord.Hash = record.Hash // stored hash of another key
	v := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: StaticAPIKeys(record, expiredRecord, stolenRecord), Now: clk.Now})
	claims, err := v.Verify(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "partner-7" || claims.Tenant != "store-7" || claims.ID != record.ID || len(claims.Scopes) != 1 {
		t.Fatalf("%+v", claims)
	}
	for _, bad := range []string{expired, unknown, stolen, "ordk_x", strings.Replace(key, "ordk", "othr", 1)} {
		if _, err := v.Verify(t.Context(), bad); err != ErrUnauthenticated {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// The record passed to StaticAPIKeys is copied.
	record.Scopes[0] = "changed"
	if claims, _ := v.Verify(t.Context(), key); claims.Scopes[0] != "orders:read" {
		t.Fatal(claims.Scopes)
	}
}

func TestAPIKeyStoreErrorsAndUnusableRecords(t *testing.T) {
	key, record := newAPIKey(t, "ordk")
	down := errors.New("database down")
	store := &countingAPIKeys{APIKeyStore: StaticAPIKeys(record), err: down}
	v := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: store})
	_, err := v.Verify(t.Context(), key)
	if !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, down) {
		t.Fatal(err)
	}
	// Failures are not cached.
	store.err = nil
	if _, err := v.Verify(t.Context(), key); err != nil || store.calls.Load() != 2 {
		t.Fatal(err, store.calls.Load())
	}
	for _, bad := range []*APIKey{nil, {ID: "other", Subject: "s"}, {ID: record.ID, Hash: record.Hash}} {
		v := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: badStore{bad}})
		if _, err := v.Verify(t.Context(), key); err != ErrUnauthenticated {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

type badStore struct{ record *APIKey }

func (s badStore) APIKey(context.Context, string) (*APIKey, error) { return s.record, nil }

func TestAPIKeyCache(t *testing.T) {
	key, record := newAPIKey(t, "ordk")
	unknown, _ := newAPIKey(t, "ordk")
	clk := newClock()
	store := &countingAPIKeys{APIKeyStore: StaticAPIKeys(record)}
	v := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: store, Now: clk.Now})
	for range 3 {
		if _, err := v.Verify(t.Context(), key); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(t.Context(), unknown); err != ErrUnauthenticated {
			t.Fatal(err)
		}
	}
	if store.calls.Load() != 2 {
		t.Fatal(store.calls.Load())
	}
	// A key with a bad checksum never reaches the store.
	if _, err := v.Verify(t.Context(), key[:len(key)-1]+"!"); err != ErrUnauthenticated || store.calls.Load() != 2 {
		t.Fatal(err)
	}
	clk.Add(time.Minute)
	if _, err := v.Verify(t.Context(), key); err != nil || store.calls.Load() != 3 {
		t.Fatal(err, store.calls.Load())
	}

	uncached := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: store, CacheTTL: -1})
	before := store.calls.Load()
	for range 3 {
		if _, err := uncached.Verify(t.Context(), key); err != nil {
			t.Fatal(err)
		}
	}
	if store.calls.Load() != before+3 {
		t.Fatal(store.calls.Load() - before)
	}
}

func TestAPIKeyExtraction(t *testing.T) {
	key, record := newAPIKey(t, "ordk")
	other, otherRecord := newAPIKey(t, "ordk")
	store := StaticAPIKeys(record, otherRecord)
	v := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: store, Query: "api_key", Bearer: true})
	plain := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Header: "x-partner-key", Store: store})
	for _, tc := range []struct {
		name    string
		v       *APIKeyVerifier
		target  string
		headers map[string][]string
		want    int
	}{
		{"header", v, "/", map[string][]string{"X-Api-Key": {key}}, 204},
		{"query", v, "/?a=1&api_key=" + key, nil, 204},
		{"bearer", v, "/", map[string][]string{"Authorization": {"Bearer " + key}}, 204},
		{"bearer with a JWT beside the header", v, "/", map[string][]string{"Authorization": {"Bearer eyJ.x.y"}, "X-Api-Key": {key}}, 204},
		{"custom header", plain, "/", map[string][]string{"X-Partner-Key": {key}}, 204},
		{"none", v, "/", nil, 401},
		{"two headers", v, "/", map[string][]string{"X-Api-Key": {key, other}}, 401},
		{"header and query", v, "/?api_key=" + other, map[string][]string{"X-Api-Key": {key}}, 401},
		{"bad query escape", v, "/?api_key=%zz", nil, 401},
		{"query disabled", plain, "/?api_key=" + key, nil, 401},
		{"bearer disabled", plain, "/", map[string][]string{"Authorization": {"Bearer " + key}}, 401},
		{"wrong key", v, "/", map[string][]string{"X-Api-Key": {key + "x"}}, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.v.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := RequireScopes(r.Context(), "orders:read"); err != nil {
					t.Error(err)
				}
				if c, _ := FromContext(r.Context()); c.Subject != "partner-7" {
					t.Error(c)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			maps.Copy(req.Header, tc.headers)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatal(w.Code)
			}
			if w.Code == 401 && (w.Header().Get("WWW-Authenticate") == "Bearer") != (tc.v == v) {
				t.Fatal(w.Header())
			}
		})
	}
}

func TestAPIKeyAuthenticate(t *testing.T) {
	key, record := newAPIKey(t, "ordk")
	v := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: StaticAPIKeys(record)})
	ctx, err := v.Authenticate(t.Context(), "Bearer "+key)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := FromContext(ctx); !ok || c.Subject != "partner-7" {
		t.Fatal(c)
	}
	// An API key is not forwarded downstream.
	if _, err := Forward(nil).Token(ctx); err != ErrUnauthenticated {
		t.Fatal(err)
	}
	for _, bad := range []string{"", key, "Basic " + key, "Bearer " + key + "x"} {
		if _, err := v.Authenticate(t.Context(), bad); err != ErrUnauthenticated {
			t.Errorf("%q: %v", bad, err)
		}
	}
	down := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: &countingAPIKeys{err: errors.New("down")}})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", key)
	down.HTTP(http.NotFoundHandler()).ServeHTTP(w, req)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}

func TestNewAPIKeyVerifier(t *testing.T) {
	if _, err := NewAPIKeyVerifier(APIKeyConfig{Prefix: "ordk"}); err == nil || !strings.Contains(err.Error(), "store is required") {
		t.Fatal(err)
	}
	if _, err := NewAPIKeyVerifier(APIKeyConfig{Prefix: "Bad", Store: StaticAPIKeys()}); err == nil || !strings.Contains(err.Error(), "prefix: an API key prefix") {
		t.Fatal(err)
	}
}

func BenchmarkAPIKeyVerify(b *testing.B) {
	key, record := newAPIKey(b, "ordk")
	v := apiKeyVerifier(b, APIKeyConfig{Prefix: "ordk", Store: StaticAPIKeys(record)})
	ctx := b.Context()
	b.Run("Verify", func(b *testing.B) {
		for b.Loop() {
			if _, err := v.Verify(ctx, key); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("AuthenticateRequest", func(b *testing.B) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-API-Key", key)
		for b.Loop() {
			if _, err := v.AuthenticateRequest(req); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Malformed", func(b *testing.B) {
		bad := key[:len(key)-1] + "!"
		for b.Loop() {
			if _, err := v.Verify(ctx, bad); err == nil {
				b.Fatal("accepted")
			}
		}
	})
}

// blockingAPIKeys holds every lookup until release is closed.
type blockingAPIKeys struct{ release chan struct{} }

func (s blockingAPIKeys) APIKey(ctx context.Context, id string) (*APIKey, error) {
	<-s.release
	return nil, nil
}

// A request whose context ends while the store is still answering is a
// failure to check the key, not a bad key: 503, without a challenge.
func TestAPIKeyTimeoutIsUnavailable(t *testing.T) {
	key, _ := newAPIKey(t, "ordk")
	store := blockingAPIKeys{release: make(chan struct{})}
	defer close(store.release)
	v := apiKeyVerifier(t, APIKeyConfig{Prefix: "ordk", Store: store, Bearer: true})
	ctx, cancel := context.WithTimeoutCause(t.Context(), time.Millisecond, errors.New("request deadline"))
	defer cancel()
	if _, err := v.Verify(ctx, key); !errors.Is(err, ErrKeysUnavailable) || err.Error() != "seal: verification keys unavailable: request deadline" {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	v.HTTP(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("authenticated") })).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal(w.Code, w.Header())
	}
}
