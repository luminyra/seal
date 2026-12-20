package seal

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// introspectionServer answers RFC 7662 requests from a table of tokens.
type introspectionServer struct {
	*httptest.Server
	t      *testing.T
	mu     sync.Mutex
	tokens map[string]string // token to response body
	auth   string            // expected Authorization header
	status int
	calls  atomic.Int32
	block  chan struct{} // when set, requests wait for it
}

func newIntrospectionServer(t *testing.T) *introspectionServer {
	s := &introspectionServer{t: t, tokens: map[string]string{}, auth: "Basic b3JkZXJzOnMlM0FjcmV0"} // orders:s%3Acret
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		s.mu.Lock()
		block, status, auth := s.block, s.status, s.auth
		s.mu.Unlock()
		if block != nil {
			<-block
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected request %s %v", r.Method, r.Header)
		}
		if r.Header.Get("Authorization") != auth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		if hint := r.PostFormValue("token_type_hint"); hint != "" && hint != "access_token" {
			t.Errorf("hint %q", hint)
		}
		s.mu.Lock()
		body, ok := s.tokens[r.PostFormValue("token")]
		s.mu.Unlock()
		if !ok {
			body = `{"active":false}`
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *introspectionServer) set(token, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = body
}

func introspector(t *testing.T, s *introspectionServer, change func(*IntrospectionConfig)) *Introspector {
	t.Helper()
	cfg := IntrospectionConfig{URL: s.URL + "/introspect", ClientID: "orders", ClientSecret: "s:cret", Client: s.Client()}
	if change != nil {
		change(&cfg)
	}
	in, err := NewIntrospector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestIntrospectorVerify(t *testing.T) {
	s := newIntrospectionServer(t)
	clk := newClock()
	exp := clk.Now().Add(time.Hour).Unix()
	s.set("opaque-1", fmt.Sprintf(`{"active":true,"sub":"customer-7","tid":"store-7","iss":"https://id.example","aud":["orders","billing"],"scope":"orders:read orders:write","client_id":"web","jti":"j1","exp":%d,"iat":%d}`, exp, clk.Now().Unix()))
	in := introspector(t, s, func(c *IntrospectionConfig) {
		c.Now, c.Issuer, c.Audience, c.TokenTypeHint = clk.Now, "https://id.example", []string{"orders"}, "access_token"
	})
	c, err := in.Verify(t.Context(), "opaque-1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "customer-7" || c.Tenant != "store-7" || c.ID != "j1" || len(c.Scopes) != 2 || len(c.Audience) != 2 ||
		c.ExpiresAt.Unix() != exp || !c.IssuedAt.Equal(clk.Now()) || string(c.Raw["client_id"]) != `"web"` {
		t.Fatalf("%+v", c)
	}
	for _, tc := range []struct{ name, body string }{
		{"inactive", `{"active":false,"sub":"x"}`},
		{"active missing", `{"sub":"x"}`},
		{"active string", `{"active":"true","sub":"x"}`},
		{"no subject", `{"active":true,"iss":"https://id.example","aud":"orders"}`},
		{"null subject", `{"active":true,"sub":null}`},
		{"wrong issuer", `{"active":true,"sub":"x","iss":"https://other.example","aud":"orders"}`},
		{"wrong audience", `{"active":true,"sub":"x","iss":"https://id.example","aud":"billing"}`},
		{"bad audience", `{"active":true,"sub":"x","iss":"https://id.example","aud":7}`},
		{"bad scope", `{"active":true,"sub":"x","iss":"https://id.example","aud":"orders","scope":7}`},
		{"bad exp", `{"active":true,"sub":"x","iss":"https://id.example","aud":"orders","exp":"soon"}`},
		{"expired", fmt.Sprintf(`{"active":true,"sub":"x","iss":"https://id.example","aud":"orders","exp":%d}`, clk.Now().Unix())},
		{"not yet valid", fmt.Sprintf(`{"active":true,"sub":"x","iss":"https://id.example","aud":"orders","nbf":%d}`, clk.Now().Unix()+1)},
	} {
		s.set(tc.name, tc.body)
		if _, err := in.Verify(t.Context(), tc.name); err != ErrUnauthenticated {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	for _, bad := range []string{"", "a\nb", strings.Repeat("x", maxTokenSize+1)} {
		if _, err := in.Verify(t.Context(), bad); err != ErrUnauthenticated {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// Without Issuer and Audience, and with AllowEmptySubject, any active
	// token passes.
	open := introspector(t, s, func(c *IntrospectionConfig) { c.AllowEmptySubject = true })
	s.set("client-token", `{"active":true,"client_id":"batch"}`)
	if c, err := open.Verify(t.Context(), "client-token"); err != nil || c.Subject != "" {
		t.Fatal(err)
	}
}

func TestIntrospectorCache(t *testing.T) {
	s := newIntrospectionServer(t)
	clk := newClock()
	s.set("long", `{"active":true,"sub":"a"}`)
	s.set("short", fmt.Sprintf(`{"active":true,"sub":"b","exp":%d}`, clk.Now().Add(20*time.Second).Unix()))
	in := introspector(t, s, func(c *IntrospectionConfig) { c.Now = clk.Now })
	verify := func(token string, want error) {
		t.Helper()
		if _, err := in.Verify(t.Context(), token); err != want {
			t.Fatalf("%s: %v", token, err)
		}
	}
	for range 3 {
		verify("long", nil)
		verify("short", nil)
		verify("unknown", ErrUnauthenticated)
	}
	if s.calls.Load() != 3 {
		t.Fatal(s.calls.Load())
	}
	// The negative result expires after ten seconds.
	clk.Add(10 * time.Second)
	verify("unknown", ErrUnauthenticated)
	if s.calls.Load() != 4 {
		t.Fatal(s.calls.Load())
	}
	// A positive result is never cached past exp.
	clk.Add(10 * time.Second)
	verify("short", ErrUnauthenticated)
	verify("long", nil)
	if s.calls.Load() != 5 {
		t.Fatal(s.calls.Load())
	}
	clk.Add(40 * time.Second)
	verify("long", nil)
	if s.calls.Load() != 6 {
		t.Fatal(s.calls.Load())
	}

	uncached := introspector(t, s, func(c *IntrospectionConfig) { c.CacheTTL, c.NegativeTTL = -1, -1 })
	before := s.calls.Load()
	for range 2 {
		if _, err := uncached.Verify(t.Context(), "long"); err != nil {
			t.Fatal(err)
		}
		if _, err := uncached.Verify(t.Context(), "unknown"); err != ErrUnauthenticated {
			t.Fatal(err)
		}
	}
	if s.calls.Load() != before+4 {
		t.Fatal(s.calls.Load() - before)
	}
}

func TestIntrospectorConcurrentMissesShareOneRequest(t *testing.T) {
	s := newIntrospectionServer(t)
	s.set("t", `{"active":true,"sub":"a"}`)
	block := make(chan struct{})
	s.mu.Lock()
	s.block = block
	s.mu.Unlock()
	in := introspector(t, s, nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := in.Verify(context.Background(), "t"); err != nil {
				t.Error(err)
			}
		})
	}
	// A caller that gives up does not cancel the shared request.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { _, err := in.Verify(ctx, "t"); done <- err }()
	waitFor(t, func() bool { return s.calls.Load() == 1 })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || !errors.Is(err, ErrKeysUnavailable) {
		t.Fatal(err)
	}
	close(block)
	wg.Wait()
	if s.calls.Load() != 1 {
		t.Fatal(s.calls.Load())
	}
}

func TestIntrospectorFailures(t *testing.T) {
	s := newIntrospectionServer(t)
	s.set("t", `{"active":true,"sub":"a"}`)
	in := introspector(t, s, nil)
	for _, tc := range []struct {
		name   string
		status int
		auth   string
		want   string
	}{
		{"server error", 500, "", "HTTP 500"},
		{"rejected credentials", 0, "Basic other", "HTTP 401"},
	} {
		s.mu.Lock()
		s.status, s.auth = tc.status, map[bool]string{true: "Basic b3JkZXJzOnMlM0FjcmV0", false: tc.auth}[tc.auth == ""]
		s.mu.Unlock()
		_, err := in.Verify(t.Context(), "t")
		if !errors.Is(err, ErrKeysUnavailable) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "[]") }))
	defer invalid.Close()
	bad := introspector(t, s, func(c *IntrospectionConfig) { c.URL = invalid.URL })
	if _, err := bad.Verify(t.Context(), "t"); !errors.Is(err, ErrKeysUnavailable) || !strings.Contains(err.Error(), "invalid introspection response") {
		t.Fatal(err)
	}
	// A hung endpoint times out.
	hung := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-hung }))
	defer slow.Close()
	defer close(hung)
	timed := introspector(t, s, func(c *IntrospectionConfig) { c.URL, c.Client, c.Timeout = slow.URL, nil, 50*time.Millisecond })
	if _, err := timed.Verify(t.Context(), "t"); !errors.Is(err, ErrKeysUnavailable) || strings.Contains(err.Error(), "token=") {
		t.Fatal(err)
	}
	// Redirects are not followed.
	redirect := httptest.NewServer(http.RedirectHandler(s.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	moved := introspector(t, s, func(c *IntrospectionConfig) { c.URL = redirect.URL })
	if _, err := moved.Verify(t.Context(), "t"); !errors.Is(err, ErrKeysUnavailable) || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer t")
	moved.HTTP(http.NotFoundHandler()).ServeHTTP(w, req)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}

type staticTokens string

func (s staticTokens) Token(context.Context) (string, error) {
	if s == "" {
		return "", errors.New("no token")
	}
	return string(s), nil
}

func TestIntrospectorBearerClientAuth(t *testing.T) {
	s := newIntrospectionServer(t)
	s.auth = "Bearer service-token"
	s.set("t", `{"active":true,"sub":"a"}`)
	in := introspector(t, s, func(c *IntrospectionConfig) {
		c.ClientID, c.ClientSecret, c.Tokens = "", "", staticTokens("service-token")
	})
	if _, err := in.Verify(t.Context(), "t"); err != nil {
		t.Fatal(err)
	}
	none := introspector(t, s, func(c *IntrospectionConfig) { c.ClientID, c.ClientSecret, c.Tokens = "", "", staticTokens("") })
	if _, err := none.Verify(t.Context(), "t"); !errors.Is(err, ErrKeysUnavailable) || !strings.Contains(err.Error(), "no token") {
		t.Fatal(err)
	}
}

func TestIntrospectorAuthenticateAndHTTP(t *testing.T) {
	s := newIntrospectionServer(t)
	s.set("opaque-1", `{"active":true,"sub":"customer-7","scope":"orders:read"}`)
	in := introspector(t, s, nil)
	ctx, err := in.Authenticate(t.Context(), "Bearer opaque-1")
	if err != nil {
		t.Fatal(err)
	}
	// The opaque token is forwarded like a JWT.
	if tok, err := Forward(nil).Token(ctx); err != nil || tok != "opaque-1" {
		t.Fatal(tok, err)
	}
	if _, err := in.Authenticate(t.Context(), "Basic opaque-1"); err != ErrUnauthenticated {
		t.Fatal(err)
	}
	if _, err := in.Authenticate(t.Context(), "Bearer other"); err != ErrUnauthenticated {
		t.Fatal(err)
	}
	h := in.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := RequireScopes(r.Context(), "orders:read"); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for header, want := range map[string]int{"Bearer opaque-1": 204, "Bearer other": 401, "": 401} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want || (want == 401 && w.Header().Get("WWW-Authenticate") != "Bearer") {
			t.Errorf("%q: %d", header, w.Code)
		}
	}
}

func TestNewIntrospector(t *testing.T) {
	for _, tc := range []struct {
		cfg  IntrospectionConfig
		want string
	}{
		{IntrospectionConfig{URL: "https://id.example/introspect"}, "either a client ID and secret or a token source"},
		{IntrospectionConfig{URL: "https://id.example/introspect", ClientID: "a", ClientSecret: "b", Tokens: staticTokens("t")}, "either a client ID"},
		{IntrospectionConfig{URL: "http://id.example/introspect", ClientID: "a", ClientSecret: "b"}, "url: must use HTTPS"},
		{IntrospectionConfig{URL: "https://id.example/introspect", ClientID: "a"}, "client_secret: required with a client ID"},
	} {
		if _, err := NewIntrospector(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc.cfg, err)
		}
	}
}

func BenchmarkIntrospectorCached(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"active":true,"sub":"customer-7","scope":"orders:read"}`)
	}))
	defer srv.Close()
	in, err := NewIntrospector(IntrospectionConfig{URL: srv.URL, ClientID: "a", ClientSecret: "b", Client: srv.Client()})
	if err != nil {
		b.Fatal(err)
	}
	const token = "2YotnFZFEjr1zCsicMWpAA2YotnFZFEjr1zCsicMWpAA"
	ctx := b.Context()
	for b.Loop() {
		if _, err := in.Verify(ctx, token); err != nil {
			b.Fatal(err)
		}
	}
}
