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

// oidcProvider serves a discovery document and two key sets, each holding
// jwksKey under its own key ID.
type oidcProvider struct {
	*httptest.Server
	mu        sync.Mutex
	issuer    string // issuer in the document; the server URL when empty
	jwksPath  string // path in jwks_uri
	status    int    // discovery status; 200 when zero
	discovery atomic.Int32
	keys      atomic.Int32
}

func newOIDCProvider(t *testing.T) *oidcProvider {
	p := &oidcProvider{jwksPath: "/keys/a"}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		switch r.URL.Path {
		case discoveryPath:
			p.discovery.Add(1)
			if p.status != 0 {
				w.WriteHeader(p.status)
				return
			}
			issuer := p.issuer
			if issuer == "" {
				issuer = p.URL
			}
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"token_endpoint":%q}`, issuer, p.URL+p.jwksPath, p.URL+"/token")
		case "/keys/a", "/keys/b":
			p.keys.Add(1)
			fmt.Fprintf(w, `{"keys":[%s]}`, okp(strings.TrimPrefix(r.URL.Path, "/keys/")))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *oidcProvider) set(change func(*oidcProvider)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p)
}

func TestDiscover(t *testing.T) {
	p := newOIDCProvider(t)
	meta, err := Discover(t.Context(), p.URL, JWKSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if meta.Issuer != p.URL || meta.JWKSURI != p.URL+"/keys/a" || meta.TokenEndpoint != p.URL+"/token" {
		t.Fatalf("%+v", meta)
	}
	// A trailing slash on the issuer is not doubled, but the issuer must
	// still match exactly.
	if _, err := Discover(t.Context(), p.URL+"/", JWKSConfig{}); err == nil || !strings.Contains(err.Error(), "names issuer") {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*oidcProvider){
		"issuer mismatch": func(p *oidcProvider) { p.issuer = "https://evil.example" },
		"server error":    func(p *oidcProvider) { p.status = 500 },
		"bad jwks_uri":    func(p *oidcProvider) { p.jwksPath = ":bad" },
	} {
		p := newOIDCProvider(t)
		p.set(change)
		if _, err := Discover(t.Context(), p.URL, JWKSConfig{}); err == nil {
			t.Errorf("%s: discovered", name)
		}
	}
	for _, issuer := range []string{"", "issuer", "https://id.example?x=1", "http://id.example"} {
		if _, err := Discover(t.Context(), issuer, JWKSConfig{}); err == nil {
			t.Errorf("%q discovered", issuer)
		}
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `not json`)
	}))
	defer invalid.Close()
	if _, err := Discover(t.Context(), invalid.URL, JWKSConfig{}); err == nil || !strings.Contains(err.Error(), "invalid OpenID Provider discovery response") {
		t.Fatal(err)
	}
	// jwks_uri must use HTTPS unless HTTP is explicitly allowed: the
	// provider is on loopback, so point jwks_uri at a non-loopback host.
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"http://keys.example/jwks"}`, "http://"+r.Host)
	}))
	defer remote.Close()
	if _, err := Discover(t.Context(), remote.URL, JWKSConfig{}); err == nil || !strings.Contains(err.Error(), "no secure jwks_uri") {
		t.Fatal(err)
	}
	if _, err := Discover(t.Context(), remote.URL, JWKSConfig{AllowHTTP: true}); err != nil {
		t.Fatal(err)
	}
}

func TestOIDCVerifier(t *testing.T) {
	p := newOIDCProvider(t)
	v := verifier(t, VerifierConfig{
		Issuer: p.URL, Audience: []string{"orders"}, Algorithms: []string{"EdDSA"},
		Keys: OIDC(p.URL, JWKSConfig{Client: p.Client()}),
	})
	raw := token(jwksKey, `{"alg":"EdDSA","kid":"a"}`, fmt.Sprintf(`{"iss":%q,"sub":"customer-7","aud":"orders","exp":4102444800}`, p.URL))
	for range 3 {
		if c, err := v.Verify(t.Context(), raw); err != nil || c.Subject != "customer-7" {
			t.Fatal(err)
		}
	}
	if p.discovery.Load() != 1 || p.keys.Load() != 1 {
		t.Fatal(p.discovery.Load(), p.keys.Load())
	}
}

func TestOIDCRefresh(t *testing.T) {
	p := newOIDCProvider(t)
	clk := newClock()
	s := OIDC(p.URL, JWKSConfig{Client: p.Client(), TTL: time.Hour, Now: clk.Now})
	lookup := func(kid string) error {
		t.Helper()
		_, err := s.Key(t.Context(), kid, "EdDSA")
		return err
	}
	if err := lookup("a"); err != nil {
		t.Fatal(err)
	}
	// The provider moves its keys; until the document expires, the old key
	// set stays in use.
	p.set(func(p *oidcProvider) { p.jwksPath = "/keys/b" })
	if err := lookup("a"); err != nil || p.discovery.Load() != 1 {
		t.Fatal(err, p.discovery.Load())
	}
	clk.Add(time.Hour)
	// The stale document is used while rediscovery runs in the background.
	_ = lookup("a")
	waitFor(t, func() bool {
		s := s.(*oidcKeys)
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.keys.url == p.URL+"/keys/b"
	})
	if err := lookup("b"); err != nil || p.discovery.Load() != 2 {
		t.Fatal(err, p.discovery.Load())
	}
	if err := lookup("a"); err != ErrUnauthenticated {
		t.Fatal(err)
	}
}

func TestOIDCDiscoveryFailure(t *testing.T) {
	p := newOIDCProvider(t)
	p.set(func(p *oidcProvider) { p.status = 503 })
	clk := newClock()
	s := OIDC(p.URL, JWKSConfig{Client: p.Client(), Now: clk.Now})
	for range 3 {
		_, err := s.Key(t.Context(), "a", "EdDSA")
		if err == nil || errors.Is(err, ErrUnauthenticated) || !strings.Contains(err.Error(), "HTTP 503") {
			t.Fatal(err)
		}
	}
	// Failed discovery is retried at most every five seconds.
	if p.discovery.Load() != 1 {
		t.Fatal(p.discovery.Load())
	}
	p.set(func(p *oidcProvider) { p.status = 0 })
	clk.Add(5 * time.Second)
	if _, err := s.Key(t.Context(), "a", "EdDSA"); err != nil {
		t.Fatal(err)
	}
	// Through a verifier, the failure is ErrKeysUnavailable.
	p2 := newOIDCProvider(t)
	p2.set(func(p *oidcProvider) { p.status = 500 })
	v := verifier(t, VerifierConfig{Issuer: p2.URL, Audience: []string{"orders"}, Algorithms: []string{"EdDSA"}, Keys: OIDC(p2.URL, JWKSConfig{Client: p2.Client()})})
	raw := token(jwksKey, `{"alg":"EdDSA","kid":"a"}`, `{}`)
	if _, err := v.Verify(t.Context(), raw); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Key(cancelled, "a", "EdDSA"); err == nil {
		t.Fatal("cancelled lookup succeeded")
	}
}

func TestOIDCConfiguration(t *testing.T) {
	for _, tc := range []struct {
		issuer string
		cfg    JWKSConfig
		want   string
	}{
		{"http://id.example", JWKSConfig{}, "must use HTTPS"},
		{"id.example", JWKSConfig{}, "absolute issuer URL"},
		{"https://id.example", JWKSConfig{TTL: -1}, "ttl: must not be negative"},
	} {
		_, err := NewVerifier(VerifierConfig{Issuer: tc.issuer, Audience: []string{"a"}, Keys: OIDC(tc.issuer, tc.cfg)})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.issuer, err)
		}
	}
	if _, err := NewVerifier(VerifierConfig{Issuer: "http://id.example", Audience: []string{"a"}, Keys: OIDC("http://id.example", JWKSConfig{AllowHTTP: true})}); err != nil {
		t.Fatal(err)
	}
}

// waitFor polls cond for up to five seconds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(time.Millisecond)
	}
}
