package seal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testOAuthID     = "service:a% b"
	testOAuthSecret = "test:secret% +"
)

func credentialsConfig(endpoint string) ClientConfig {
	return ClientConfig{TokenURL: endpoint, ClientID: testOAuthID, ClientSecret: testOAuthSecret}
}

func credentials(t *testing.T, cfg ClientConfig) TokenSource {
	t.Helper()
	source, err := ClientCredentials(cfg)
	if err != nil {
		t.Fatal("valid client credentials configuration was rejected")
	}
	return source
}

func writeTestToken(w http.ResponseWriter, token string, lifetime int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "bEaReR", "expires_in": lifetime})
}

func TestClientCredentialsConfig(t *testing.T) {
	for _, endpoint := range []string{"https://identity.example/token", "http://localhost/token",
		"http://127.4.5.6/token", "http://[::1]/token"} {
		credentials(t, credentialsConfig(endpoint))
	}
	cfg := credentialsConfig("http://identity.example/token")
	cfg.AllowHTTP = true
	credentials(t, cfg)

	for _, edit := range []func(*ClientConfig){
		func(c *ClientConfig) { c.TokenURL = "/token" },
		func(c *ClientConfig) { c.TokenURL = "https://" },
		func(c *ClientConfig) { c.TokenURL = "https://%zz" },
		func(c *ClientConfig) { c.TokenURL = "http://identity.example/token" },
		func(c *ClientConfig) { c.TokenURL = "ftp://127.0.0.1/token"; c.AllowHTTP = true },
		func(c *ClientConfig) { c.ClientID = "" },
		func(c *ClientConfig) { c.ClientSecret = "" },
		func(c *ClientConfig) { c.Audience = "two words" },
		func(c *ClientConfig) { c.Scopes = []string{""} },
		func(c *ClientConfig) { c.Scopes = []string{"two scopes"} },
		func(c *ClientConfig) { c.Scopes = []string{"two\u00a0scopes"} },
	} {
		cfg := credentialsConfig("https://identity.example/token")
		edit(&cfg)
		if _, err := ClientCredentials(cfg); err == nil {
			t.Fatal("invalid client credentials configuration was accepted")
		}
	}
}

func TestClientCredentialsRequest(t *testing.T) {
	for _, tc := range []struct {
		name, scope, audience string
		scopes                []string
	}{
		{name: "all"},
		{name: "selected", scope: "orders.read orders.write", scopes: []string{"orders.read", "orders.write"}},
		{name: "audience", audience: "orders"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const expected = "test-request-credential"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
					r.Header.Get("Accept") != "application/json" || r.URL.Path != "/token" {
					t.Error("unexpected token request method, headers, or path")
				}
				id, secret, ok := r.BasicAuth()
				if !ok || id != url.QueryEscape(testOAuthID) || secret != url.QueryEscape(testOAuthSecret) {
					t.Error("invalid form-encoded Basic credentials")
				}
				if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" ||
					r.PostForm.Get("scope") != tc.scope || r.PostForm.Has("scope") != (tc.scope != "") ||
					r.PostForm.Get("audience") != tc.audience || r.PostForm.Has("audience") != (tc.audience != "") {
					t.Error("invalid grant form")
				}
				writeTestToken(w, expected, 900)
			}))
			defer server.Close()
			cfg := credentialsConfig(server.URL + "/token")
			cfg.Scopes, cfg.Audience, cfg.Client = tc.scopes, tc.audience, server.Client()
			if token, err := credentials(t, cfg).Token(t.Context()); err != nil || token != expected {
				t.Fatal("failed to retrieve a properly requested token")
			}
		})
	}
}

func TestClientCredentialsResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body, message string
		status              int
	}{
		{"invalid JSON", "{", "invalid client credentials", 200},
		{"missing token", `{"token_type":"Bearer","expires_in":90}`, "invalid client credentials", 200},
		{"missing type", `{"access_token":"fixture","expires_in":90}`, "invalid client credentials", 200},
		{"missing expiry", `{"access_token":"fixture","token_type":"Bearer"}`, "invalid client credentials", 200},
		{"wrong type", `{"access_token":"fixture","token_type":"MAC","expires_in":90}`, "invalid client credentials", 200},
		{"fractional expiry", `{"access_token":"fixture","token_type":"Bearer","expires_in":1.5}`, "invalid client credentials", 200},
		{"zero expiry", `{"access_token":"fixture","token_type":"Bearer","expires_in":0}`, "invalid client credentials", 200},
		{"oversize", strings.Repeat(" ", maxTokenResponse+1), "exceeds 1 MiB", 200},
		{"non-JSON failure", "server refused", "HTTP 503", 503},
		{"JSON failure", `{"error":"invalid_scope","error_description":"scope not assigned"}`, "invalid_scope scope not assigned", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			source := credentials(t, credentialsConfig(server.URL))
			if token, err := source.Token(t.Context()); token != "" || err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatal("unexpected result for malformed or rejected token response")
			}
		})
	}
}

// A token that claims to last longer than a day is reused for a day.
func TestClientCredentialsLargeExpiry(t *testing.T) {
	const value = "test-long-lived-credential"
	const day = 24 * 60 * 60
	var now atomic.Int64
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			writeTestToken(w, value, 10_000_000_000)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	cfg := credentialsConfig(server.URL)
	cfg.Now = func() time.Time { return time.Unix(now.Load(), 500) }
	source := credentials(t, cfg)
	if got, err := source.Token(t.Context()); got != value || err != nil {
		t.Fatal("valid long expiry was rejected")
	}
	now.Store(day - 61)
	if got, err := source.Token(t.Context()); got != value || err != nil || requests.Load() != 1 {
		t.Fatal("long-lived token was refreshed before its window")
	}
	now.Store(day - 60)
	got, err := source.Token(t.Context())
	waitRefresh(source)
	if got != value || err != nil || requests.Load() != 2 {
		t.Fatal("long-lived token was not refreshed within its window")
	}
	now.Store(day)
	if got, err := source.Token(t.Context()); got != "" || err == nil || requests.Load() != 3 {
		t.Fatal("long-lived token was reused after a day")
	}
}

func TestClientCredentialsCacheAndRedaction(t *testing.T) {
	for _, lifetime := range []int{15, 900} {
		t.Run(map[int]string{15: "fifth of lifetime", 900: "one-minute cap"}[lifetime], func(t *testing.T) {
			const original = "test-cached-credential"
			const echoed = "test-echoed-credential"
			var calls atomic.Int64
			var elapsed atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					writeTestToken(w, original, lifetime)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": "invalid_client", "access_token": echoed,
					"error_description": strings.Join([]string{testOAuthSecret, url.QueryEscape(testOAuthSecret),
						r.Header.Get("Authorization"), original, echoed}, " "),
				})
			}))
			defer server.Close()
			cfg := credentialsConfig(server.URL)
			cfg.Now = func() time.Time { return time.Unix(0, elapsed.Load()) }
			source := credentials(t, cfg)
			ttl := time.Duration(lifetime) * time.Second
			refreshAt := ttl - min(ttl/5, time.Minute)
			assertToken := func(wantCalls int64) {
				t.Helper()
				token, err := source.Token(t.Context())
				waitRefresh(source)
				if err != nil || token != original || calls.Load() != wantCalls {
					t.Fatal("cached token or refresh count was incorrect")
				}
			}
			assertToken(1)
			elapsed.Store(int64(refreshAt - time.Nanosecond))
			assertToken(1)
			elapsed.Store(int64(refreshAt))
			assertToken(2)
			elapsed.Store(int64(ttl))
			for wantCalls := int64(3); wantCalls <= 4; wantCalls++ {
				token, err := source.Token(t.Context())
				if token != "" || err == nil || !strings.Contains(err.Error(), "invalid_client") || calls.Load() != wantCalls {
					t.Fatal("expired token was reused or refresh failure was cached")
				}
				for _, private := range []string{testOAuthSecret, url.QueryEscape(testOAuthSecret), original, echoed} {
					if strings.Contains(err.Error(), private) {
						t.Fatal("token endpoint error exposed a credential")
					}
				}
			}
		})
	}
}

// waitRefresh waits for the background refresh of source, if any.
func waitRefresh(source TokenSource) {
	s := source.(*credentialSource)
	s.mu.Lock()
	call := s.refresh
	s.mu.Unlock()
	if call != nil {
		<-call.done
	}
}

// Within the refresh window a caller gets the cached token at once, even
// while the token endpoint hangs, and a failed refresh is retried at most
// every credentialRetryDelay.
func TestClientCredentialsRefreshWindowDoesNotBlock(t *testing.T) {
	const value = "test-window-credential"
	var calls atomic.Int64
	hang := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			writeTestToken(w, value, 900)
		case 2:
			select {
			case <-hang:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	defer close(hang)
	var elapsed atomic.Int64
	cfg := credentialsConfig(server.URL)
	cfg.Now = func() time.Time { return time.Unix(0, elapsed.Load()) }
	source := credentials(t, cfg)
	token := func() {
		t.Helper()
		if got, err := source.Token(t.Context()); got != value || err != nil {
			t.Fatalf("token %q: %v", got, err)
		}
	}
	token()
	elapsed.Store(int64(14 * time.Minute))
	for range 10 {
		token() // the second request hangs; callers do not wait for it
	}
	hang <- struct{}{}
	waitRefresh(source)
	if calls.Load() != 2 {
		t.Fatalf("requests %d", calls.Load())
	}
	elapsed.Add(int64(credentialRetryDelay - time.Nanosecond))
	token()
	if calls.Load() != 2 {
		t.Fatalf("retried before the delay: requests %d", calls.Load())
	}
	elapsed.Add(int64(time.Nanosecond))
	token()
	waitRefresh(source)
	if calls.Load() != 3 {
		t.Fatalf("not retried after the delay: requests %d", calls.Load())
	}
}

func TestClientCredentialsConcurrentCancellation(t *testing.T) {
	const expected = "test-shared-credential"
	var calls atomic.Int64
	requestStarted := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(requestStarted)
		}
		<-release
		if r.Context().Err() != nil {
			t.Error("cancelling a waiter cancelled the token request")
		}
		writeTestToken(w, expected, 900)
	}))
	defer server.Close()
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	source := credentials(t, credentialsConfig(server.URL))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	firstDone := make(chan error, 1)
	go func() {
		_, err := source.Token(ctx)
		firstDone <- err
	}()
	<-requestStarted
	var callers sync.WaitGroup
	for range 100 {
		callers.Go(func() {
			value, err := source.Token(t.Context())
			if err != nil || value != expected {
				t.Error("another caller failed to obtain the shared token")
			}
		})
	}
	cancel()
	if err := <-firstDone; !errors.Is(err, context.Canceled) {
		t.Fatal("first caller did not cancel its wait")
	}
	finish()
	callers.Wait()
	if calls.Load() != 1 {
		t.Fatal("concurrent calls did not share one request")
	}
}

type credentialRoundTripper func(*http.Request) (*http.Response, error)

func (f credentialRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientCredentialsTransportErrorDoesNotExposeCause(t *testing.T) {
	cfg := credentialsConfig("https://identity.example/token")
	cfg.Client = &http.Client{Transport: credentialRoundTripper(func(*http.Request) (*http.Response, error) {
		return nil, errors.New(testOAuthSecret)
	})}
	if _, err := credentials(t, cfg).Token(t.Context()); err == nil || strings.Contains(err.Error(), testOAuthSecret) {
		t.Fatal("transport error was not safely filtered")
	}
}
