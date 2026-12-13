package seal

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

type tokenSourceFunc func(context.Context) (string, error)

func (f tokenSourceFunc) Token(ctx context.Context) (string, error) { return f(ctx) }

func TestForward(t *testing.T) {
	v := verifier(t, testConfig())
	raw := token([]byte(secret), header, payload)
	ctx, err := v.Authenticate(t.Context(), "Bearer "+raw)
	if err != nil {
		t.Fatal("authentication failed")
	}
	calls := 0
	const serviceToken = "test-service-credential"
	source := Forward(tokenSourceFunc(func(context.Context) (string, error) {
		calls++
		return serviceToken, nil
	}))
	if value, err := source.Token(ctx); value != raw || err != nil || calls != 0 {
		t.Fatal("forwarding did not use the verified bearer token")
	}
	if value, err := source.Token(WithClaims(ctx, &Claims{Subject: "replacement"})); value != serviceToken || err != nil || calls != 1 {
		t.Fatal("injected claims were treated as a verified bearer token")
	}
	if value, err := Forward(nil).Token(t.Context()); value != "" || !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("missing token and fallback did not fail authentication")
	}

	h := v.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value, err := Forward(nil).Token(r.Context()); value != raw || err != nil {
			t.Error("HTTP authentication did not retain the bearer token")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	if resp.Code != http.StatusNoContent {
		t.Fatal("HTTP authentication failed")
	}
}

type requestBody struct {
	io.Reader
	closed bool
}

func (b *requestBody) Close() error { b.closed = true; return nil }

func TestTransport(t *testing.T) {
	const outgoing = "test-outgoing-credential"
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("X-Request-Id", "request-id")
	calls := 0
	transport := &Transport{Source: tokenSourceFunc(func(context.Context) (string, error) {
		calls++
		return outgoing, nil
	})}
	transport.Base = credentialRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r == req || r.Header.Get("Authorization") != "Bearer "+outgoing || r.Header.Get("X-Request-Id") != "request-id" {
			t.Error("request was not cloned with preserved headers and the bearer credential")
		}
		return &http.Response{StatusCode: http.StatusNoContent}, nil
	})
	resp, err := transport.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusNoContent || calls != 1 || req.Header.Get("Authorization") != "" {
		t.Fatal("transport changed the original request or did not send its clone")
	}

	req.Header["authorization"] = []string{""}
	transport.Base = credentialRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r != req {
			t.Error("request with an Authorization header was cloned")
		}
		return &http.Response{StatusCode: http.StatusNoContent}, nil
	})
	if _, err := transport.RoundTrip(req); err != nil || calls != 1 {
		t.Fatal("transport did not preserve explicitly supplied authorization")
	}

	cause := errors.New("unavailable")
	body := &requestBody{Reader: strings.NewReader("body")}
	req = httptest.NewRequest(http.MethodPost, "/orders", body)
	transport.Source = tokenSourceFunc(func(context.Context) (string, error) { return "", cause })
	if _, err := transport.RoundTrip(req); err != cause || !body.closed {
		t.Fatal("token acquisition failure did not preserve the error and close the request body")
	}
	if _, err := (&Transport{}).RoundTrip(httptest.NewRequest(http.MethodGet, "/orders", nil)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("request without credentials did not fail authentication")
	}
}

func TestLogAttrs(t *testing.T) {
	if attrs := LogAttrs(t.Context()); attrs != nil {
		t.Fatal("anonymous context produced identity attributes")
	}
	for _, tc := range []struct {
		tenant string
		attrs  []slog.Attr
	}{
		{"", []slog.Attr{slog.String("user.id", "customer-7")}},
		{"store-7", []slog.Attr{slog.String("user.id", "customer-7"), slog.String("tenant.id", "store-7")}},
	} {
		ctx := WithClaims(t.Context(), &Claims{Subject: "customer-7", Tenant: tc.tenant})
		if !slices.EqualFunc(LogAttrs(ctx), tc.attrs, slog.Attr.Equal) {
			t.Fatal("log attributes did not match the identity claims")
		}
	}
}

func TestTransportRedirects(t *testing.T) {
	seen := make(chan string, 1)
	record := func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}
	other := httptest.NewServer(http.HandlerFunc(record))
	defer other.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/local", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/target", http.StatusFound) })
	mux.HandleFunc("/remote", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/target", http.StatusFound)
	})
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/target", http.StatusFound)
	})
	mux.HandleFunc("/target", record)
	api := httptest.NewServer(mux)
	defer api.Close()
	client := &http.Client{Transport: &Transport{Source: tokenSourceFunc(func(context.Context) (string, error) {
		return "user-token", nil
	})}}
	for _, tc := range []struct {
		path, explicit, want string
	}{
		{"/local", "", "Bearer user-token"},
		{"/remote", "", ""},
		{"/elsewhere", "", ""},
		// An explicit header is left to http.Client, which keeps it when
		// only the port changes.
		{"/local", "Bearer explicit", "Bearer explicit"},
		{"/remote", "Bearer explicit", "Bearer explicit"},
		{"/elsewhere", "Bearer explicit", ""},
	} {
		req, _ := http.NewRequest(http.MethodGet, api.URL+tc.path, nil)
		if tc.explicit != "" {
			req.Header.Set("Authorization", tc.explicit)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := <-seen; got != tc.want {
			t.Errorf("%s with %q: redirect target saw %q, want %q", tc.path, tc.explicit, got, tc.want)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	redirected := func(from, to string) *http.Request {
		first := httptest.NewRequest(http.MethodGet, from, nil)
		next := httptest.NewRequest(http.MethodGet, to, nil)
		next.Response = &http.Response{Request: first}
		return next
	}
	chain := redirected("https://api.example/a", "https://api.example/b")
	last := httptest.NewRequest(http.MethodGet, "https://evil.example/c", nil)
	last.Response = &http.Response{Request: chain}
	for _, tc := range []struct {
		r    *http.Request
		want bool
	}{
		{httptest.NewRequest(http.MethodGet, "https://api.example/a", nil), true},
		{redirected("https://api.example/a", "https://API.example:443/b"), true},
		{redirected("http://api.example/a", "http://api.example:80/b"), true},
		{redirected("https://api.example/a", "http://api.example/b"), false},
		{redirected("https://api.example/a", "https://api.example:8443/b"), false},
		{redirected("https://api.example/a", "https://www.api.example/b"), false},
		{chain, true},
		{last, false},
	} {
		if got := sameOrigin(tc.r); got != tc.want {
			t.Errorf("%s: got %v", tc.r.URL, got)
		}
	}
}
