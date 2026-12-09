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
