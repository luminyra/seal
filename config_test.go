package seal

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// fieldsOf returns the keys that err names, in order.
func fieldsOf(err error) []string {
	var fields []string
	var walk func(error)
	walk = func(err error) {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			for _, e := range joined.Unwrap() {
				walk(e)
			}
			return
		}
		if f, ok := errors.AsType[fieldError](err); ok {
			fields = append(fields, f.Field())
		}
	}
	walk(err)
	return fields
}

func TestConfigValidate(t *testing.T) {
	for _, tc := range []struct {
		cfg  interface{ Validate() error }
		want []string
	}{
		{VerifierConfig{Issuer: "i", Audience: []string{"a"}}, nil},
		{VerifierConfig{}, []string{"issuer", "audience"}},
		{VerifierConfig{Issuer: "i", Audience: []string{"a", ""}, Algorithms: []string{"none"}, Leeway: -1, Types: []string{"at+jwt", ""}}, []string{"audience", "algorithms", "leeway", "types"}},
		{JWKSConfig{MaxStale: -1}, nil},
		{JWKSConfig{TTL: -1, MinRefresh: -1}, []string{"ttl", "min_refresh"}},
		{ClientConfig{TokenURL: "https://id.example/token", ClientID: "c", ClientSecret: "s", Scopes: []string{"a"}}, nil},
		{ClientConfig{TokenURL: "http://id.example/token", ClientID: "c", ClientSecret: "s", AllowHTTP: true}, nil},
		{ClientConfig{}, []string{"token_url", "client_id", "client_secret"}},
		{ClientConfig{TokenURL: "http://id.example/token", ClientID: "c", ClientSecret: "s", Scopes: []string{"a b", ""}}, []string{"token_url", "scopes"}},
		{APIKeyConfig{Prefix: "ordk"}, nil},
		{APIKeyConfig{Prefix: "Ordk", Header: "x key", CacheSize: -1}, []string{"prefix", "header", "cache_size"}},
		{HMACConfig{}, nil},
		{HMACConfig{Headers: []string{"bad header"}, Skew: -1, MaxBody: -1, CacheSize: -1}, []string{"headers", "skew", "max_body", "cache_size"}},
		{IntrospectionConfig{URL: "https://id.example/introspect"}, nil},
		{IntrospectionConfig{URL: "x", ClientSecret: "s", Audience: []string{""}, CacheSize: -1, Timeout: -1}, []string{"url", "client_id", "audience", "cache_size", "timeout"}},
		{MTLSConfig{Allow: []string{"cn:a"}}, nil},
		{MTLSConfig{}, []string{"allow"}},
	} {
		err := tc.cfg.Validate()
		if got := fieldsOf(err); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, fields %v, want %v", tc.cfg, err, got, tc.want)
		}
	}
	if err := (VerifierConfig{Leeway: -1}).Validate(); !strings.Contains(err.Error(), "leeway: must not be negative") {
		t.Fatal(err)
	}
	c := testConfig()
	c.Keys = JWKS("https://issuer.example/keys", JWKSConfig{TTL: -time.Second})
	if _, err := NewVerifier(c); err == nil || !strings.Contains(err.Error(), "invalid JWKS configuration: ttl: must not be negative") {
		t.Fatal(err)
	}
}

// The tags follow conf: configurable fields have toml, json and env keys,
// the secret is marked, and fields set in code are excluded.
func TestConfigTags(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeFor[VerifierConfig](), reflect.TypeFor[JWKSConfig](), reflect.TypeFor[ClientConfig](),
		reflect.TypeFor[APIKeyConfig](), reflect.TypeFor[HMACConfig](), reflect.TypeFor[IntrospectionConfig](), reflect.TypeFor[MTLSConfig](),
	} {
		for f := range typ.Fields() {
			tomlKey, json, env := f.Tag.Get("toml"), f.Tag.Get("json"), f.Tag.Get("env")
			switch f.Type.Kind() {
			case reflect.Func, reflect.Interface, reflect.Pointer:
				if tomlKey != "-" || json != "-" || env != "" {
					t.Errorf("%s.%s is configurable", typ.Name(), f.Name)
				}
			case reflect.Map:
				// conf cannot read a map of lists from the environment.
				if tomlKey == "" || tomlKey != json || env != "-" {
					t.Errorf("%s.%s: toml %q json %q env %q", typ.Name(), f.Name, tomlKey, json, env)
				}
			default:
				if tomlKey == "" || tomlKey != json || env != strings.ToUpper(tomlKey) {
					t.Errorf("%s.%s: toml %q json %q env %q", typ.Name(), f.Name, tomlKey, json, env)
				}
			}
			if (f.Tag.Get("secret") == "true") != (f.Name == "ClientSecret") {
				t.Errorf("%s.%s secret tag", typ.Name(), f.Name)
			}
		}
	}
}

type recordingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}
func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

func (h *recordingHandler) levels(message string) []slog.Level {
	h.mu.Lock()
	defer h.mu.Unlock()
	var levels []slog.Level
	for _, r := range h.records {
		if r.Message == message {
			levels = append(levels, r.Level)
		}
	}
	return levels
}

// An outage logs a warning for its first failure and every tenth after
// it, and its end once at info level.
func TestVerifyThrottlesOutageWarnings(t *testing.T) {
	h := &recordingHandler{}
	previous := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(previous) })

	raw := token([]byte(secret), header, payload)
	var down bool
	c := testConfig()
	static := c.Keys
	c.Keys = keySourceFunc(func(ctx context.Context, kid, alg string) (any, error) {
		if down {
			return nil, errors.New("connection refused")
		}
		return static.Key(ctx, kid, alg)
	})
	v := verifier(t, c)
	down = true
	for range 21 {
		if _, err := v.Verify(t.Context(), raw); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatal(err)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	_, _ = v.Verify(cancelled, raw)
	down = false
	for range 2 {
		if _, err := v.Verify(t.Context(), raw); err != nil {
			t.Fatal(err)
		}
	}
	var warnings, debugs int
	for _, level := range h.levels("JWT verification keys unavailable") {
		switch level {
		case slog.LevelWarn:
			warnings++
		case slog.LevelDebug:
			debugs++
		}
	}
	if warnings != 3 || debugs != 19 {
		t.Fatalf("warnings %d, debug %d", warnings, debugs)
	}
	if got := h.levels("JWT verification keys available again"); len(got) != 1 || got[0] != slog.LevelInfo {
		t.Fatal(got)
	}
}
