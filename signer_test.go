package seal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/luminyra/errs"
)

var issueTime = time.Unix(1_800_000_000, 987_654_321).UTC()

func signerConfig(ring *KeyRing) SignerConfig {
	return SignerConfig{Issuer: "orders-issuer", Keys: ring, Now: func() time.Time { return issueTime }}
}

func signingToken() Token {
	return Token{Subject: "customer-7", Audience: []string{"orders"}, ID: "order-token"}
}

func generatedKey(tb testing.TB, alg string) SigningKey {
	tb.Helper()
	key, err := GenerateKey(alg)
	if err != nil {
		tb.Fatal(err)
	}
	return key
}

func newRing(tb testing.TB, key SigningKey) *KeyRing {
	tb.Helper()
	ring, err := NewKeyRing(key)
	if err != nil {
		tb.Fatal(err)
	}
	return ring
}

func newSigner(tb testing.TB, cfg SignerConfig) *Signer {
	tb.Helper()
	signer, err := NewSigner(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return signer
}

func mustSign(t *testing.T, signer *Signer, token Token) string {
	t.Helper()
	raw, err := signer.Sign(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedVerifier(t *testing.T, keys KeySource, alg string) *Verifier {
	t.Helper()
	cfg := testConfig()
	cfg.Keys = keys
	cfg.Algorithms = []string{alg}
	cfg.Now = func() time.Time { return issueTime }
	return verifier(t, cfg)
}

func TestSignerRoundTrip(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256", "EdDSA", "HS256"} {
		t.Run(alg, func(t *testing.T) {
			key := generatedKey(t, alg)
			ring := newRing(t, key)
			cfg := signerConfig(ring)
			cfg.Type = "at+jwt"
			signer := newSigner(t, cfg)
			server := httptest.NewServer(ring.Handler(0))
			t.Cleanup(server.Close)
			local := signedVerifier(t, ring, alg)
			remote := signedVerifier(t, JWKS(server.URL, JWKSConfig{Client: server.Client()}), alg)
			for _, aud := range [][]string{{"orders"}, {"billing", "orders"}} {
				token := signingToken()
				token.Audience = aud
				token.Scopes = []string{"orders:read", "orders:write", "orders:read"}
				token.NotBefore = issueTime.Add(-time.Minute)
				token.TTL = 2*time.Minute + 500*time.Millisecond
				token.Extra = map[string]any{"tenant": "acme", "order": map[string]int{"b": 2, "a": 1}}
				raw := mustSign(t, signer, token)
				parts := strings.Split(raw, ".")
				wantHeader := fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"at+jwt"}`, alg, key.ID)
				if len(parts) != 3 || string(vectorBytes(t, parts[0])) != wantHeader {
					t.Fatalf("header = %q", parts[0])
				}
				for i, verify := range []*Verifier{local, remote} {
					claims, err := verify.Verify(t.Context(), raw)
					if i == 1 && alg == "HS256" {
						if !errors.Is(err, ErrUnauthenticated) {
							t.Fatalf("HS256 must be provisioned out of band: %v", err)
						}
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					if claims.Subject != token.Subject || claims.Issuer != cfg.Issuer || claims.ID != token.ID ||
						!slices.Equal(claims.Audience, aud) || !slices.Equal(claims.Scopes, token.Scopes[:2]) ||
						!claims.NotBefore.Equal(token.NotBefore.Truncate(time.Second)) ||
						!claims.IssuedAt.Equal(issueTime.Truncate(time.Second)) ||
						!claims.ExpiresAt.Equal(issueTime.Truncate(time.Second).Add(2*time.Minute)) ||
						string(claims.Raw["tenant"]) != `"acme"` || string(claims.Raw["order"]) != `{"a":1,"b":2}` ||
						claims.Raw["scp"] != nil {
						t.Fatalf("unexpected claims: %+v", claims)
					}
					var expected any = aud
					if len(aud) == 1 {
						expected = aud[0]
					}
					audJSON, err := json.Marshal(expected)
					if err != nil || !bytes.Equal(audJSON, claims.Raw["aud"]) {
						t.Fatalf("aud = %s, want %s", claims.Raw["aud"], audJSON)
					}
				}
				if alg != "ES256" && mustSign(t, signer, token) != raw {
					t.Fatal("signing with fixed inputs is not deterministic")
				}
			}
		})
	}
}

func TestNewSignerConfig(t *testing.T) {
	ring := newRing(t, SigningKey{Algorithm: "HS256", ID: "orders", Secret: []byte(secret)})
	for _, test := range []struct {
		name   string
		change func(*SignerConfig)
	}{
		{"issuer", func(c *SignerConfig) { c.Issuer = "" }},
		{"keys", func(c *SignerConfig) { c.Keys = nil }},
		{"uninitialized keys", func(c *SignerConfig) { c.Keys = &KeyRing{} }},
		{"negative TTL", func(c *SignerConfig) { c.TTL = -time.Second }},
		{"negative MaxTTL", func(c *SignerConfig) { c.MaxTTL = -time.Second }},
		{"TTL above MaxTTL", func(c *SignerConfig) { c.TTL = 2 * time.Hour; c.MaxTTL = time.Hour }},
		{"default TTL above MaxTTL", func(c *SignerConfig) { c.MaxTTL = time.Minute }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := signerConfig(ring)
			test.change(&cfg)
			if _, err := NewSigner(cfg); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
	cfg := signerConfig(ring)
	cfg.Now = nil
	s := newSigner(t, cfg)
	if s.cfg.Now == nil || s.cfg.TTL != 15*time.Minute || s.cfg.MaxTTL != 24*time.Hour || s.cfg.Type != "JWT" {
		t.Fatalf("defaults: %+v", s.cfg)
	}
}

func TestSignerTokenRules(t *testing.T) {
	ring := newRing(t, SigningKey{Algorithm: "HS256", ID: "orders", Secret: []byte(secret)})
	signer := newSigner(t, signerConfig(ring))
	token := signingToken()
	token.ID = ""
	v := signedVerifier(t, ring, "HS256")
	var ids []string
	for range 2 {
		raw := mustSign(t, signer, token)
		header, _, _ := strings.Cut(raw, ".")
		if got := string(vectorBytes(t, header)); got != `{"alg":"HS256","kid":"orders","typ":"JWT"}` {
			t.Fatal(got)
		}
		claims, err := v.Verify(t.Context(), raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(vectorBytes(t, claims.ID)) != 16 || slices.Contains(ids, claims.ID) ||
			claims.ExpiresAt.Sub(claims.IssuedAt) != 15*time.Minute ||
			claims.Raw["nbf"] != nil || claims.Raw["scope"] != nil {
			t.Fatalf("unexpected claims: %+v", claims)
		}
		ids = append(ids, claims.ID)
	}
	for _, test := range []struct {
		name, field string
		change      func(*Token)
	}{
		{"missing subject", "Subject", func(t *Token) { t.Subject = "" }},
		{"missing audience", "Audience", func(t *Token) { t.Audience = nil }},
		{"empty audience member", "Audience", func(t *Token) { t.Audience = []string{"orders", ""} }},
		{"negative TTL", "TTL", func(t *Token) { t.TTL = -time.Second }},
		{"subsecond TTL", "TTL", func(t *Token) { t.TTL = time.Nanosecond }},
		{"TTL over limit", "TTL", func(t *Token) { t.TTL = 24*time.Hour + time.Nanosecond }},
		{"nbf after exp", "NotBefore", func(t *Token) { t.NotBefore = issueTime.Add(time.Hour) }},
		{"nbf equal to exp", "NotBefore", func(t *Token) { t.NotBefore = issueTime.Add(15 * time.Minute) }},
		{"empty scope", "Scopes", func(t *Token) { t.Scopes = []string{""} }},
		{"ASCII whitespace", "Scopes", func(t *Token) { t.Scopes = []string{"orders\tread"} }},
		{"Unicode whitespace", "Scopes", func(t *Token) { t.Scopes = []string{"orders\u00a0read"} }},
		{"unserializable extra", "Extra", func(t *Token) { t.Extra = map[string]any{"orders": make(chan string)} }},
		{"large payload", "8 KiB", func(t *Token) { t.Subject = strings.Repeat("a", 8192) }},
		{"large signed token", "8 KiB", func(t *Token) { t.Subject = strings.Repeat("a", 6020) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			token := signingToken()
			test.change(&token)
			_, err := signer.Sign(t.Context(), token)
			code, _ := errs.Code.From(err)
			if !errors.Is(err, ErrInvalidToken) || !strings.Contains(err.Error(), test.field) || code != "SEAL_INVALID_TOKEN" {
				t.Fatalf("expected invalid %s, got %v (%s)", test.field, err, code)
			}
		})
	}
	for _, reserved := range []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope", "scp"} {
		token := signingToken()
		token.Extra = map[string]any{reserved: "custom"}
		if _, err := signer.Sign(t.Context(), token); !errors.Is(err, ErrInvalidToken) ||
			!strings.Contains(err.Error(), reserved) {
			t.Fatalf("reserved %q: %v", reserved, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := signer.Sign(ctx, signingToken()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	cfg := signerConfig(ring)
	cfg.Type = "\xff"
	if _, err := NewSigner(cfg); err == nil {
		t.Fatalf("invalid Type: %v", err)
	}
}

func FuzzSignVerify(f *testing.F) {
	for _, seed := range [][4]string{
		{"customer-7", "orders:write", "orders:write", "acme"},
		{"顾客", "orders:read", "orders:write", "🔑"},
		{"", "orders:read", "orders:write", ""},
		{"alice", "\t", "orders:write", "acme"},
		{"\xff", "orders:read", "orders:write", "acme"},
	} {
		f.Add(seed[0], seed[1], seed[2], seed[3])
	}
	ring := newRing(f, SigningKey{Algorithm: "HS256", ID: "orders", Secret: []byte(secret)})
	signer := newSigner(f, signerConfig(ring))
	f.Fuzz(func(t *testing.T, subject, first, second, extra string) {
		token := signingToken()
		token.Subject, token.Scopes, token.Extra = subject, []string{first, second}, map[string]any{"tenant": extra}
		raw, err := signer.Sign(t.Context(), token)
		if errors.Is(err, ErrInvalidToken) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		claims, err := signedVerifier(t, ring, "HS256").Verify(t.Context(), raw)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{first, second}
		if first == second {
			want = want[:1]
		}
		var tenant string
		if json.Unmarshal(claims.Raw["tenant"], &tenant) != nil || tenant != extra ||
			claims.Subject != subject || !slices.Equal(claims.Scopes, want) ||
			!slices.Equal(claims.Audience, token.Audience) || claims.ID != token.ID ||
			claims.Issuer != signer.cfg.Issuer || claims.ExpiresAt.Sub(claims.IssuedAt) != 15*time.Minute ||
			strings.ContainsFunc(first, unicode.IsSpace) || strings.ContainsFunc(second, unicode.IsSpace) {
			t.Fatalf("unexpected claims: %+v", claims)
		}
	})
}

func BenchmarkSign(b *testing.B) {
	for _, alg := range []string{"RS256", "ES256", "EdDSA", "HS256"} {
		b.Run(alg, func(b *testing.B) {
			signer := newSigner(b, signerConfig(newRing(b, generatedKey(b, alg))))
			token := signingToken()
			token.ID = ""
			token.Scopes = []string{"orders:read", "orders:write"}
			ctx := b.Context()
			for b.Loop() {
				if _, err := signer.Sign(ctx, token); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
