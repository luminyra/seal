package seal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luminyra/errs"
)

const secret = "a test verification key of 32 or more bytes"

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func signInput(key any, input string) string {
	data := []byte(input)
	digest := sha256.Sum256(data)
	var sig []byte
	switch k := key.(type) {
	case []byte:
		mac := hmac.New(sha256.New, k)
		mac.Write(data)
		sig = mac.Sum(nil)
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, data)
	case *rsa.PrivateKey:
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	case *ecdsa.PrivateKey:
		r, s, _ := ecdsa.Sign(rand.Reader, k, digest[:])
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	}
	return input + "." + b64(sig)
}

func token(key any, header, payload string) string {
	return signInput(key, b64([]byte(header))+"."+b64([]byte(payload)))
}

func testConfig() VerifierConfig {
	return VerifierConfig{Issuer: "orders-issuer", Audience: []string{"orders"}, Algorithms: []string{"HS256"}, Keys: StaticKeys(map[string]any{"": []byte(secret)})}
}

func verifier(t *testing.T, cfg VerifierConfig) *Verifier {
	t.Helper()
	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const payload = `{"sub":"customer-7","iss":"orders-issuer","aud":"orders","jti":"t1","exp":4102444800,"scope":"orders:read orders:write","scp":["reports:read"],"tenant":"shop"}`
const header = `{"alg":"HS256"}`

func TestNewVerifier(t *testing.T) {
	for _, change := range []func(*VerifierConfig){
		func(c *VerifierConfig) { c.Issuer = "" },
		func(c *VerifierConfig) { c.Audience = nil },
		func(c *VerifierConfig) { c.Audience = []string{""} },
		func(c *VerifierConfig) { c.Keys = nil },
		func(c *VerifierConfig) { c.Algorithms = []string{"none"} },
		func(c *VerifierConfig) { c.Leeway = -1 },
		func(c *VerifierConfig) { c.Keys = StaticKeys(map[string]any{"": ed25519.PublicKey{}}) },
		func(c *VerifierConfig) { c.Keys = StaticKeys(map[string]any{"": (*ecdsa.PublicKey)(nil)}) },
		func(c *VerifierConfig) {
			c.Keys = StaticKeys(map[string]any{"": &ecdsa.PublicKey{Curve: elliptic.P384()}})
		},
		func(c *VerifierConfig) { c.Keys = StaticKeys(map[string]any{"": (*rsa.PublicKey)(nil)}) },
		func(c *VerifierConfig) {
			c.Keys = StaticKeys(map[string]any{"": &rsa.PublicKey{N: big.NewInt(65537), E: 3}})
		},
		func(c *VerifierConfig) { c.Keys = StaticKeys(map[string]any{"": []byte(nil)}) },
		func(c *VerifierConfig) { c.Keys = StaticKeys(map[string]any{"": secret}) },
		func(c *VerifierConfig) { c.Keys = StaticKeys(map[string]any{"": rsa.PublicKey{}}) },
	} {
		c := testConfig()
		change(&c)
		if _, err := NewVerifier(c); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
}

func TestVerifyRejectsAlgNone(t *testing.T) {
	v := verifier(t, testConfig())
	if _, err := v.Verify(t.Context(), token(nil, `{"alg":"none"}`, payload)); err != ErrUnauthenticated {
		t.Fatal(err)
	}
}

func TestVerifyRequiresExplicitHS256(t *testing.T) {
	c := testConfig()
	c.Algorithms = nil
	if _, err := verifier(t, c).Verify(t.Context(), token([]byte(secret), header, payload)); err != ErrUnauthenticated {
		t.Fatal(err)
	}
}

func TestVerifyRejectsAlgorithmKeyMismatch(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, item := range []struct {
		alg string
		key any
	}{
		{"HS256", priv.Public()}, {"EdDSA", []byte(secret)}, {"ES256", []byte(secret)}, {"RS256", []byte(secret)},
	} {
		c := testConfig()
		c.Algorithms = []string{item.alg}
		c.Keys = StaticKeys(map[string]any{"": item.key})
		if _, err := verifier(t, c).Verify(t.Context(), token([]byte(secret), fmt.Sprintf(`{"alg":%q}`, item.alg), payload)); err != ErrUnauthenticated {
			t.Fatalf("%s: %v", item.alg, err)
		}
	}
}

func TestVerifyGeneratedAsymmetricKeys(t *testing.T) {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		alg             string
		public, private any
	}{
		{"RS256", &r.PublicKey, r}, {"ES256", &e.PublicKey, e}, {"EdDSA", p, priv},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			c := testConfig()
			c.Algorithms = nil
			c.Keys = StaticKeys(map[string]any{"orders-key": tc.public})
			v := verifier(t, c)
			claims, err := v.Verify(t.Context(), token(tc.private, fmt.Sprintf(`{"kid":"orders-key","alg":%q}`, tc.alg), payload))
			if err != nil || claims.Subject != "customer-7" {
				t.Fatalf("%v %v", claims, err)
			}
		})
	}
}

func TestVerifyAcceptsOnlyCompactJWSAndLimitsLength(t *testing.T) {
	v := verifier(t, testConfig())
	for _, raw := range []string{"a", "a.b", "a.b.c.d.e", `{"payload":"p","signature":"s"}`, strings.Repeat("a", 8193), "~.a.b", "a\n.b.c", token(nil, `{"alg":"HS256","alg":"HS256"}`, payload),
		token(nil, `{"alg":"HS256","crit":["x"]}`, payload), token(nil, `{"alg":"HS256","b64":false}`, payload), token(nil, `{"alg":"HS256","kid":"unknown"}`, payload),
		signInput([]byte(secret), b64([]byte(header))+".~"),
	} {
		if _, err := v.Verify(t.Context(), raw); err != ErrUnauthenticated {
			t.Errorf("invalid format: %v", err)
		}
	}
	for _, length := range []int{8192, 8193} {
		size := 0
		for {
			body := strings.TrimSuffix(payload, "}") + `,"padding":"` + strings.Repeat("a", size) + `"}`
			raw := token([]byte(secret), header, body)
			if len(raw) >= length {
				if len(raw) != length {
					t.Fatalf("skipped token size %d", length)
				}
				_, err := v.Verify(t.Context(), raw)
				if (err == nil) != (length == 8192) {
					t.Fatalf("size %d: %v", length, err)
				}
				break
			}
			size++
		}
	}
}

func TestHS256RejectsModifiedMACUsingConstantTimeComparison(t *testing.T) {
	v := verifier(t, testConfig())
	raw := token([]byte(secret), header, payload)
	input, text, _ := strings.CutLast(raw, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(text)
	for _, i := range []int{0, len(sig) / 2, len(sig) - 1} {
		modified := slices.Clone(sig)
		modified[i] ^= 1
		if _, err := v.Verify(t.Context(), input+"."+b64(modified)); err != ErrUnauthenticated {
			t.Fatal(err)
		}
	}
	if validSignature(nil, "unknown", nil, nil) {
		t.Fatal("accepted unknown algorithm")
	}
}

func TestVerifyClaimsAndClockSkew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := verifier(t, testConfig())
		now := time.Now().Unix()
		base := map[string]any{"sub": "customer-7", "iss": "orders-issuer", "aud": []string{"shop", "orders"}, "exp": now + 1, "nbf": now + 30, "iat": float64(now) + 0.25}
		payload, _ := json.Marshal(base)
		raw := token([]byte(secret), header, string(payload))
		claims, err := v.Verify(t.Context(), raw)
		if err != nil || !slices.Equal(claims.Audience, []string{"shop", "orders"}) || claims.IssuedAt.Nanosecond() != 250_000_000 || claims.NotBefore.Unix() != now+30 {
			t.Fatalf("claims %v: %v", claims, err)
		}
		time.Sleep(31*time.Second - time.Nanosecond)
		if _, err := v.Verify(t.Context(), raw); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Nanosecond)
		if _, err := v.Verify(t.Context(), raw); err != ErrUnauthenticated {
			t.Fatal(err)
		}
	})
}

func TestVerifyRejectsInvalidClaims(t *testing.T) {
	v := verifier(t, testConfig())
	base := map[string]any{"sub": "customer-7", "iss": "orders-issuer", "aud": "orders", "exp": 4102444800}
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"sub", ""}, {"sub", nil}, {"sub", 7},
		{"iss", "foreign"}, {"iss", 42}, {"aud", "foreign"}, {"aud", 42}, {"aud", nil}, {"exp", nil}, {"exp", "future"}, {"exp", 1e35}, {"nbf", 4102444800}, {"iat", 4102444800},
		{"scp", 42}, {"scp", nil}, {"scp", []any{"orders:read", 1}}, {"scp", map[string]any{}}, {"scope", 42}, {"scope", nil}, {"scope", []any{true}}, {"scope", map[string]any{"a": "b"}},
	} {
		claims := maps.Clone(base)
		claims[tc.name] = tc.value
		raw, _ := json.Marshal(claims)
		if _, err := v.Verify(t.Context(), token([]byte(secret), header, string(raw))); err != ErrUnauthenticated {
			t.Errorf("%s %v: %v", tc.name, tc.value, err)
		}
	}
	for _, p := range []string{`null`, `[]`, `{"sub":"customer-7","iss":"orders-issuer","aud":"orders"}`, `{"sub":"customer-7","iss":"orders-issuer","exp":4102444800}`, `{"iss":"orders-issuer","aud":"orders","exp":4102444800}`} {
		if _, err := v.Verify(t.Context(), token([]byte(secret), header, p)); err != ErrUnauthenticated {
			t.Fatal(err)
		}
	}
}

func TestVerifyScopeStringsAndArrays(t *testing.T) {
	v := verifier(t, testConfig())
	for _, tc := range []struct {
		scp, scope any
		want       []string
	}{
		{"read write", nil, []string{"read", "write"}},
		{"  read   write\t", nil, []string{"read", "write"}},
		{"", "", nil},
		{"   ", nil, nil},
		{[]string{"read"}, "write  admin ", []string{"read", "write", "admin"}},
		{nil, []string{"write", "admin"}, []string{"write", "admin"}},
		{[]string{}, nil, nil},
	} {
		claims := map[string]any{"sub": "customer-7", "iss": "orders-issuer", "aud": "orders", "exp": 4102444800}
		if tc.scp != nil {
			claims["scp"] = tc.scp
		}
		if tc.scope != nil {
			claims["scope"] = tc.scope
		}
		raw, _ := json.Marshal(claims)
		c, err := v.Verify(t.Context(), token([]byte(secret), header, string(raw)))
		if err != nil || !slices.Equal(c.Scopes, tc.want) {
			t.Errorf("scp %v scope %v: %v, %v", tc.scp, tc.scope, c, err)
		}
	}
}

func TestVerifyEmptySubjectRequiresOptIn(t *testing.T) {
	for _, p := range []string{`{"iss":"orders-issuer","aud":"orders","exp":4102444800}`, `{"sub":"","iss":"orders-issuer","aud":"orders","exp":4102444800}`} {
		raw := token([]byte(secret), header, p)
		if _, err := verifier(t, testConfig()).Verify(t.Context(), raw); err != ErrUnauthenticated {
			t.Fatalf("%s: %v", p, err)
		}
		c := testConfig()
		c.AllowEmptySubject = true
		claims, err := verifier(t, c).Verify(t.Context(), raw)
		if err != nil || claims.Subject != "" {
			t.Fatalf("%s: %v %v", p, claims, err)
		}
		if attrs := LogAttrs(WithClaims(t.Context(), claims)); attrs != nil {
			t.Fatal(attrs)
		}
	}
}

type keySourceFunc func(ctx context.Context, kid, alg string) (any, error)

func (f keySourceFunc) Key(ctx context.Context, kid, alg string) (any, error) {
	return f(ctx, kid, alg)
}

func TestVerifyReportsUnavailableKeys(t *testing.T) {
	raw := token([]byte(secret), header, payload)
	outage := errors.New("connection refused")
	var lookups int
	c := testConfig()
	c.Keys = keySourceFunc(func(ctx context.Context, kid, alg string) (any, error) {
		lookups++
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if lookups == 1 {
			return nil, fmt.Errorf("lookup: %w", ErrUnauthenticated)
		}
		return nil, outage
	})
	v := verifier(t, c)
	if _, err := v.Verify(t.Context(), raw); err != ErrUnauthenticated {
		t.Fatal("unknown key:", err)
	}
	_, err := v.Verify(t.Context(), raw)
	code, _ := errs.Code.From(err)
	if !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, outage) || errors.Is(err, ErrUnauthenticated) || code != "SEAL_KEYS_UNAVAILABLE" {
		t.Fatalf("outage: %v, %s", err, code)
	}
	if status, ok := errors.AsType[interface {
		error
		HTTPStatus() int
	}](err); !ok || status.HTTPStatus() != 503 {
		t.Fatal("no 503 status:", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := v.Verify(cancelled, raw); !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled:", err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	v.HTTP(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("served without verification") })).ServeHTTP(w, req)
	if w.Code != 503 || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal(w.Result())
	}
}

func TestErrorsHaveHTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{{ErrUnauthenticated, 401}, {ErrForbidden, 403}, {ErrKeysUnavailable, 503}, {fmt.Errorf("%w: insufficient scope", ErrForbidden), 403}} {
		status, ok := errors.AsType[interface {
			error
			HTTPStatus() int
		}](tc.err)
		if !ok || status.HTTPStatus() != tc.status {
			t.Errorf("%v: want %d", tc.err, tc.status)
		}
	}
	if !errors.Is(fmt.Errorf("wrapped: %w", ErrUnauthenticated), ErrUnauthenticated) || ErrUnauthenticated.Error() != "seal: unauthenticated" {
		t.Fatal(ErrUnauthenticated)
	}
}

func TestAuthenticateScopesAndHTTP(t *testing.T) {
	v := verifier(t, testConfig())
	raw := token([]byte(secret), header, payload)
	ctx, err := v.Authenticate(t.Context(), "bearer  "+raw)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := FromContext(ctx)
	if !ok || c.Subject != "customer-7" || c.ID != "t1" || string(c.Raw["tenant"]) != `"shop"` {
		t.Fatal(c)
	}
	if err := RequireScopes(ctx, "orders:read", "reports:read"); err != nil {
		t.Fatal(err)
	}
	err = RequireScopes(ctx, "inventory:admin")
	code, _ := errs.Code.From(err)
	if !errors.Is(err, ErrForbidden) || errors.Is(err, ErrUnauthenticated) || code != "SEAL_FORBIDDEN" {
		t.Fatalf("forbidden: %v, %s", err, code)
	}
	// Without claims the caller is not authenticated: 401, not 403.
	for _, anonymous := range []context.Context{t.Context(), WithClaims(ctx, nil)} {
		err := RequireScopes(anonymous)
		code, _ := errs.Code.From(err)
		if !errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrForbidden) || code != "SEAL_UNAUTHENTICATED" {
			t.Fatalf("unauthenticated: %v, %s", err, code)
		}
	}
	h := v.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := FromContext(r.Context())
		if !ok || c.Subject != "customer-7" {
			t.Fatal(c)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, headers := range [][]string{nil, {"Basic example"}, {"Bearer malformed"}, {"Bearer " + raw, "Bearer " + raw}, {"Bearer " + raw}} {
		req := httptest.NewRequest(http.MethodGet, "/orders", nil)
		for _, v := range headers {
			req.Header.Add("Authorization", v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if len(headers) == 1 && strings.HasSuffix(headers[0], raw) {
			if w.Code != 204 {
				t.Fatal(w.Code)
			}
		} else if w.Code != 401 || w.Header().Get("WWW-Authenticate") != "Bearer" || w.Body.String() != "Unauthorized\n" {
			t.Fatal(w.Result())
		}
	}
}

func TestVerifyErrorsHideTokenAndVerificationDetails(t *testing.T) {
	raw := token([]byte(secret), header, payload)
	c := testConfig()
	c.Keys = StaticKeys(nil)
	if _, err := verifier(t, c).Verify(t.Context(), raw); err != ErrUnauthenticated || strings.Contains(err.Error(), raw) {
		t.Fatal(err)
	}
}

func TestRFCSignatureVectors(t *testing.T) {
	// RFC 7515 Appendix A.1 and RFC 8037 Appendix A.5 test the JWS signature.
	// The former payload has no audience, and the latter is plain text.
	for _, tc := range []struct{ alg, key, input, sig string }{
		{"HS256", "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow", "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"},
		{"EdDSA", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc", "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"},
	} {
		key, _ := base64.RawURLEncoding.DecodeString(tc.key)
		sig, _ := base64.RawURLEncoding.DecodeString(tc.sig)
		var pub any = key
		if tc.alg == "EdDSA" {
			pub = ed25519.PublicKey(key)
		}
		if !validSignature(pub, tc.alg, []byte(tc.input), sig) {
			t.Fatal(tc.alg)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	edPublic, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		alg             string
		public, private any
	}{
		{"RS256", &rsaKey.PublicKey, rsaKey},
		{"ES256", &ecKey.PublicKey, ecKey},
		{"EdDSA", edPublic, edKey},
		{"HS256", []byte(secret), []byte(secret)},
	} {
		b.Run(tc.alg, func(b *testing.B) {
			cfg := testConfig()
			cfg.Algorithms = []string{tc.alg}
			cfg.Keys = StaticKeys(map[string]any{"orders-key": tc.public})
			v, err := NewVerifier(cfg)
			if err != nil {
				b.Fatal(err)
			}
			raw := token(tc.private, fmt.Sprintf(`{"kid":"orders-key","alg":%q}`, tc.alg), payload)
			ctx := b.Context()
			for b.Loop() {
				if _, err := v.Verify(ctx, raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
