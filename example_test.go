package seal_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/luminyra/seal"
)

func ExampleVerifier_Authenticate() {
	verifier, err := seal.NewVerifier(seal.VerifierConfig{
		Issuer: "https://issuer.example", Audience: []string{"orders"},
		Keys: seal.JWKS("https://issuer.example/keys", seal.JWKSConfig{}),
	})
	if err != nil {
		panic(err)
	}
	// Pass this method directly to mw.Authenticate(verifier.Authenticate).
	authenticate := verifier.Authenticate
	_, err = authenticate(context.Background(), "")
	fmt.Println(err)
	// Output: seal: unauthenticated
}

func ExampleSigner_Sign() {
	ctx := context.Background()
	now := func() time.Time { return time.Unix(1_800_000_000, 0) }
	const issuer = "https://issuer.example"
	key, err := seal.GenerateKey("EdDSA")
	if err != nil {
		panic(err)
	}
	ring, err := seal.NewKeyRing(key)
	if err != nil {
		panic(err)
	}
	signer, err := seal.NewSigner(seal.SignerConfig{Issuer: issuer, Keys: ring, Now: now})
	if err != nil {
		panic(err)
	}
	raw, err := signer.Sign(ctx, seal.Token{
		Subject: "customer-7", Tenant: "store-7", Audience: []string{"orders"}, Scopes: []string{"orders:read"},
	})
	if err != nil {
		panic(err)
	}

	verifier, err := seal.NewVerifier(seal.VerifierConfig{
		Issuer: issuer, Audience: []string{"orders"}, Keys: ring, Now: now,
	})
	if err != nil {
		panic(err)
	}
	claims, err := verifier.Verify(ctx, raw)
	if err != nil {
		panic(err)
	}
	fmt.Println(claims.Subject, claims.Tenant, claims.Scopes)
	// Output: customer-7 store-7 [orders:read]
}

func ExampleToken() {
	token := seal.Token{Subject: "customer-7", Tenant: "store-7", Audience: []string{"orders"}}
	fmt.Println(token.Tenant, token.Audience)
	// Output: store-7 [orders]
}

func ExampleClaims() {
	ctx := seal.WithClaims(context.Background(), &seal.Claims{Subject: "customer-7", Tenant: "store-7"})
	claims, ok := seal.FromContext(ctx)
	if ok {
		fmt.Println(claims.Subject, claims.Tenant)
	}
	// Output: customer-7 store-7
}

func ExampleClientConfig() {
	cfg := seal.ClientConfig{
		TokenURL: "https://ward.internal/oauth2/token",
		ClientID: "orders", Scopes: []string{"orders.read"},
	}
	// Before constructing the source, load ClientSecret from your secret store.
	fmt.Println(cfg.TokenURL, cfg.Scopes)
	// Output: https://ward.internal/oauth2/token [orders.read]
}

func ExampleClientCredentials() {
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"example-only","token_type":"Bearer","expires_in":900}`)
	}))
	defer issuer.Close()
	tokens, err := seal.ClientCredentials(seal.ClientConfig{
		TokenURL: issuer.URL, ClientID: "orders", ClientSecret: "example-only",
		Scopes: []string{"orders.read"},
	})
	if err != nil {
		panic(err)
	}
	_, err = tokens.Token(context.Background())
	fmt.Println("service credentials available:", err == nil)
	// Output: service credentials available: true
}

func ExampleForward() {
	// Use Forward(serviceTokens) to fall back to client credentials.
	// With no fallback, only a bearer token verified by Authenticate can be used.
	tokens := seal.Forward(nil)
	ctx := seal.WithClaims(context.Background(), &seal.Claims{Subject: "customer-7"})
	_, err := tokens.Token(ctx)
	fmt.Println(errors.Is(err, seal.ErrUnauthenticated))
	// Output: true
}

func ExampleTokenSource() {
	var tokens seal.TokenSource = seal.Forward(nil)
	_, err := tokens.Token(context.Background())
	fmt.Println(errors.Is(err, seal.ErrUnauthenticated))
	// Output: true
}

func ExampleTransport() {
	// Use this client from a handler with a verified request context.
	// For background work, pass a service token source to Forward.
	client := &http.Client{Transport: &seal.Transport{Source: seal.Forward(nil)}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://orders.internal/v1/orders", nil)
	if err != nil {
		panic(err)
	}
	_, err = client.Do(req)
	fmt.Println(errors.Is(err, seal.ErrUnauthenticated))
	// Output: true
}

func ExampleTransport_RoundTrip() {
	transport := &seal.Transport{Source: seal.Forward(nil)}
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	_, err := transport.RoundTrip(req)
	fmt.Println(errors.Is(err, seal.ErrUnauthenticated))
	// Output: true
}

func ExampleLogAttrs() {
	// In an application, pass seal.LogAttrs to obs.NewHandler.
	ctx := seal.WithClaims(context.Background(), &seal.Claims{Subject: "customer-7", Tenant: "store-7"})
	for _, attr := range seal.LogAttrs(ctx) {
		fmt.Println(attr.Key, attr.Value)
	}
	// Output:
	// user.id customer-7
	// tenant.id store-7
}

func ExampleKeyRing_Activate() {
	current, err := seal.GenerateKey("EdDSA")
	if err != nil {
		panic(err)
	}
	current.ID = "orders-current"
	ring, err := seal.NewKeyRing(current)
	if err != nil {
		panic(err)
	}

	next, err := seal.GenerateKey("EdDSA")
	if err != nil {
		panic(err)
	}
	next.ID = "orders-next"
	if err := ring.Add(next); err != nil {
		panic(err)
	}
	fmt.Println("published", next.ID)
	fmt.Println("active", ring.Active())

	// Wait for verifier caches to expire before activating the new key.
	if err := ring.Activate(next.ID); err != nil {
		panic(err)
	}
	fmt.Println("active", ring.Active())

	// Wait for old tokens to expire, including verifier clock leeway.
	if err := ring.Remove(current.ID); err != nil {
		panic(err)
	}
	fmt.Println("retired", current.ID)
	// Output:
	// published orders-next
	// active orders-current
	// active orders-next
	// retired orders-current
}

func ExampleParseKeyRing() {
	// The PEM would come from configuration, written by
	// "openssl genpkey -algorithm ed25519".
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	ring, err := seal.ParseKeyRing(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		panic(err)
	}
	fmt.Println(ring.Active() != "")
	// Output: true
}

func ExampleGenerateAPIKey() {
	key, record, err := seal.GenerateAPIKey("ordk")
	if err != nil {
		panic(err)
	}
	// Show key to its owner once; store only the record.
	record.Subject, record.Scopes = "partner-7", []string{"orders:read"}
	fmt.Println(strings.HasPrefix(key, "ordk_"+record.ID+"_"), record.Hash == seal.HashAPIKey(key))
	// Output: true true
}

func ExampleAPIKeyVerifier() {
	key, record, err := seal.GenerateAPIKey("ordk")
	if err != nil {
		panic(err)
	}
	record.Subject, record.Scopes = "partner-7", []string{"orders:read"}
	keys, err := seal.NewAPIKeyVerifier(seal.APIKeyConfig{Prefix: "ordk", Store: seal.StaticAPIKeys(record)})
	if err != nil {
		panic(err)
	}
	handler := keys.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := seal.FromContext(r.Context())
		fmt.Fprintln(w, claims.Subject, seal.RequireScopes(r.Context(), "orders:read") == nil)
	}))
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	fmt.Print(w.Body)
	// Output: partner-7 true
}

func ExampleHMACSigner() {
	secret := []byte("a shared request-signing secret of 32+ bytes")
	verifier, err := seal.NewHMACVerifier(seal.HMACConfig{
		Keys:   seal.StaticHMACKeys(seal.HMACKey{ID: "partner-1", Secret: secret, Subject: "partner-7"}),
		Nonces: seal.NewNonceCache(0),
	})
	if err != nil {
		panic(err)
	}
	srv := httptest.NewServer(verifier.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := seal.FromContext(r.Context())
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintln(w, claims.Subject, string(body))
	})))
	defer srv.Close()

	client := &http.Client{Transport: &seal.HMACSigner{KeyID: "partner-1", Secret: secret, Nonce: true}}
	resp, err := client.Post(srv.URL+"/orders", "application/json", strings.NewReader(`{"sku":7}`))
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Print(string(body))
	// Output: partner-7 {"sku":7}
}

func ExampleOIDC() {
	const issuer = "https://issuer.example"
	verifier, err := seal.NewVerifier(seal.VerifierConfig{
		Issuer: issuer, Audience: []string{"orders"},
		// Keys come from the jwks_uri of the discovery document.
		Keys: seal.OIDC(issuer, seal.JWKSConfig{}),
	})
	fmt.Println(verifier != nil, err)
	// Output: true <nil>
}

func ExampleIntrospector() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active := r.PostFormValue("token") == "2YotnFZFEjr1zCsicMWpAA"
		fmt.Fprintf(w, `{"active":%t,"sub":"customer-7","scope":"orders:read"}`, active)
	}))
	defer srv.Close()
	introspector, err := seal.NewIntrospector(seal.IntrospectionConfig{
		URL: srv.URL + "/introspect", ClientID: "orders", ClientSecret: "secret",
	})
	if err != nil {
		panic(err)
	}
	claims, err := introspector.Verify(context.Background(), "2YotnFZFEjr1zCsicMWpAA")
	fmt.Println(claims.Subject, claims.Scopes, err)
	_, err = introspector.Verify(context.Background(), "revoked")
	fmt.Println(err)
	// Output:
	// customer-7 [orders:read] <nil>
	// seal: unauthenticated
}

func ExampleMTLS() {
	m, err := seal.NewMTLS(seal.MTLSConfig{
		Allow:  []string{"spiffe://prod.example/ns/*/sa/orders"},
		Scopes: map[string][]string{"spiffe://prod.example/ns/*/sa/orders": {"orders:write"}},
	})
	if err != nil {
		panic(err)
	}
	// Serve with tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}.
	handler := m.HTTP(http.NotFoundHandler())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	fmt.Println(w.Code)
	// Output: 401
}

func ExampleGenerateOpaqueToken() {
	token, hash := seal.GenerateOpaqueToken()
	// Store hash with the session and send token to the client. When the
	// client presents it, look the session up by its hash.
	fmt.Println(len(token), seal.HashOpaqueToken(token) == hash)
	// Output: 43 true
}

func ExampleTimingFloor() {
	signUp := func(ctx context.Context, email string) error {
		wait := seal.TimingFloor(10 * time.Millisecond)
		// Whether the address was taken or not, answer after the same time.
		_ = email
		return wait(ctx)
	}
	fmt.Println(signUp(context.Background(), "ada@example.com"))
	// Output: <nil>
}
