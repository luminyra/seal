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
