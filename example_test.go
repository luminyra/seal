package seal_test

import (
	"context"
	"fmt"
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
		Subject: "customer-7", Audience: []string{"orders"}, Scopes: []string{"orders:read"},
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
	fmt.Println(claims.Subject, claims.Scopes)
	// Output: customer-7 [orders:read]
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
