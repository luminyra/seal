// Command verify checks a Bearer credential for an orders service.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/luminyra/seal"
)

func main() {
	v, err := seal.NewVerifier(seal.VerifierConfig{
		Issuer: os.Getenv("ORDERS_ISSUER"), Audience: []string{"orders"},
		Keys: seal.JWKS(os.Getenv("ORDERS_JWKS_URL"), seal.JWKSConfig{}),
	})
	if err != nil {
		log.Fatal(err)
	}
	claims, err := v.Verify(context.Background(), os.Getenv("ORDERS_TOKEN"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(claims.Subject)
}
