package pass_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/luminyra/seal"
	"github.com/luminyra/seal/pass"
)

func Example() {
	secret := []byte("a shared secret of 32 or more bytes")

	// In the gateway, after authenticating the caller.
	signer, err := pass.NewSigner(pass.SignerConfig{Secret: secret})
	if err != nil {
		panic(err)
	}
	outbound := httptest.NewRequest(http.MethodGet, "http://chat.internal/rooms", nil)
	outbound.Header.Set("Identity-Subject", "forged by the caller")
	id := pass.Identity{Subject: "user-7", App: "chat", Scopes: []string{"rooms:read"}, AuthMethod: "jwt"}
	if err := signer.Write(pass.HeaderCarrier(outbound.Header), id); err != nil {
		panic(err)
	}

	// In the service behind it.
	verifier, err := pass.NewVerifier(pass.VerifierConfig{Secrets: [][]byte{secret}})
	if err != nil {
		panic(err)
	}
	rooms := verifier.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := pass.FromContext(r.Context())
		fmt.Println(id.Subject, id.App, seal.RequireScopes(r.Context(), "rooms:read"))
	}))
	rooms.ServeHTTP(httptest.NewRecorder(), outbound)
	// Output: user-7 chat <nil>
}

func ExampleFromClaims() {
	claims := (pass.Identity{Subject: "user-7", App: "chat", Session: "s-1"}).Claims()
	id, err := pass.FromClaims(claims)
	fmt.Println(id.Subject, id.App, id.Device, id.AuthMethod, err)
	// Output: user-7 chat s-1 jwt <nil>
}

func ExampleMapCarrier() {
	headers := map[string]string{} // such as dove.Message.Headers
	if err := pass.Write(pass.MapCarrier(headers), pass.Identity{Subject: "user-7", Device: "d-1"}); err != nil {
		panic(err)
	}
	fmt.Println(headers[pass.HeaderSubject], headers[pass.HeaderDevice])
	// Output: user-7 d-1
}
