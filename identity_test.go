package seal

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestTenantClaim(t *testing.T) {
	ring := newRing(t, generatedKey(t, "EdDSA"))
	signer := newSigner(t, signerConfig(ring))
	check := signedVerifier(t, ring, "EdDSA")
	issued := signingToken()

	for _, tenant := range []string{"", "store-7"} {
		issued.Tenant = tenant
		raw := mustSign(t, signer, issued)
		claims, err := check.Verify(t.Context(), raw)
		if err != nil || claims.Tenant != tenant {
			t.Fatal("tenant did not round trip")
		}
		if _, present := claims.Raw["tid"]; present != (tenant != "") {
			t.Fatal("tenant claim presence did not match its value")
		}
	}

	issued.Extra = map[string]any{"tid": "store-8"}
	if _, err := signer.Sign(t.Context(), issued); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("signer accepted a reserved tenant claim")
	}
	check = verifier(t, testConfig())
	for _, value := range []string{`123`, `null`, `[]`, `{}`, `true`} {
		badPayload := strings.TrimSuffix(payload, "}") + `,"tid":` + value + "}"
		raw := token([]byte(secret), header, badPayload)
		if _, err := check.Verify(t.Context(), raw); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal("verifier accepted a tenant claim that was not a string")
		}
	}
}

func TestAuthenticateRetainsVerifiedToken(t *testing.T) {
	v := verifier(t, testConfig())
	raw := token([]byte(secret), header, payload)
	ctx, err := v.Authenticate(t.Context(), "bearer  "+raw)
	if err != nil {
		t.Fatal("authentication failed")
	}
	id, _ := ctx.Value(claimsKey{}).(*identity)
	claims, ok := FromContext(ctx)
	if id == nil || id.token != raw || !ok || claims != id.claims {
		t.Fatal("authentication did not retain the verified identity")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", ctx, ctx), raw) {
		t.Fatal("formatting the context exposed the token")
	}
	ctx = WithClaims(ctx, &Claims{Subject: "replacement"})
	id, _ = ctx.Value(claimsKey{}).(*identity)
	if id == nil || id.token != "" {
		t.Fatal("injected claims retained a prior identity's token")
	}
}
