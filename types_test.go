package seal

import (
	"errors"
	"fmt"
	"testing"
)

func TestVerifyTokenTypes(t *testing.T) {
	strict := testConfig()
	strict.Types = []string{AccessTokenType, "Application/DPoP+JWT"}
	v := verifier(t, strict)
	loose := verifier(t, testConfig())
	for _, tc := range []struct {
		header string
		ok     bool
	}{
		{`{"alg":"HS256","typ":"at+jwt"}`, true},
		{`{"alg":"HS256","typ":"AT+JWT"}`, true},
		{`{"alg":"HS256","typ":"application/at+jwt"}`, true},
		{`{"alg":"HS256","typ":"APPLICATION/At+Jwt"}`, true},
		{`{"alg":"HS256","typ":"dpop+jwt"}`, true},
		{`{"alg":"HS256"}`, false},
		{`{"alg":"HS256","typ":"JWT"}`, false},
		{`{"alg":"HS256","typ":"application/jwt"}`, false},
		{`{"alg":"HS256","typ":""}`, false},
		{`{"alg":"HS256","typ":null}`, false},
		{`{"alg":"HS256","typ":7}`, false},
		{`{"alg":"HS256","typ":"at+jwt+extra"}`, false},
	} {
		raw := token([]byte(secret), tc.header, payload)
		_, err := v.Verify(t.Context(), raw)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.header, err)
		}
		if err != nil && !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: %v does not match ErrUnauthenticated", tc.header, err)
		}
		// Without Types, any typ is accepted as before.
		if _, err := loose.Verify(t.Context(), raw); err != nil {
			t.Errorf("%s rejected without Types: %v", tc.header, err)
		}
	}

	for _, bad := range [][]string{{""}, {"at+jwt", "application/"}} {
		c := testConfig()
		c.Types = bad
		if _, err := NewVerifier(c); err == nil {
			t.Errorf("accepted Types %q", bad)
		}
	}
}

func TestSignedAccessTokenType(t *testing.T) {
	ring := newRing(t, generatedKey(t, "EdDSA"))
	cfg := signerConfig(ring)
	cfg.Type = AccessTokenType
	access := mustSign(t, newSigner(t, cfg), signingToken())
	plain := mustSign(t, newSigner(t, signerConfig(ring)), signingToken())

	vc := testConfig()
	vc.Keys, vc.Algorithms, vc.Now = ring, []string{"EdDSA"}, cfg.Now
	vc.Types = []string{AccessTokenType}
	v := verifier(t, vc)
	if _, err := v.Verify(t.Context(), access); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), plain); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("accepted a token of type JWT as an access token")
	}
}

func TestOIDCVerifierTokenTypes(t *testing.T) {
	p := newOIDCProvider(t)
	v := verifier(t, VerifierConfig{
		Issuer: p.URL, Audience: []string{"orders"}, Algorithms: []string{"EdDSA"},
		Keys: OIDC(p.URL, JWKSConfig{Client: p.Client()}), Types: []string{AccessTokenType},
	})
	claims := fmt.Sprintf(`{"iss":%q,"sub":"customer-7","aud":"orders","exp":4102444800}`, p.URL)
	if _, err := v.Verify(t.Context(), token(jwksKey, `{"alg":"EdDSA","kid":"a","typ":"at+jwt"}`, claims)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), token(jwksKey, `{"alg":"EdDSA","kid":"a","typ":"JWT"}`, claims)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("accepted an ID token as an access token")
	}
}
