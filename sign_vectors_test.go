package seal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"
)

func vectorBytes(tb testing.TB, value string) []byte {
	tb.Helper()
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		tb.Fatal(err)
	}
	return data
}

func vectorInteger(tb testing.TB, value string) *big.Int {
	return new(big.Int).SetBytes(vectorBytes(tb, value))
}

// rsaVector is the example private key in RFC 7515 Appendix A.2.
func rsaVector(tb testing.TB) *rsa.PrivateKey {
	tb.Helper()
	n := vectorInteger(tb, "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qP"+
		"CJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47s"+
		"oMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2"+
		"R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoud"+
		"F8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ")
	d := vectorInteger(tb, "Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgv"+
		"fTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f"+
		"3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQl"+
		"BjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuh"+
		"LhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ")
	p := vectorInteger(tb, "4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3"+
		"KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXq"+
		"hJTBgIPgtldC-KDV5z-y2XDwGUc")
	q := vectorInteger(tb, "uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZS"+
		"e7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ1"+
		"1BKBBypeeF6689rjcJIDEz9RWdc")
	key := &rsa.PrivateKey{
		N: n, E: 65537,
		D:      d,
		Primes: []*big.Int{p, q},
	}
	if err := key.Validate(); err != nil {
		tb.Fatal(err)
	}
	key.Precompute()
	return key
}

func TestRFCSigningVectors(t *testing.T) {
	const body = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
	const rsaSignature = "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4B" +
		"h-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZ" +
		"LgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_d" +
		"O--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6" +
		"LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
	// RFC 8037 Appendix A.1 provides the private key used in Appendix A.4.
	ed := ed25519.NewKeyFromSeed(vectorBytes(t, "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"))
	for _, tc := range []struct {
		key   SigningKey
		input string
		want  string
	}{
		{SigningKey{Algorithm: "HS256", Secret: vectorBytes(t, "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")},
			"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9." + body, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"},
		{SigningKey{Algorithm: "RS256", Signer: rsaVector(t)}, "eyJhbGciOiJSUzI1NiJ9." + body, rsaSignature},
		{SigningKey{Algorithm: "EdDSA", Signer: ed}, "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
			"hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"},
	} {
		t.Run(tc.key.Algorithm, func(t *testing.T) {
			got, err := sign(signingKey{SigningKey: tc.key}, []byte(tc.input))
			if err != nil || !bytes.Equal(got, vectorBytes(t, tc.want)) {
				t.Fatalf("signature %s: %v", b64(got), err)
			}
		})
	}
	t.Run("ES256", func(t *testing.T) {
		// RFC 7515 Appendix A.3 provides the P-256 key pair for this check.
		public := ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     vectorInteger(t, "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
			Y:     vectorInteger(t, "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
		}
		priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), vectorBytes(t, "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"))
		if err != nil {
			t.Fatal(err)
		}
		input := []byte("eyJhbGciOiJFUzI1NiJ9." + body)
		sig, err := sign(signingKey{Algorithm: "ES256", Signer: priv}, input)
		if err != nil || !validSignature(&public, "ES256", input, sig) {
			t.Fatalf("signature %s: %v", b64(sig), err)
		}
	})
}

func TestRFC7638Thumbprint(t *testing.T) {
	const n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aP" +
		"FFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl9" +
		"3lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdA" +
		"ZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3" +
		"XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
	j, err := publicJWK("RS256", &rsa.PublicKey{N: vectorInteger(t, n), E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	j.KID = "2011-04-29"
	const want = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	if got := j.thumbprint(); got != want {
		t.Fatalf("thumbprint %s, want %s", got, want)
	}
}
