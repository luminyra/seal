package seal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"math/big"
	"slices"
)

type jwk struct {
	// KID identifies the key within the issuer's key set.
	KID string `json:"kid,omitempty"`
	// KTY selects the JWK key representation.
	KTY string `json:"kty"`
	// Alg restricts the key to a JWS signature algorithm when present.
	Alg string `json:"alg,omitempty"`
	// Use describes the intended use, such as sig for signatures.
	Use string `json:"use,omitempty"`
	// KeyOps lists the permitted operations, including verify for verification keys.
	KeyOps []string `json:"key_ops,omitempty"`
	// Crv names the elliptic curve or the OKP curve.
	Crv string `json:"crv,omitempty"`
	// X holds the base64url-encoded x coordinate or OKP public key.
	X string `json:"x,omitempty"`
	// Y holds the base64url-encoded y coordinate of an EC public key.
	Y string `json:"y,omitempty"`
	// N holds the base64url-encoded RSA modulus.
	N string `json:"n,omitempty"`
	// E holds the base64url-encoded RSA public exponent.
	E string `json:"e,omitempty"`
	// K holds base64url-encoded symmetric key material.
	K string `json:"k,omitempty"`
}

func (j jwk) verificationKey() verificationKey {
	if j.Use != "" && j.Use != "sig" || j.KeyOps != nil && !slices.Contains(j.KeyOps, "verify") {
		return verificationKey{}
	}
	var k verificationKey
	switch j.KTY {
	case "RSA":
		n, errN := base64.RawURLEncoding.Strict().DecodeString(j.N)
		e, errE := base64.RawURLEncoding.Strict().DecodeString(j.E)
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e)
		if errN == nil && errE == nil && modulus.BitLen() >= 2048 && modulus.Bit(0) == 1 &&
			exponent.BitLen() <= 31 && exponent.Int64() >= 3 && exponent.Bit(0) == 1 {
			k = verificationKey{&rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, "RS256"}
		}
	case "EC":
		x, errX := base64.RawURLEncoding.Strict().DecodeString(j.X)
		y, errY := base64.RawURLEncoding.Strict().DecodeString(j.Y)
		if j.Crv == "P-256" && errX == nil && errY == nil && len(x) == 32 && len(y) == 32 {
			point := append([]byte{4}, x...)
			if pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(point, y...)); err == nil {
				k = verificationKey{pub, "ES256"}
			}
		}
	case "OKP":
		x, err := base64.RawURLEncoding.Strict().DecodeString(j.X)
		if j.Crv == "Ed25519" && err == nil && len(x) == ed25519.PublicKeySize {
			k = verificationKey{ed25519.PublicKey(x), "EdDSA"}
		}
	case "oct":
		secret, err := base64.RawURLEncoding.Strict().DecodeString(j.K)
		if err == nil && len(secret) >= 32 {
			k = verificationKey{secret, "HS256"}
		}
	}
	if j.Alg != "" && j.Alg != k.alg {
		return verificationKey{}
	}
	return k
}

func publicJWK(alg string, public crypto.PublicKey) (jwk, error) {
	encode := base64.RawURLEncoding.EncodeToString
	j := jwk{Alg: alg, Use: "sig"}
	switch alg {
	case "RS256":
		if k, ok := public.(*rsa.PublicKey); ok && k != nil && k.N != nil && k.N.Sign() > 0 &&
			k.N.BitLen() >= 2048 && k.N.Bit(0) == 1 && k.E >= 3 && k.E <= 1<<31-1 && k.E%2 == 1 {
			j.KTY, j.N, j.E = "RSA", encode(k.N.Bytes()), encode(big.NewInt(int64(k.E)).Bytes())
			return j, nil
		}
	case "ES256":
		if k, ok := public.(*ecdsa.PublicKey); ok && k != nil && k.Curve == elliptic.P256() {
			if point, err := publicPoint(k); err == nil {
				j.KTY, j.Crv = "EC", "P-256"
				j.X, j.Y = encode(point[1:33]), encode(point[33:])
				return j, nil
			}
		}
	case "EdDSA":
		if k, ok := public.(ed25519.PublicKey); ok && len(k) == ed25519.PublicKeySize {
			j.KTY, j.Crv, j.X = "OKP", "Ed25519", encode(k)
			return j, nil
		}
	}
	return jwk{}, errors.New("seal: invalid public key for " + alg)
}

// thumbprint is only used with JWKs produced by publicJWK. The struct fields
// below are ordered lexicographically as required by RFC 7638.
func (j jwk) thumbprint() string {
	fields := struct {
		Crv string `json:"crv,omitempty"`
		E   string `json:"e,omitempty"`
		KTY string `json:"kty"`
		N   string `json:"n,omitempty"`
		X   string `json:"x,omitempty"`
		Y   string `json:"y,omitempty"`
	}{j.Crv, j.E, j.KTY, j.N, j.X, j.Y}
	data, _ := jsonv2.Marshal(fields)
	hash := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// completeP256 reports whether k is a whole P-256 public key that
// ecdsa.Verify can use without panicking.
func completeP256(k *ecdsa.PublicKey) bool {
	if k == nil || k.Curve != elliptic.P256() {
		return false
	}
	_, err := publicPoint(k)
	return err == nil
}

// publicPoint returns the uncompressed encoding of k. Bytes in Go 1.27
// panics for an incomplete public key with nil coordinates.
func publicPoint(k *ecdsa.PublicKey) (point []byte, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("seal: incomplete public key")
		}
	}()
	return k.Bytes()
}
