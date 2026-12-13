package seal

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// ParseKeyRing reads PEM-encoded PKCS #8 private keys, as written by
// "openssl genpkey", into a KeyRing. Each key's type selects its algorithm:
// P-256 signs ES256, Ed25519 EdDSA and RSA of at least 2048 bits RS256.
// Every key gets its thumbprint as ID.
//
// The first key signs. The others are published for verification only, so
// that tokens they signed stay valid until they expire. To rotate, put a new
// key first, and remove the old one once its last tokens have expired.
func ParseKeyRing(data []byte) (*KeyRing, error) {
	var keys []SigningKey
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		n := len(keys) + 1
		if block.Type != "PRIVATE KEY" {
			return nil, fmt.Errorf("seal: PEM block %d is %q, want PRIVATE KEY (PKCS #8)", n, block.Type)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("seal: key %d: %w", n, err)
		}
		key, err := pemSigningKey(parsed)
		if err != nil {
			return nil, fmt.Errorf("seal: key %d: %w", n, err)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("seal: no PEM private key found")
	}
	ring, err := NewKeyRing(keys[0])
	if err != nil {
		return nil, err
	}
	for _, k := range keys[1:] {
		if err := ring.Add(k); err != nil {
			return nil, err
		}
	}
	return ring, nil
}

func pemSigningKey(key any) (SigningKey, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return SigningKey{}, errors.New("ECDSA keys must use P-256")
		}
		return SigningKey{Algorithm: "ES256", Signer: k}, nil
	case ed25519.PrivateKey:
		return SigningKey{Algorithm: "EdDSA", Signer: k}, nil
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return SigningKey{}, errors.New("RSA keys must have at least 2048 bits")
		}
		return SigningKey{Algorithm: "RS256", Signer: k}, nil
	}
	return SigningKey{}, fmt.Errorf("unsupported key type %T", key)
}
