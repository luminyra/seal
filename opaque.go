package seal

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// opaqueTokenBytes is the entropy of an opaque token: 256 bits.
const opaqueTokenBytes = 32

// GenerateOpaqueToken returns a new random opaque bearer token and its
// SHA-256 hash. Hand the token to its holder, such as a client receiving a
// refresh token or a user following an emailed link, and store only the
// hash; look the token up later by HashOpaqueToken of what is presented, so
// a leaked store reveals no usable token.
//
// The token is 43 URL-safe base64 characters without padding, carrying 256
// random bits, so it fits in a URL path or query without escaping. Unlike an
// API key, it has no prefix, ID or checksum: it is meant to be stored by
// software, not pasted by people, and is found by its hash alone.
func GenerateOpaqueToken() (string, [sha256.Size]byte) {
	var b [opaqueTokenBytes]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails
	token := base64.RawURLEncoding.EncodeToString(b[:])
	return token, hashSecret(token)
}

// HashOpaqueToken returns the SHA-256 hash of token, the form in which a
// token from GenerateOpaqueToken is stored and looked up. A token of 256
// random bits needs no salt or slow hash: there is nothing to guess.
func HashOpaqueToken(token string) [sha256.Size]byte { return hashSecret(token) }
