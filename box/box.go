// Package box seals a message to the holder of an X25519 private key, so
// that only they can open it: an ephemeral-static Diffie-Hellman, HKDF and
// AES-256-GCM, as in ECIES. A service that must relay secrets it may not
// read, such as an end-to-end encrypted vault, stores and forwards the
// sealed bytes alone; the sender seals to the recipient's public key, and
// the recipient opens with the private key that never leaves them.
//
// The format of a sealed message is fixed, so that other languages, such
// as an iOS app with CryptoKit, seal and open the same bytes:
//
//	eph   = a new X25519 key pair for each message
//	ikm   = X25519(eph.private, recipient)
//	key   = HKDF-SHA256(ikm, salt = eph.public ‖ recipient, info, 32 bytes)
//	nonce = 12 random bytes
//	out   = eph.public (32) ‖ nonce (12) ‖ AES-256-GCM(key, nonce, msg, aad) ‖ tag (16)
//
// info separates the uses of one key, such as "voice-servant vault v1",
// and aad binds a message to what it is about, such as its owner and ID,
// so that a sealed value copied elsewhere does not open. Both must be the
// same when it is opened. CryptoKit's Curve25519.KeyAgreement,
// SharedSecret.hkdfDerivedSymmetricKey(using: SHA256.self, salt:,
// sharedInfo:, outputByteCount: 32) and AES.GCM's combined form produce
// it.
//
// A sealed message proves nothing of its sender: anyone with the public
// key can seal to it. Sign it as well where the sender matters.
package box

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"
)

// Sizes of the format.
const (
	// KeySize is the size of an X25519 public or private key.
	KeySize = 32
	// NonceSize is the size of the AES-GCM nonce.
	NonceSize = 12
	// TagSize is the size of the AES-GCM tag.
	TagSize = 16
	// Overhead is how much longer a sealed message is than the message.
	Overhead = KeySize + NonceSize + TagSize
)

// Errors of the package.
var (
	// ErrKey reports a public or private key that is not an X25519 key of
	// KeySize bytes.
	ErrKey = errors.New("box: not an X25519 key")
	// ErrOpen reports a sealed message that does not open: malformed,
	// sealed to another key, tampered with, or bound to another info or
	// associated data.
	ErrOpen = errors.New("box: cannot open the message")
)

// GenerateKey returns a new X25519 private key, from crypto/rand.
func GenerateKey() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

// ParsePublicKey reads a raw X25519 public key of KeySize bytes.
func ParsePublicKey(raw []byte) (*ecdh.PublicKey, error) {
	k, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, ErrKey
	}
	return k, nil
}

// ParsePrivateKey reads a raw X25519 private key of KeySize bytes.
func ParsePrivateKey(raw []byte) (*ecdh.PrivateKey, error) {
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, ErrKey
	}
	return k, nil
}

// Seal seals msg to the raw X25519 public key recipient, under info and
// aad.
func Seal(recipient, msg, info, aad []byte) ([]byte, error) {
	return seal(rand.Reader, recipient, msg, info, aad)
}

// seal seals with the ephemeral key and nonce that r gives, which a test
// fixes.
func seal(r io.Reader, recipient, msg, info, aad []byte) ([]byte, error) {
	to, err := ParsePublicKey(recipient)
	if err != nil {
		return nil, err
	}
	// The ephemeral key is 32 bytes of r, which X25519 clamps, so that a
	// test can fix it; ecdh.GenerateKey ignores its reader.
	raw := make([]byte, KeySize)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	eph, _ := ParsePrivateKey(raw) // any 32 bytes are a key
	clear(raw)
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, err
	}
	gcm, err := aead(eph, to, eph.PublicKey().Bytes(), recipient, info)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, Overhead+len(msg))
	out = append(out, eph.PublicKey().Bytes()...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, msg, aad), nil
}

// Open opens a message sealed to key under info and aad.
func Open(key *ecdh.PrivateKey, sealed, info, aad []byte) ([]byte, error) {
	if key == nil || key.Curve() != ecdh.X25519() {
		return nil, ErrKey
	}
	if len(sealed) < Overhead {
		return nil, ErrOpen
	}
	eph, _ := ParsePublicKey(sealed[:KeySize]) // any 32 bytes are a point
	gcm, err := aead(key, eph, eph.Bytes(), key.PublicKey().Bytes(), info)
	if err != nil {
		return nil, ErrOpen
	}
	nonce := sealed[KeySize : KeySize+NonceSize]
	msg, err := gcm.Open(nil, nonce, sealed[KeySize+NonceSize:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return msg, nil
}

// aead returns the AES-256-GCM of the key that own and peer agree on,
// derived with the salt ephPub ‖ recipient.
func aead(own *ecdh.PrivateKey, peer *ecdh.PublicKey, ephPub, recipient, info []byte) (cipher.AEAD, error) {
	shared, err := own.ECDH(peer)
	if err != nil {
		// A low-order point gives an all-zero secret, which ecdh refuses.
		return nil, ErrKey
	}
	salt := append(append(make([]byte, 0, 2*KeySize), ephPub...), recipient...)
	// Neither fails: SHA-256 gives 32 bytes, and 32 bytes are an AES-256
	// key.
	key, _ := hkdf.Key(sha256.New, shared, salt, string(info), 32)
	block, _ := aes.NewCipher(key)
	return cipher.NewGCM(block)
}

// SealString seals msg as Seal does and returns standard base64 with
// padding, as the iOS and web clients send it.
func SealString(recipient []byte, msg string, info, aad string) (string, error) {
	out, err := Seal(recipient, []byte(msg), []byte(info), []byte(aad))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

// OpenString opens what SealString returned. It also takes URL-safe
// base64, with or without padding.
func OpenString(key *ecdh.PrivateKey, sealed, info, aad string) (string, error) {
	raw, err := DecodeBase64(sealed)
	if err != nil {
		return "", ErrOpen
	}
	msg, err := Open(key, raw, []byte(info), []byte(aad))
	return string(msg), err
}

// DecodeBase64 reads standard or URL-safe base64, padded or not, as the
// keys and sealed messages that clients send may be.
func DecodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("box: not base64")
}
