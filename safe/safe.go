// Package safe seals secrets at rest, such as the credentials a service
// must read back, with AES-256-GCM under a keyring that rotates.
//
// A Keyring seals with its first key and opens with any of its keys, so
// values sealed before a rotation still open, and Stale finds the values to
// seal again. The associated data binds a value to its owner, such as the
// ID of its row, so that a value copied to another row does not open.
//
// There are two forms. Seal writes bytes, for a binary column: the first
// four bytes of the SHA-256 of the key, the 12-byte random nonce, then the
// ciphertext and its 16-byte tag. SealString writes text:
// "seal1:<key ID>:<base64url of nonce, ciphertext and tag>", where the key
// ID is the one you named or else the hexadecimal form of those four bytes.
package safe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// KeySize is the size of a key in bytes, which selects AES-256.
const KeySize = 32

// Scheme starts the text form of a sealed value and names its format.
const Scheme = "seal1"

// fingerprintSize is how many bytes of a key's SHA-256 name it in the
// binary form.
const fingerprintSize = 4

// ErrOpen reports a value that does not open: malformed, sealed with a key
// the keyring lacks, tampered with, or bound to other associated data.
var ErrOpen = errors.New("safe: cannot open the value")

// Key is a key of a Keyring.
type Key struct {
	// ID names the key in the text form. It must not contain ':' or
	// whitespace. Empty selects the hexadecimal form of the first four bytes
	// of the SHA-256 of Secret.
	ID string
	// Secret is KeySize random bytes, as GenerateKey makes.
	Secret []byte
}

// Keyring seals with its first key and opens with any of them. It is safe
// for concurrent use.
type Keyring struct {
	keys   []ringKey
	scheme string
}

type ringKey struct {
	id          string
	fingerprint string
	aead        cipher.AEAD
}

// NewKeyring returns a keyring of keys. The first one seals. Each key must
// have KeySize bytes, and IDs and secrets must differ.
func NewKeyring(keys ...Key) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("safe: at least one key is required")
	}
	k := &Keyring{scheme: Scheme}
	for i, key := range keys {
		if len(key.Secret) != KeySize {
			return nil, fmt.Errorf("safe: key %d has %d bytes, want %d", i+1, len(key.Secret), KeySize)
		}
		sum := sha256.Sum256(key.Secret)
		rk := ringKey{id: key.ID, fingerprint: string(sum[:fingerprintSize])}
		if rk.id == "" {
			rk.id = hex.EncodeToString(sum[:fingerprintSize])
		} else if !validID(rk.id) {
			return nil, fmt.Errorf("safe: invalid key ID %q", key.ID)
		}
		for _, other := range k.keys {
			if other.id == rk.id || other.fingerprint == rk.fingerprint {
				return nil, fmt.Errorf("safe: key %d repeats the ID or the secret of another key", i+1)
			}
		}
		block, err := aes.NewCipher(key.Secret)
		if err != nil {
			return nil, err
		}
		if rk.aead, err = cipher.NewGCMWithRandomNonce(block); err != nil {
			return nil, err
		}
		k.keys = append(k.keys, rk)
	}
	return k, nil
}

func validID(id string) bool {
	return id != "" && !strings.ContainsFunc(id, func(r rune) bool {
		return r == ':' || r <= ' ' || r == 0x7f || r == 0x85 || r == 0xa0
	})
}

// ParseKeyring returns a keyring of the keys in s, separated by whitespace
// such as line feeds: each base64, as GenerateKey makes, optionally after
// an ID and a colon, as in "2:<key> 1:<key>". The first key seals.
func ParseKeyring(s string) (*Keyring, error) {
	var keys []Key
	for i, entry := range strings.Fields(s) {
		id, text, named := strings.Cut(entry, ":")
		if !named {
			id, text = "", entry
		}
		secret, err := ParseKey(text)
		if err != nil {
			return nil, fmt.Errorf("safe: key %d: %w", i+1, err)
		}
		if named && id == "" {
			return nil, fmt.Errorf("safe: key %d has an empty ID", i+1)
		}
		keys = append(keys, Key{ID: id, Secret: secret})
	}
	return NewKeyring(keys...)
}

// GenerateKey returns KeySize random bytes in standard base64, as
// openssl rand -base64 32 makes them.
func GenerateKey() string {
	key := make([]byte, KeySize)
	_, _ = rand.Read(key) // never fails
	return base64.StdEncoding.EncodeToString(key)
}

// ParseKey decodes a key in base64, standard or URL-safe, padded or not,
// and checks that it has KeySize bytes.
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != KeySize {
				return nil, fmt.Errorf("safe: the key has %d bytes, want %d", len(b), KeySize)
			}
			return b, nil
		}
	}
	return nil, errors.New("safe: the key is not base64")
}

// WithScheme returns a keyring with the same keys that writes scheme in
// place of Scheme at the start of the text form, and opens values that
// start with either. Use it to keep reading and writing values that another
// implementation of the same format labelled differently. It panics if
// scheme is empty or contains ':' or whitespace.
func (k *Keyring) WithScheme(scheme string) *Keyring {
	if !validID(scheme) {
		panic(fmt.Sprintf("safe: invalid scheme %q", scheme))
	}
	return &Keyring{keys: k.keys, scheme: scheme}
}

// Seal encrypts plain, bound to ad, with the first key and returns the
// binary form.
func (k *Keyring) Seal(plain, ad []byte) []byte {
	key := k.keys[0]
	out := make([]byte, 0, fingerprintSize+key.aead.Overhead()+len(plain))
	return key.aead.Seal(append(out, key.fingerprint...), nil, plain, ad)
}

// Open decrypts the binary form that Seal made with ad.
func (k *Keyring) Open(sealed, ad []byte) ([]byte, error) {
	if len(sealed) < fingerprintSize {
		return nil, ErrOpen
	}
	for _, key := range k.keys {
		if key.fingerprint == string(sealed[:fingerprintSize]) {
			return open(key.aead, sealed[fingerprintSize:], ad)
		}
	}
	return nil, ErrOpen
}

func open(aead cipher.AEAD, data, ad []byte) ([]byte, error) {
	plain, err := aead.Open(nil, nil, data, ad)
	if err != nil {
		return nil, ErrOpen
	}
	if plain == nil {
		plain = []byte{}
	}
	return plain, nil
}

// Stale reports whether sealed, in the binary form, was not sealed with the
// first key, so that it should be sealed again. An empty value is not
// stale.
func (k *Keyring) Stale(sealed []byte) bool {
	return len(sealed) != 0 && (len(sealed) < fingerprintSize || string(sealed[:fingerprintSize]) != k.keys[0].fingerprint)
}

// SealString encrypts plain, bound to ad, with the first key and returns the
// text form. The empty string seals to the empty string, so that an unset
// secret stays empty.
func (k *Keyring) SealString(plain, ad string) string {
	if plain == "" {
		return ""
	}
	return k.SealStringStrict(plain, ad)
}

// SealStringStrict always requires authenticated text, even for empty plaintext.
func (k *Keyring) SealStringStrict(plain, ad string) string {
	key := k.keys[0]
	return k.scheme + ":" + key.id + ":" + base64.RawURLEncoding.EncodeToString(key.aead.Seal(nil, nil, []byte(plain), []byte(ad)))
}

// OpenString decrypts the text form that SealString made with ad. The empty
// string opens to the empty string.
func (k *Keyring) OpenString(sealed, ad string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	return k.OpenStringStrict(sealed, ad)
}

// OpenStringStrict always requires authenticated text, even for empty plaintext.
func (k *Keyring) OpenStringStrict(sealed, ad string) (string, error) {
	key, data, ok := k.parse(sealed)
	if !ok {
		return "", ErrOpen
	}
	raw, err := base64.RawURLEncoding.DecodeString(data)
	if err != nil {
		return "", ErrOpen
	}
	plain, err := open(key.aead, raw, []byte(ad))
	return string(plain), err
}

// ResealStringStrict authenticates sealed before returning it, even when
// its header names the current key. If the scheme or key is stale, it
// returns a new ciphertext and true. To rotate concurrently, persist the
// result only if the stored ciphertext still equals sealed.
func (k *Keyring) ResealStringStrict(sealed, ad string) (string, bool, error) {
	plain, err := k.OpenStringStrict(sealed, ad)
	if err != nil {
		return "", false, err
	}
	if !k.StaleString(sealed) {
		return sealed, false, nil
	}
	return k.SealStringStrict(plain, ad), true, nil
}

// StaleString reports whether sealed, in the text form, was not sealed with
// the first key, under this keyring's scheme, so that it should be sealed
// again. That includes a value that is not in the text form at all, such as
// a secret stored before sealing was introduced. The empty string is not
// stale.
func (k *Keyring) StaleString(sealed string) bool {
	if sealed == "" {
		return false
	}
	scheme, rest, _ := strings.Cut(sealed, ":")
	id, _, ok := strings.Cut(rest, ":")
	return !ok || scheme != k.scheme || id != k.keys[0].id
}

// parse splits the text form and finds its key.
func (k *Keyring) parse(sealed string) (ringKey, string, bool) {
	scheme, rest, ok := strings.Cut(sealed, ":")
	if !ok || scheme != k.scheme && scheme != Scheme {
		return ringKey{}, "", false
	}
	id, data, ok := strings.Cut(rest, ":")
	if !ok {
		return ringKey{}, "", false
	}
	for _, key := range k.keys {
		if key.id == id {
			return key, data, true
		}
	}
	return ringKey{}, "", false
}
