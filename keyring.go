package seal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"hash"
	"maps"
	"math/big"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SigningKey is a private key that a KeyRing signs with.
type SigningKey struct {
	// ID is the kid header. Empty selects the RFC 7638 JWK thumbprint of the
	// public key. HS256 keys need an explicit ID.
	ID string
	// Algorithm is RS256, ES256, EdDSA or HS256.
	Algorithm string
	// Signer holds the private key for RS256, ES256 and EdDSA. It may be
	// backed by a KMS or HSM and must be safe for concurrent signing.
	Signer crypto.Signer
	// Secret is the HS256 key, at least 32 bytes.
	Secret []byte
}

// GenerateKey creates a new key for alg: RSA 3072-bit for RS256, P-256 for
// ES256, Ed25519 for EdDSA, or 32 random bytes for HS256. Asymmetric keys get
// their thumbprint as ID, HS256 keys a random 16-byte base64url ID.
func GenerateKey(alg string) (SigningKey, error) {
	key := SigningKey{Algorithm: alg}
	var err error
	switch alg {
	case "RS256":
		key.Signer, err = rsa.GenerateKey(rand.Reader, 3072)
	case "ES256":
		key.Signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "EdDSA":
		_, key.Signer, err = ed25519.GenerateKey(rand.Reader)
	case "HS256":
		key.Secret = make([]byte, sha256.Size)
		rand.Read(key.Secret)
		key.ID = randomID()
		return key, nil
	default:
		return SigningKey{}, fmt.Errorf("seal: unsupported signing algorithm %q", alg)
	}
	if err != nil {
		return SigningKey{}, fmt.Errorf("seal: generate key: %w", err)
	}
	public, err := publicJWK(alg, key.Signer.Public())
	if err != nil {
		return SigningKey{}, err
	}
	key.ID = public.thumbprint()
	return key, nil
}

func randomID() string {
	var id [16]byte
	rand.Read(id[:])
	var encoded [22]byte
	base64.RawURLEncoding.Encode(encoded[:], id[:])
	return string(encoded[:])
}

type signingKey struct {
	SigningKey
	public       any
	jwk          jwk
	macs         *sync.Pool
	sigLen       int
	headerPrefix []byte
}

func prepareSigningKey(key SigningKey) (signingKey, error) {
	k := signingKey{SigningKey: key}
	if k.Algorithm == "HS256" {
		if k.Signer != nil || len(k.Secret) < sha256.Size {
			return signingKey{}, errors.New("seal: HS256 requires a secret of at least 32 bytes and no Signer")
		}
		k.Secret = slices.Clone(k.Secret)
		k.public = k.Secret
		k.sigLen = sha256.Size
		secret := k.Secret
		k.macs = &sync.Pool{New: func() any { return hmac.New(sha256.New, secret) }}
	} else {
		if len(k.Secret) != 0 || nilSigner(k.Signer) {
			return signingKey{}, errors.New("seal: asymmetric keys require a Signer and an empty Secret")
		}
		if ed, ok := k.Signer.(ed25519.PrivateKey); ok && len(ed) != ed25519.PrivateKeySize {
			return signingKey{}, errors.New("seal: invalid Ed25519 private key")
		}
		j, err := publicJWK(k.Algorithm, k.Signer.Public())
		if err != nil {
			return signingKey{}, err
		}
		if k.ID == "" {
			k.ID = j.thumbprint()
		}
		j.KID = k.ID
		k.jwk = j
		// Decode our own JWK to isolate the snapshot from the signer's key
		// and use the same representation as remote verifiers.
		k.public = j.verificationKey().value
		if rsaKey, ok := k.public.(*rsa.PublicKey); ok {
			k.sigLen = rsaKey.Size()
		} else {
			k.sigLen = 64 // ES256 and EdDSA
		}
	}
	if !validKeyID(k.ID) {
		return signingKey{}, errors.New("seal: invalid signing key ID")
	}
	header, _ := jsonv2.Marshal(struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}{k.Algorithm, k.ID}, jsonv2.Deterministic(true))
	k.headerPrefix = append(header[:len(header)-1], `,"typ":`...)
	return k, nil
}

func (k signingKey) probe() error {
	input := []byte("seal: signing key probe")
	sig, err := sign(k, input)
	if err != nil {
		return fmt.Errorf("seal: signing key probe: %w", err)
	}
	if !validSignature(k.public, k.Algorithm, input, sig) {
		return errors.New("seal: signing key probe failed verification")
	}
	return nil
}

func nilSigner(s crypto.Signer) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

func validKeyID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func sign(key signingKey, input []byte) ([]byte, error) {
	switch key.Algorithm {
	case "RS256":
		return crypto.SignMessage(key.Signer, rand.Reader, input, crypto.SHA256)
	case "ES256":
		der, err := crypto.SignMessage(key.Signer, rand.Reader, input, crypto.SHA256)
		if err != nil {
			return nil, err
		}
		var scalars struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(der, &scalars)
		order := elliptic.P256().Params().N
		if err != nil || len(rest) != 0 || scalars.R.Sign() <= 0 || scalars.S.Sign() <= 0 ||
			scalars.R.Cmp(order) >= 0 || scalars.S.Cmp(order) >= 0 {
			return nil, errors.New("seal: invalid ES256 signature")
		}
		// Unmarshal allows optional trailing elements inside a SEQUENCE.
		canonical, _ := asn1.Marshal(scalars)
		if !slices.Equal(canonical, der) {
			return nil, errors.New("seal: invalid ES256 signature")
		}
		sig := make([]byte, 64)
		scalars.R.FillBytes(sig[:32])
		scalars.S.FillBytes(sig[32:])
		return sig, nil
	case "EdDSA":
		return key.Signer.Sign(rand.Reader, input, crypto.Hash(0))
	case "HS256":
		if key.macs == nil {
			mac := hmac.New(sha256.New, key.Secret)
			mac.Write(input)
			return mac.Sum(nil), nil
		}
		mac := key.macs.Get().(hash.Hash)
		mac.Write(input)
		sig := mac.Sum(nil)
		mac.Reset()
		key.macs.Put(mac)
		return sig, nil
	default:
		return nil, fmt.Errorf("seal: unsupported signing algorithm %q", key.Algorithm)
	}
}

// KeyRing holds the signing key and the keys still published for
// verification. It is safe for concurrent use and implements KeySource.
// Construct it with NewKeyRing: a zero KeyRing has no keys, serves an empty
// JWK Set and rejects Add, Activate and Remove.
type KeyRing struct {
	mu       sync.Mutex
	snapshot atomic.Pointer[keyRingSnapshot]
}

type keyRingSnapshot struct {
	active *signingKey
	keys   map[string]*signingKey
	jwks   []byte
	etag   string
	length string
}

var (
	errZeroKeyRing = errors.New("seal: KeyRing must be created with NewKeyRing")
	emptyKeyRing   = newSnapshot(nil, nil)
)

// load returns the current snapshot, or an empty one for a zero KeyRing.
func (r *KeyRing) load() *keyRingSnapshot {
	if s := r.snapshot.Load(); s != nil {
		return s
	}
	return emptyKeyRing
}

// initialized returns the current snapshot, or an error for a zero KeyRing.
func (r *KeyRing) initialized() (*keyRingSnapshot, error) {
	if s := r.snapshot.Load(); s != nil {
		return s, nil
	}
	return nil, errZeroKeyRing
}

func (r *KeyRing) publish(active *signingKey, keys map[string]*signingKey) {
	r.snapshot.Store(newSnapshot(active, keys))
}

func newSnapshot(active *signingKey, keys map[string]*signingKey) *keyRingSnapshot {
	published := make([]jwk, 0, len(keys))
	for _, kid := range slices.Sorted(maps.Keys(keys)) {
		if j := keys[kid].jwk; j.KTY != "" {
			published = append(published, j)
		}
	}
	data, _ := jsonv2.Marshal(struct {
		Keys []jwk `json:"keys"`
	}{published})
	hash := sha256.Sum256(data)
	tag := `"` + base64.RawURLEncoding.EncodeToString(hash[:16]) + `"`
	return &keyRingSnapshot{active: active, keys: keys, jwks: data, etag: tag, length: strconv.Itoa(len(data))}
}

// NewKeyRing creates a ring with active as its initial signing key.
func NewKeyRing(active SigningKey) (*KeyRing, error) {
	key, err := prepareSigningKey(active)
	if err != nil {
		return nil, err
	}
	if err := key.probe(); err != nil {
		return nil, err
	}
	r := new(KeyRing)
	r.publish(&key, map[string]*signingKey{key.ID: &key})
	return r, nil
}

// Add publishes a key for verification without signing with it yet.
func (r *KeyRing) Add(key SigningKey) error {
	checked, err := prepareSigningKey(key)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.initialized()
	if err != nil {
		return err
	}
	if _, exists := s.keys[checked.ID]; exists {
		return fmt.Errorf("seal: signing key %q already exists", checked.ID)
	}
	if err := checked.probe(); err != nil {
		return err
	}
	keys := maps.Clone(s.keys)
	keys[checked.ID] = &checked
	r.publish(s.active, keys)
	return nil
}

// Activate makes a published key the signing key. The previous signing key
// stays published until Remove.
func (r *KeyRing) Activate(kid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.initialized()
	if err != nil {
		return err
	}
	key, ok := s.keys[kid]
	if !ok {
		return fmt.Errorf("seal: unknown signing key %q", kid)
	}
	r.publish(key, s.keys)
	return nil
}

// Remove stops publishing a key. The signing key cannot be removed.
func (r *KeyRing) Remove(kid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.initialized()
	if err != nil {
		return err
	}
	if kid == s.active.ID {
		return errors.New("seal: cannot remove the active signing key")
	}
	if _, ok := s.keys[kid]; !ok {
		return fmt.Errorf("seal: unknown signing key %q", kid)
	}
	keys := maps.Clone(s.keys)
	delete(keys, kid)
	r.publish(s.active, keys)
	return nil
}

// Active returns the kid of the signing key.
// A zero KeyRing returns "".
func (r *KeyRing) Active() string {
	if active := r.load().active; active != nil {
		return active.ID
	}
	return ""
}

// Key implements KeySource for the ring's keys, HS256 included.
func (r *KeyRing) Key(_ context.Context, kid, alg string) (any, error) {
	k, ok := r.load().keys[kid]
	if !ok || k.Algorithm != alg {
		return nil, ErrUnauthenticated
	}
	switch key := k.public.(type) {
	case *rsa.PublicKey:
		return &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}, nil
	case *ecdsa.PublicKey:
		point, err := publicPoint(key)
		if err != nil {
			return nil, err
		}
		return ecdsa.ParseUncompressedPublicKey(key.Curve, point)
	case ed25519.PublicKey:
		return slices.Clone(key), nil
	default: // HS256
		return slices.Clone(key.([]byte)), nil
	}
}

// JWKS returns the published public keys as a JWK Set document.
func (r *KeyRing) JWKS() []byte { return slices.Clone(r.load().jwks) }

// Handler serves JWKS() with caching headers. maxAge <= 0 selects 5 minutes.
func (r *KeyRing) Handler(maxAge time.Duration) http.Handler {
	if maxAge <= 0 {
		maxAge = 5 * time.Minute
	}
	cache := "public, max-age=" + strconv.FormatInt(int64(maxAge/time.Second), 10)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		s := r.load()
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Header().Set("Cache-Control", cache)
		w.Header().Set("ETag", s.etag)
		if noneMatch(req.Header.Values("If-None-Match"), s.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Length", s.length)
		if req.Method == http.MethodGet {
			w.Write(s.jwks)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	})
}

// noneMatch reports whether an If-None-Match field matches etag, using the
// weak comparison of RFC 9110 section 13.1.2: "*" or any listed tag whose
// opaque value equals etag's, with or without the W/ prefix.
func noneMatch(fields []string, etag string) bool {
	for _, field := range fields {
		for tag := range strings.SplitSeq(field, ",") {
			tag = strings.TrimSpace(tag)
			if tag == "*" || strings.TrimPrefix(tag, "W/") == etag {
				return true
			}
		}
	}
	return false
}
