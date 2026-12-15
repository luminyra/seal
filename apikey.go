package seal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"time"
)

// API key layout: prefix "_" ID "_" secret checksum, where the ID, secret and
// checksum use the base62 alphabet and the checksum is the CRC-32 (IEEE) of
// everything before it.
const (
	apiKeyIDLen       = 12 // 71 bits: unique, not secret
	apiKeySecretLen   = 32 // 190 bits of entropy
	apiKeyChecksumLen = 6  // 62^6 > 2^32
	apiKeyBodyLen     = apiKeyIDLen + 1 + apiKeySecretLen + apiKeyChecksumLen
	apiKeyMaxPrefix   = 16
	base62            = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// APIKey is the stored record of an API key. Only the SHA-256 hash of the
// key is kept, so a leaked store reveals no usable key.
type APIKey struct {
	// ID is the public key identifier embedded in the key, which an
	// APIKeyStore looks the record up by.
	ID string
	// Hash is HashAPIKey of the whole key.
	Hash [sha256.Size]byte
	// Subject identifies the caller. It must not be empty.
	Subject string
	// Tenant is the tenant the caller acts in, or empty.
	Tenant string
	// Scopes lists the permissions of the key.
	Scopes []string
	// ExpiresAt ends the validity of the key. Zero means it does not expire.
	ExpiresAt time.Time
}

// APIKeyStore finds API key records by key ID, for example in a database.
type APIKeyStore interface {
	// APIKey returns the record with the given ID. It returns an error
	// matching ErrUnauthenticated when there is none; any other error means
	// it could not tell, and the verifier reports it as ErrKeysUnavailable.
	APIKey(ctx context.Context, id string) (*APIKey, error)
}

type staticAPIKeys map[string]*APIKey

// StaticAPIKeys returns an in-memory APIKeyStore holding copies of keys.
// A later key replaces an earlier one with the same ID.
func StaticAPIKeys(keys ...APIKey) APIKeyStore {
	store := make(staticAPIKeys, len(keys))
	for _, k := range keys {
		k.Scopes = slices.Clone(k.Scopes)
		store[k.ID] = &k
	}
	return store
}

// APIKey looks up a key record by its ID.
func (s staticAPIKeys) APIKey(_ context.Context, id string) (*APIKey, error) {
	if k, ok := s[id]; ok {
		return k, nil
	}
	return nil, ErrUnauthenticated
}

// GenerateAPIKey returns a new random API key and its record, with ID and
// Hash set. Show the key to its owner once and store only the record, after
// setting its Subject, Scopes and so on.
//
// The key reads prefix_ID_SECRETCHECK, such as
// ordk_3fQ9xKp2LmZa_<32 characters><6 characters>: a 12-character ID, a
// 32-character secret with 190 bits of entropy and a 6-character CRC-32
// checksum, all base62. The prefix, 1 to 16 lowercase ASCII letters and
// digits starting with a letter, makes keys recognizable to secret scanners,
// and the checksum lets a verifier reject a mistyped or made-up key without a
// store lookup.
func GenerateAPIKey(prefix string) (string, APIKey, error) {
	if err := checkAPIKeyPrefix(prefix); err != nil {
		return "", APIKey{}, err
	}
	var b strings.Builder
	b.Grow(len(prefix) + 1 + apiKeyBodyLen)
	b.WriteString(prefix)
	b.WriteByte('_')
	id := randomBase62(apiKeyIDLen)
	b.WriteString(id)
	b.WriteByte('_')
	b.WriteString(randomBase62(apiKeySecretLen))
	var sum [apiKeyChecksumLen]byte
	b.Write(apiKeyChecksum(b.String(), &sum))
	key := b.String()
	return key, APIKey{ID: id, Hash: HashAPIKey(key)}, nil
}

// HashAPIKey returns the SHA-256 hash of key, as APIKey.Hash stores it.
// A key of 190 random bits needs no salt or slow hash.
func HashAPIKey(key string) [sha256.Size]byte { return hashSecret(key) }

// hashSecret returns the SHA-256 hash of a random secret, an API key or an
// opaque token.
func hashSecret(s string) [sha256.Size]byte {
	// Copying a secret of usual length to the stack avoids allocating.
	var buf [128]byte
	if len(s) <= len(buf) {
		return sha256.Sum256(append(buf[:0], s...))
	}
	return sha256.Sum256([]byte(s))
}

func checkAPIKeyPrefix(prefix string) error {
	if prefix == "" || len(prefix) > apiKeyMaxPrefix || prefix[0] < 'a' || prefix[0] > 'z' ||
		strings.ContainsFunc(prefix, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		return errors.New("seal: an API key prefix must be 1 to 16 lowercase letters and digits, starting with a letter")
	}
	return nil
}

func randomBase62(n int) string {
	out := make([]byte, 0, n)
	var buf [64]byte
	for len(out) < n {
		_, _ = rand.Read(buf[:])
		for _, b := range buf {
			// 248 is the largest multiple of 62 below 256, so every
			// character is equally likely.
			if b < 248 && len(out) < n {
				out = append(out, base62[b%62])
			}
		}
	}
	return string(out)
}

var crcTable = crc32.MakeTable(crc32.IEEE)

// apiKeyChecksum writes the base62 checksum of s to sum and returns it. It
// computes the CRC over the string directly so that it does not allocate.
func apiKeyChecksum(s string, sum *[apiKeyChecksumLen]byte) []byte {
	crc := ^uint32(0)
	for i := range len(s) {
		crc = crcTable[byte(crc)^s[i]] ^ crc>>8
	}
	crc = ^crc
	for i := apiKeyChecksumLen - 1; i >= 0; i-- {
		sum[i] = base62[crc%62]
		crc /= 62
	}
	return sum[:]
}

// apiKeyID returns the ID of a well-formed key with the given prefix.
func apiKeyID(key, prefix string) (id [apiKeyIDLen]byte, ok bool) {
	body, found := strings.CutPrefix(key, prefix)
	if !found || len(body) != 1+apiKeyBodyLen || body[0] != '_' || body[1+apiKeyIDLen] != '_' {
		return id, false
	}
	body = body[1:]
	for i := range len(body) {
		if c := body[i]; i != apiKeyIDLen && !('0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z') {
			return id, false
		}
	}
	var sum [apiKeyChecksumLen]byte
	split := len(key) - apiKeyChecksumLen
	if string(apiKeyChecksum(key[:split], &sum)) != key[split:] {
		return id, false
	}
	copy(id[:], body)
	return id, true
}

// APIKeyConfig configures an APIKeyVerifier. Its tags let
// github.com/luminyra/conf and YAML decoders fill it; nest it in a service's
// configuration under env:"API_KEYS" to read API_KEYS_PREFIX and so on.
// Store and Now are set in code.
type APIKeyConfig struct {
	// Prefix is the prefix of accepted keys, as given to GenerateAPIKey.
	Prefix string `yaml:"prefix" json:"prefix" env:"PREFIX" required:"true" usage:"prefix of accepted API keys"`
	// Header is the request header that carries the key. Empty selects
	// X-API-Key.
	Header string `yaml:"header" json:"header" env:"HEADER" default:"X-API-Key" usage:"request header carrying the API key"`
	// Query names a query parameter that may carry the key instead. Empty
	// disables it. Query strings end up in access logs, so prefer headers.
	Query string `yaml:"query" json:"query" env:"QUERY" usage:"query parameter carrying the API key; empty for none"`
	// Bearer also accepts the key as a Bearer token in the Authorization
	// header.
	Bearer bool `yaml:"bearer" json:"bearer" env:"BEARER" usage:"also accept the API key as a Bearer token"`
	// CacheTTL is how long a looked-up record, or the absence of one, is
	// reused, which is also how long a revoked key keeps working. Zero
	// selects one minute; a negative value asks the store every time.
	CacheTTL time.Duration `yaml:"cache_ttl" json:"cache_ttl" env:"CACHE_TTL" default:"1m" usage:"how long a key record is cached; negative for not at all"`
	// MaxConcurrentLoads bounds simultaneous backend loads. Zero selects 32.
	MaxConcurrentLoads int `yaml:"max_concurrent_loads" json:"max_concurrent_loads" env:"MAX_CONCURRENT_LOADS" default:"32" usage:"maximum concurrent backend loads"`
	// CacheSize is the most records cached. Zero selects 10000.
	CacheSize int `yaml:"cache_size" json:"cache_size" env:"CACHE_SIZE" default:"10000" usage:"most key records cached"`
	// Store holds the key records. It is not configurable.
	Store APIKeyStore `yaml:"-" json:"-"`
	// Now supplies the current time. Nil uses time.Now. It is not
	// configurable.
	Now func() time.Time `yaml:"-" json:"-"`
}

// Validate reports each invalid setting named by its key, such as prefix, so
// that conf reports it as a field of its own. It does not check Store, which
// is set in code; NewAPIKeyVerifier applies the same checks and also
// requires Store.
func (cfg APIKeyConfig) Validate() error {
	var errs []error
	if err := checkAPIKeyPrefix(cfg.Prefix); err != nil {
		errs = append(errs, fieldError{"prefix", errors.New(strings.TrimPrefix(err.Error(), "seal: "))})
	}
	if cfg.Header != "" && !validToken(cfg.Header) {
		errs = append(errs, fieldError{"header", errors.New("must be a valid header name")})
	}
	if cfg.MaxConcurrentLoads < 0 {
		errs = append(errs, fieldError{"max_concurrent_loads", errNegative})
	}
	if cfg.CacheSize < 0 {
		errs = append(errs, fieldError{"cache_size", errNegative})
	}
	return errors.Join(errs...)
}

// validToken reports whether s is a non-empty HTTP token, as header names
// are.
func validToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return r > '~' || r <= ' ' || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, r)
	})
}

// APIKeyVerifier authenticates requests by API key. It is safe for
// concurrent use when its store and clock are.
type APIKeyVerifier struct {
	prefix string
	header string // canonical header name
	query  string
	bearer bool
	store  APIKeyStore
	now    func() time.Time
	ttl    time.Duration
	cache  *cache[[apiKeyIDLen]byte, *apiKeyEntry]
}

// apiKeyEntry is a cached record: its hash, expiry and the identity it
// grants, built once so the hot path does not allocate it.
type apiKeyEntry struct {
	hash    [sha256.Size]byte
	expires time.Time
	id      *identity
}

// apiKeyLoadTimeout bounds one store lookup.
const apiKeyLoadTimeout = 10 * time.Second

// NewAPIKeyVerifier validates cfg and constructs a verifier.
func NewAPIKeyVerifier(cfg APIKeyConfig) (*APIKeyVerifier, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("seal: invalid API key configuration: %w", err)
	}
	if cfg.Store == nil {
		return nil, errors.New("seal: an API key store is required")
	}
	if cfg.Header == "" {
		cfg.Header = "X-API-Key"
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = time.Minute
	}
	if cfg.CacheSize == 0 {
		cfg.CacheSize = 10000
	}
	if cfg.CacheTTL < 0 {
		cfg.CacheSize = 0
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	v := &APIKeyVerifier{
		prefix: cfg.Prefix, header: textproto.CanonicalMIMEHeaderKey(cfg.Header),
		query: cfg.Query, bearer: cfg.Bearer, store: cfg.Store, now: cfg.Now, ttl: cfg.CacheTTL,
	}
	v.cache = newCache(cfg.CacheSize, cfg.MaxConcurrentLoads, apiKeyLoadTimeout, cfg.Now, v.lookup)
	return v, nil
}

// lookup asks the store for the record of id. An unknown ID gives a nil
// entry, which is cached like a record.
func (v *APIKeyVerifier) lookup(ctx context.Context, id [apiKeyIDLen]byte) (*apiKeyEntry, time.Duration, error) {
	record, err := v.store.APIKey(ctx, string(id[:]))
	if errors.Is(err, ErrUnauthenticated) {
		return nil, v.ttl, nil
	}
	if err != nil {
		return nil, 0, unavailable(err)
	}
	if record == nil || record.ID != string(id[:]) || record.Subject == "" {
		slog.WarnContext(ctx, "API key store returned an unusable record", "key.id", string(id[:]))
		return nil, v.ttl, nil
	}
	claims := &Claims{
		Subject: record.Subject, Tenant: record.Tenant, ID: record.ID,
		Scopes: slices.Clone(record.Scopes), ExpiresAt: record.ExpiresAt,
	}
	return &apiKeyEntry{hash: record.Hash, expires: record.ExpiresAt, id: &identity{claims: claims}}, v.ttl, nil
}

// Verify checks key and returns the claims of its record: Subject, Tenant,
// Scopes and ExpiresAt from the record and ID set to the key ID. A key with
// another prefix, a wrong checksum, an unknown ID, a different hash or a
// past expiry gives ErrUnauthenticated; a store failure gives an error
// matching ErrKeysUnavailable and the cause.
//
// Records are cached for CacheTTL, and claims of a cached record are shared
// between requests, so treat them as read-only.
func (v *APIKeyVerifier) Verify(ctx context.Context, key string) (*Claims, error) {
	entry, err := v.entry(ctx, key)
	if err != nil {
		return nil, err
	}
	return entry.id.claims, nil
}

func (v *APIKeyVerifier) entry(ctx context.Context, key string) (*apiKeyEntry, error) {
	id, ok := apiKeyID(key, v.prefix)
	if !ok {
		slog.DebugContext(ctx, "API key verification failed", "reason", "malformed key")
		return nil, ErrUnauthenticated
	}
	entry, err := v.cache.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		slog.DebugContext(ctx, "API key verification failed", "reason", "unknown key")
		return nil, ErrUnauthenticated
	}
	hash := HashAPIKey(key)
	if subtle.ConstantTimeCompare(hash[:], entry.hash[:]) != 1 {
		slog.DebugContext(ctx, "API key verification failed", "reason", "wrong secret")
		return nil, ErrUnauthenticated
	}
	if !entry.expires.IsZero() && !v.now().Before(entry.expires) {
		slog.DebugContext(ctx, "API key verification failed", "reason", "expired key")
		return nil, ErrUnauthenticated
	}
	return entry, nil
}

// Authenticate verifies an API key sent as a Bearer authorization field and
// returns a context carrying its claims. It can be passed directly to
// mw.Authenticate. Forward does not pass an API key on.
func (v *APIKeyVerifier) Authenticate(ctx context.Context, authorization string) (context.Context, error) {
	key, ok := bearerToken(authorization)
	if !ok {
		return ctx, ErrUnauthenticated
	}
	entry, err := v.entry(ctx, key)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, claimsKey{}, entry.id), nil
}

// AuthenticateRequest verifies the API key of r, taken from the configured
// header, query parameter or, when Bearer is set, a Bearer Authorization
// header whose token has the configured prefix. A request that carries no
// key, or more than one, is rejected.
func (v *APIKeyVerifier) AuthenticateRequest(r *http.Request) (context.Context, error) {
	ctx := r.Context()
	key, ok := v.extract(r)
	if !ok {
		return ctx, ErrUnauthenticated
	}
	entry, err := v.entry(ctx, key)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, claimsKey{}, entry.id), nil
}

// extract returns the only API key that r carries.
func (v *APIKeyVerifier) extract(r *http.Request) (string, bool) {
	var key string
	found := 0
	for _, value := range r.Header[v.header] {
		key, found = value, found+1
	}
	if v.bearer {
		// Other credentials, such as a JWT for another authenticator, are
		// not API keys and are left alone.
		for _, value := range r.Header["Authorization"] {
			if token, ok := bearerToken(value); ok && strings.HasPrefix(token, v.prefix) && strings.HasPrefix(token[len(v.prefix):], "_") {
				key, found = token, found+1
			}
		}
	}
	if v.query != "" && r.URL != nil {
		for rest := r.URL.RawQuery; rest != ""; {
			var pair string
			pair, rest, _ = strings.Cut(rest, "&")
			name, value, _ := strings.Cut(pair, "=")
			if name != v.query {
				continue
			}
			value, err := url.QueryUnescape(value)
			if err != nil {
				return "", false
			}
			key, found = value, found+1
		}
	}
	return key, found == 1
}

// HTTP requires a valid API key and passes its claims to next. It responds
// 401 when the key is missing or invalid, with a Bearer challenge if Bearer
// is set, and 503 when the store fails.
func (v *APIKeyVerifier) HTTP(next http.Handler) http.Handler {
	challenge := ""
	if v.bearer {
		challenge = "Bearer"
	}
	return Authenticated(v, challenge, next)
}

// bearerToken returns the token of a Bearer authorization field.
func bearerToken(authorization string) (string, bool) {
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return strings.TrimLeft(token, " "), true
}
