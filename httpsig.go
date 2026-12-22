package seal

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luminyra/seal/internal/origin"
)

// HMACScheme is the authorization scheme of HMAC-signed requests.
const HMACScheme = "SEAL-HMAC-SHA256"

// HMACKey is a shared secret for request signing and the identity it
// grants. Unlike API keys, the secret itself must be stored, because the
// verifier recomputes signatures with it.
type HMACKey struct {
	// ID names the key in signed requests. It may hold ASCII letters,
	// digits, '.', '-' and '_'.
	ID string
	// Secret is the HMAC-SHA256 key, at least 32 bytes.
	Secret []byte
	// Subject identifies the caller. It must not be empty.
	Subject string
	// Tenant is the tenant the caller acts in, or empty.
	Tenant string
	// Scopes lists the permissions of the key.
	Scopes []string
	// ExpiresAt ends the validity of the key. Zero means it does not expire.
	ExpiresAt time.Time
}

// HMACKeyStore finds request-signing keys by key ID.
type HMACKeyStore interface {
	// HMACKey returns the key with the given ID. It returns an error
	// matching ErrUnauthenticated when there is none; any other error means
	// it could not tell, and the verifier reports it as ErrKeysUnavailable.
	HMACKey(ctx context.Context, id string) (*HMACKey, error)
}

type staticHMACKeys map[string]*HMACKey

// StaticHMACKeys returns an in-memory HMACKeyStore holding copies of keys.
// A later key replaces an earlier one with the same ID. NewHMACVerifier
// rejects a key with an invalid ID, a secret shorter than 32 bytes or an
// empty subject.
func StaticHMACKeys(keys ...HMACKey) HMACKeyStore {
	store := make(staticHMACKeys, len(keys))
	for _, k := range keys {
		k.Secret, k.Scopes = slices.Clone(k.Secret), slices.Clone(k.Scopes)
		store[k.ID] = &k
	}
	return store
}

// HMACKey looks up a key by its ID.
func (s staticHMACKeys) HMACKey(_ context.Context, id string) (*HMACKey, error) {
	if k, ok := s[id]; ok {
		return k, nil
	}
	return nil, ErrUnauthenticated
}

func (s staticHMACKeys) check() error {
	for _, k := range s {
		if err := k.check(); err != nil {
			return err
		}
	}
	return nil
}

func (k *HMACKey) check() error {
	switch {
	case !validLabel(k.ID):
		return fmt.Errorf("seal: invalid HMAC key ID %q", k.ID)
	case len(k.Secret) < sha256.Size:
		return fmt.Errorf("seal: HMAC key %q has a secret shorter than 32 bytes", k.ID)
	case k.Subject == "":
		return fmt.Errorf("seal: HMAC key %q has no subject", k.ID)
	}
	return nil
}

// validLabel reports whether s is a key ID or nonce: 1 to 128 ASCII letters,
// digits, '.', '-' and '_', which need no quoting in the header.
func validLabel(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsFunc(s, func(r rune) bool {
		return !('0' <= r && r <= '9' || 'A' <= r && r <= 'Z' || 'a' <= r && r <= 'z' || r == '.' || r == '-' || r == '_')
	})
}

// signedRequest holds what a signature covers apart from the request itself.
type signedRequest struct {
	keyID, nonce string
	timestamp    int64
	headers      []string // lowercase names, in order
}

// stringToSign builds the canonical form of r that the signature covers;
// see HMACSigner.
func (s *signedRequest) stringToSign(r *http.Request, host string, body []byte) (string, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", errors.New("seal: invalid query string")
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	digest := sha256.Sum256(body)
	var b strings.Builder
	b.Grow(256 + len(r.URL.RawQuery))
	for _, line := range []string{HMACScheme, strconv.FormatInt(s.timestamp, 10), s.keyID, s.nonce,
		strings.ToUpper(r.Method), path, query.Encode(), strings.Join(s.headers, ";")} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	for _, name := range s.headers {
		b.WriteString(name)
		b.WriteByte(':')
		values := []string{host}
		if name != "host" {
			values = r.Header.Values(name)
		}
		for i, value := range values {
			if strings.ContainsAny(value, "\r\n") {
				return "", errors.New("seal: header value with a line break")
			}
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strings.TrimSpace(value))
		}
		b.WriteByte('\n')
	}
	var digestHex [2 * sha256.Size]byte
	hex.Encode(digestHex[:], digest[:])
	b.Write(digestHex[:])
	return b.String(), nil
}

func hmacSignature(secret []byte, message string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, message)
	return mac.Sum(nil)
}

// HMACSigner signs outgoing requests with a shared secret. Use Sign on a
// request, or the signer as the Transport of an http.Client. The fields must
// not change while it is in use.
//
// The Authorization header it sets reads
//
//	SEAL-HMAC-SHA256 Credential=<key ID>, Timestamp=<Unix seconds>,
//	  Nonce=<nonce>, SignedHeaders=<names>, Signature=<hex>
//
// on one line, without Nonce unless Nonce is set. The signature is the
// lowercase hexadecimal HMAC-SHA256, keyed with the secret, of these lines,
// each ended by a line feed except the last:
//
//	SEAL-HMAC-SHA256
//	the timestamp, in decimal Unix seconds
//	the key ID
//	the nonce, or an empty line
//	the method, in upper case
//	the escaped path, as url.URL.EscapedPath returns it, or "/" when empty
//	the query: url.ParseQuery of the raw query, encoded by url.Values.Encode,
//	  which sorts the keys, keeps the values of each key in order and
//	  escapes them with url.QueryEscape; empty without a query
//	the signed header names, lowercase, joined by ";"
//	one line per signed header, in that order: the name, ":", and the
//	  field values, each trimmed of surrounding space, joined by ","; empty
//	  when the header is absent; "host" is the request host
//	the lowercase hexadecimal SHA-256 of the body
type HMACSigner struct {
	// KeyID names the key. It may hold ASCII letters, digits, '.', '-' and
	// '_'.
	KeyID string
	// Secret is the HMAC-SHA256 key, at least 32 bytes.
	Secret []byte
	// Headers lists the headers to sign, case-insensitively. Empty selects
	// host and content-type. It must include every header the verifier
	// requires.
	Headers []string
	// Nonce adds a random nonce to each signature, which a verifier with a
	// NonceCache requires.
	Nonce bool
	// Now supplies the signing time. Nil uses time.Now.
	Now func() time.Time
	// Base performs requests for RoundTrip. Nil uses http.DefaultTransport.
	Base http.RoundTripper
}

// Sign reads the body of r, replaces it with an in-memory copy and sets the
// Authorization header of r to a signature of r.
func (s *HMACSigner) Sign(r *http.Request) error {
	if !validLabel(s.KeyID) {
		return errors.New("seal: invalid HMAC key ID")
	}
	if len(s.Secret) < sha256.Size {
		return errors.New("seal: an HMAC secret of at least 32 bytes is required")
	}
	headers := []string{"host", "content-type"}
	if len(s.Headers) != 0 {
		headers = make([]string, len(s.Headers))
		for i, name := range s.Headers {
			if !validToken(name) {
				return fmt.Errorf("seal: invalid header name %q", name)
			}
			headers[i] = strings.ToLower(name)
		}
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return fmt.Errorf("seal: cannot read the request body: %w", err)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	req := signedRequest{keyID: s.KeyID, timestamp: now().Unix(), headers: headers}
	if s.Nonce {
		req.nonce = rand.Text()
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	message, err := req.stringToSign(r, host, body)
	if err != nil {
		return err
	}
	var h strings.Builder
	h.WriteString(HMACScheme + " Credential=" + req.keyID + ", Timestamp=" + strconv.FormatInt(req.timestamp, 10))
	if req.nonce != "" {
		h.WriteString(", Nonce=" + req.nonce)
	}
	h.WriteString(", SignedHeaders=" + strings.Join(headers, ";") + ", Signature=" + hex.EncodeToString(hmacSignature(s.Secret, message)))
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	r.Header.Set("Authorization", h.String())
	return nil
}

// RoundTrip signs a copy of r and sends it with Base. Like Transport, it
// leaves a request that a redirect sent to another scheme, host or port
// unsigned.
func (s *HMACSigner) RoundTrip(r *http.Request) (*http.Response, error) {
	base := s.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if !origin.Same(r) {
		return base.RoundTrip(r)
	}
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	if err := s.Sign(clone); err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	return base.RoundTrip(clone)
}

// NonceCache remembers the nonces of signed requests so that a captured
// request cannot be replayed. Implement it over a shared store, such as
// Redis SET NX, when several instances verify requests. A store must not
// forget a nonce before expires, so round a coarser lifetime up.
type NonceCache interface {
	// Use records nonce until expires and reports whether it was new: false
	// when it is already recorded and has not expired. An error means it
	// could not tell; the verifier reports it as ErrKeysUnavailable.
	Use(ctx context.Context, nonce string, expires time.Time) (bool, error)
}

type memoryNonces struct {
	size int
	now  func() time.Time
	mu   sync.Mutex
	seen map[string]time.Time
	// queue orders the nonces of seen by expiry, so Use forgets expired
	// ones without scanning the whole cache under the lock.
	queue nonceQueue
}

type nonceExpiry struct {
	nonce   string
	expires time.Time
}

// nonceQueue is a min-heap of nonces by expiry.
type nonceQueue []nonceExpiry

func (q nonceQueue) Len() int           { return len(q) }
func (q nonceQueue) Less(i, j int) bool { return q[i].expires.Before(q[j].expires) }
func (q nonceQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *nonceQueue) Push(x any)        { *q = append(*q, x.(nonceExpiry)) }
func (q *nonceQueue) Pop() any {
	old := *q
	x := old[len(old)-1]
	*q = old[:len(old)-1]
	return x
}

// NewNonceCache returns an in-memory NonceCache holding at most size
// nonces; zero selects 100000. When it is full of unexpired nonces, Use
// reports an error rather than forget one, so requests fail with 503 until
// some expire. Size it for the request rate times twice the clock skew plus
// ten seconds.
func NewNonceCache(size int) NonceCache {
	if size <= 0 {
		size = 100000
	}
	return &memoryNonces{size: size, now: time.Now, seen: make(map[string]time.Time)}
}

func (c *memoryNonces) Use(_ context.Context, nonce string, expires time.Time) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if until, found := c.seen[nonce]; found && now.Before(until) {
		return false, nil
	}
	for len(c.queue) > 0 && !now.Before(c.queue[0].expires) {
		e := heap.Pop(&c.queue).(nonceExpiry)
		// A nonce used again after it expired has a later entry; keep it.
		if until, found := c.seen[e.nonce]; found && until.Equal(e.expires) {
			delete(c.seen, e.nonce)
		}
	}
	if len(c.seen) >= c.size {
		return false, errors.New("seal: nonce cache is full")
	}
	c.seen[nonce] = expires
	heap.Push(&c.queue, nonceExpiry{nonce, expires})
	return true, nil
}

// nonceGrace is how long a nonce is kept beyond the last moment its
// signature is accepted, so that neither the exact end of the window, nor a
// store's rounding, nor the clock of another instance running a little
// behind lets the store forget a nonce too soon.
const nonceGrace = 10 * time.Second

// HMACConfig configures an HMACVerifier. Its tags let
// github.com/luminyra/conf and TOML decoders fill it; nest it in a service's
// configuration under env:"HMAC" to read HMAC_SKEW and so on. Keys, Nonces
// and Now are set in code.
type HMACConfig struct {
	// Headers lists the headers every signature must cover, besides the
	// method, path, query and body. Empty selects host.
	Headers []string `toml:"headers" json:"headers" env:"HEADERS" usage:"headers every signature must cover; empty for host"`
	// Skew is the largest accepted difference between the signature
	// timestamp and the current time. Zero selects five minutes.
	Skew time.Duration `toml:"skew" json:"skew" env:"SKEW" default:"5m" usage:"largest accepted clock difference"`
	// MaxBody is the largest body, in bytes, that is read to check its
	// digest. Zero selects 10 MiB.
	MaxBody int64 `toml:"max_body" json:"max_body" env:"MAX_BODY" default:"10485760" usage:"largest signed body in bytes"`
	// CacheTTL is how long a looked-up key, or the absence of one, is
	// reused. Zero selects one minute; a negative value asks the store
	// every time.
	CacheTTL time.Duration `toml:"cache_ttl" json:"cache_ttl" env:"CACHE_TTL" default:"1m" usage:"how long a key is cached; negative for not at all"`
	// MaxConcurrentLoads bounds simultaneous backend loads. Zero selects 32.
	MaxConcurrentLoads int `toml:"max_concurrent_loads" json:"max_concurrent_loads" env:"MAX_CONCURRENT_LOADS" default:"32" usage:"maximum concurrent backend loads"`
	// CacheSize is the most keys cached. Zero selects 10000.
	CacheSize int `toml:"cache_size" json:"cache_size" env:"CACHE_SIZE" default:"10000" usage:"most keys cached"`
	// Keys holds the shared secrets. It is not configurable.
	Keys HMACKeyStore `toml:"-" json:"-"`
	// Nonces, when set, requires a nonce in every signature and rejects
	// one it has seen within the clock skew window. Nil accepts replays
	// within that window. It is not configurable.
	Nonces NonceCache `toml:"-" json:"-"`
	// Now supplies the current time. Nil uses time.Now. It is not
	// configurable.
	Now func() time.Time `toml:"-" json:"-"`
}

// Validate reports each invalid setting named by its key, such as skew, so
// that conf reports it as a field of its own. It does not check Keys, which
// is set in code; NewHMACVerifier applies the same checks and also requires
// Keys.
func (cfg HMACConfig) Validate() error {
	var errs []error
	for _, name := range cfg.Headers {
		if !validToken(name) {
			errs = append(errs, fieldError{"headers", fmt.Errorf("invalid header name %q", name)})
			break
		}
	}
	if cfg.Skew < 0 {
		errs = append(errs, fieldError{"skew", errNegative})
	}
	if cfg.MaxBody < 0 {
		errs = append(errs, fieldError{"max_body", errNegative})
	}
	if cfg.MaxConcurrentLoads < 0 {
		errs = append(errs, fieldError{"max_concurrent_loads", errNegative})
	}
	if cfg.CacheSize < 0 {
		errs = append(errs, fieldError{"cache_size", errNegative})
	}
	return errors.Join(errs...)
}

// HMACVerifier authenticates requests signed by an HMACSigner. It is safe
// for concurrent use when its key store, nonce cache and clock are.
type HMACVerifier struct {
	headers []string
	skew    time.Duration
	maxBody int64
	ttl     time.Duration
	keys    HMACKeyStore
	nonces  NonceCache
	now     func() time.Time
	cache   *cache[string, *hmacEntry]
}

type hmacEntry struct {
	macs    sync.Pool // of hash.Hash keyed with the secret
	expires time.Time
	id      *identity
}

// NewHMACVerifier validates cfg and constructs a verifier.
func NewHMACVerifier(cfg HMACConfig) (*HMACVerifier, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("seal: invalid HMAC configuration: %w", err)
	}
	if cfg.Keys == nil {
		return nil, errors.New("seal: an HMAC key store is required")
	}
	if keys, ok := cfg.Keys.(interface{ check() error }); ok {
		if err := keys.check(); err != nil {
			return nil, err
		}
	}
	v := &HMACVerifier{headers: []string{"host"}, skew: cfg.Skew, maxBody: cfg.MaxBody, ttl: cfg.CacheTTL,
		keys: cfg.Keys, nonces: cfg.Nonces, now: cfg.Now}
	if len(cfg.Headers) != 0 {
		v.headers = make([]string, len(cfg.Headers))
		for i, name := range cfg.Headers {
			v.headers[i] = strings.ToLower(name)
		}
	}
	if v.skew == 0 {
		v.skew = 5 * time.Minute
	}
	if v.maxBody == 0 {
		v.maxBody = 10 << 20
	}
	if v.ttl == 0 {
		v.ttl = time.Minute
	}
	if cfg.CacheSize == 0 {
		cfg.CacheSize = 10000
	}
	if v.ttl < 0 {
		cfg.CacheSize = 0
	}
	if v.now == nil {
		v.now = time.Now
	}
	v.cache = newCache(cfg.CacheSize, cfg.MaxConcurrentLoads, apiKeyLoadTimeout, v.now, v.lookup)
	v.cache.keep = strings.Clone
	return v, nil
}

func (v *HMACVerifier) lookup(ctx context.Context, id string) (*hmacEntry, time.Duration, error) {
	key, err := v.keys.HMACKey(ctx, id)
	if errors.Is(err, ErrUnauthenticated) {
		return nil, v.ttl, nil
	}
	if err != nil {
		return nil, 0, unavailable(err)
	}
	if key == nil || key.ID != id || key.check() != nil {
		slog.WarnContext(ctx, "HMAC key store returned an unusable key", "key.id", id)
		return nil, v.ttl, nil
	}
	claims := &Claims{
		Subject: key.Subject, Tenant: key.Tenant, ID: key.ID,
		Scopes: slices.Clone(key.Scopes), ExpiresAt: key.ExpiresAt,
	}
	secret := slices.Clone(key.Secret)
	entry := &hmacEntry{expires: key.ExpiresAt, id: &identity{claims: claims}}
	entry.macs.New = func() any { return hmac.New(sha256.New, secret) }
	return entry, v.ttl, nil
}

// AuthenticateRequest verifies the signature in the single Authorization
// header of r and returns a context carrying the claims of its key: Subject,
// Tenant, Scopes and ExpiresAt from the key and ID set to the key ID.
//
// It reads the body of r, up to MaxBody, and replaces it with an in-memory
// copy for the handler. It rejects a signature that lacks a required
// header, has a timestamp outside the clock skew window, or, with a
// NonceCache, has no nonce or a nonce seen before. The timestamp must still
// be within the window once the body has arrived.
func (v *HMACVerifier) AuthenticateRequest(r *http.Request) (context.Context, error) {
	ctx := r.Context()
	reject := func(reason string) (context.Context, error) {
		slog.DebugContext(ctx, "HMAC request verification failed", "reason", reason)
		return ctx, ErrUnauthenticated
	}
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return reject("missing authorization")
	}
	req, signature, ok := parseHMACAuthorization(headers[0])
	if !ok {
		return reject("malformed authorization")
	}
	signedAt := time.Unix(req.timestamp, 0)
	current := func(now time.Time) bool {
		return !signedAt.Before(now.Add(-v.skew)) && !signedAt.After(now.Add(v.skew))
	}
	if !current(v.now()) {
		return reject("timestamp outside the clock skew window")
	}
	for _, name := range v.headers {
		if !slices.Contains(req.headers, name) {
			return reject("required header not signed")
		}
	}
	if v.nonces != nil && req.nonce == "" {
		return reject("missing nonce")
	}
	entry, err := v.cache.get(ctx, req.keyID)
	if err != nil {
		return ctx, err
	}
	if entry == nil {
		return reject("unknown key")
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		body, err = io.ReadAll(io.LimitReader(r.Body, v.maxBody+1))
		if err != nil {
			return reject("unreadable body")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if int64(len(body)) > v.maxBody {
			return reject("body too large")
		}
	}
	// The caller decides how long the body takes, so only now does the time
	// count.
	now := v.now()
	if !current(now) {
		return reject("timestamp outside the clock skew window")
	}
	if !entry.expires.IsZero() && !now.Before(entry.expires) {
		return reject("expired key")
	}
	message, err := req.stringToSign(r, r.Host, body)
	if err != nil {
		return reject(err.Error())
	}
	mac := entry.macs.Get().(hash.Hash)
	mac.Reset()
	_, _ = io.WriteString(mac, message)
	var sum [sha256.Size]byte
	valid := hmac.Equal(mac.Sum(sum[:0]), signature)
	entry.macs.Put(mac)
	if !valid {
		return reject("invalid signature")
	}
	if v.nonces != nil {
		fresh, err := v.nonces.Use(ctx, req.keyID+":"+req.nonce, signedAt.Add(v.skew+nonceGrace))
		if err != nil {
			return ctx, unavailable(err)
		}
		if !fresh {
			return reject("replayed nonce")
		}
		// A request held up on its way to the cache may have arrived after
		// the cache forgot the nonce.
		if !current(v.now()) {
			return reject("timestamp outside the clock skew window")
		}
	}
	return context.WithValue(ctx, claimsKey{}, entry.id), nil
}

// HTTP requires a validly signed request and passes the claims of its key
// to next. It responds 401 with a SEAL-HMAC-SHA256 challenge when the
// signature is missing or invalid, and 503 when the key store or nonce
// cache fails.
func (v *HMACVerifier) HTTP(next http.Handler) http.Handler {
	return Authenticated(v, HMACScheme, next)
}

// hmacParams are the parameters of a SEAL-HMAC-SHA256 authorization field.
var hmacParams = [...]string{"Credential", "Timestamp", "Nonce", "SignedHeaders", "Signature"}

// parseHMACAuthorization reads the parameters of a SEAL-HMAC-SHA256
// authorization field. Each must appear once; Nonce is optional.
func parseHMACAuthorization(field string) (req signedRequest, signature []byte, ok bool) {
	scheme, params, found := strings.Cut(field, " ")
	if !found || !strings.EqualFold(scheme, HMACScheme) {
		return req, nil, false
	}
	var seen [len(hmacParams)]bool
	for param := range strings.SplitSeq(params, ",") {
		name, value, found := strings.Cut(strings.TrimSpace(param), "=")
		if !found {
			return req, nil, false
		}
		i := slices.Index(hmacParams[:], name)
		if i < 0 || seen[i] {
			return req, nil, false
		}
		seen[i] = true
		var err error
		switch name {
		case "Credential":
			req.keyID, ok = value, validLabel(value)
		case "Timestamp":
			req.timestamp, err = strconv.ParseInt(value, 10, 64)
			ok = err == nil && req.timestamp > 0 && req.timestamp < 1<<40
		case "Nonce":
			req.nonce, ok = value, validLabel(value)
		case "SignedHeaders":
			req.headers = strings.Split(value, ";")
			ok = !slices.ContainsFunc(req.headers, func(h string) bool { return !validToken(h) || strings.ToLower(h) != h })
		default:
			signature, err = hex.DecodeString(value)
			ok = err == nil && len(signature) == sha256.Size
		}
		if !ok {
			return req, nil, false
		}
	}
	return req, signature, seen[0] && seen[1] && seen[3] && seen[4]
}
