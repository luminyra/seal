package seal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luminyra/coll"
	"github.com/luminyra/errs"
)

// ErrUnauthenticated indicates missing or invalid credentials. Its
// HTTPStatus method returns 401.
var ErrUnauthenticated error = statusError{errs.Sentinel("seal: unauthenticated", errs.Code.Attr("SEAL_UNAUTHENTICATED")), http.StatusUnauthorized}

// ErrForbidden indicates insufficient scopes on an authenticated request.
// Its Forbidden method tells a transport that does not import seal, such
// as github.com/luminyra/trans/rpc/mw, to answer PermissionDenied rather
// than Unauthenticated. Its HTTPStatus method returns 403.
var ErrForbidden error = forbidden{statusError{errs.Sentinel("seal: forbidden", errs.Code.Attr("SEAL_FORBIDDEN")), http.StatusForbidden}}

// ErrKeysUnavailable indicates that credentials could not be verified
// because their key source failed, for example because the JWKS endpoint, an
// API key or HMAC key store, a nonce cache or an introspection endpoint is
// down. The credentials may well be valid, so a client should retry rather
// than ask for new ones. Verify and the other authenticators wrap it together
// with the cause, and its HTTPStatus method returns 503.
var ErrKeysUnavailable error = statusError{errs.Sentinel("seal: verification keys unavailable", errs.Code.Attr("SEAL_KEYS_UNAVAILABLE")), http.StatusServiceUnavailable}

// statusError gives a sentinel the HTTP status that transports which do not
// import seal, such as trans.Public, read from an HTTPStatus method.
type statusError struct {
	error
	status int
}

func (e statusError) Unwrap() error { return e.error }

// HTTPStatus returns the HTTP status code for the error.
func (e statusError) HTTPStatus() int { return e.status }

type forbidden struct{ statusError }

func (f forbidden) Unwrap() error { return f.statusError }

// Forbidden reports that the caller is known but lacks permission.
func (forbidden) Forbidden() bool { return true }

// KeySource selects a trusted verification key by key ID and algorithm.
type KeySource interface {
	// Key returns an RSA or ECDSA public key pointer, an Ed25519 public key,
	// or a byte slice holding an explicitly configured HS256 secret. It
	// returns an error matching ErrUnauthenticated when it has no such key;
	// any other error means it could not tell, and Verify reports it as
	// ErrKeysUnavailable.
	Key(ctx context.Context, kid, alg string) (any, error)
}

type staticKeys map[string]any

// StaticKeys copies a key-ID mapping. Use the empty ID for tokens without kid.
// Each value must be an *rsa.PublicKey of at least 2048 bits, a P-256
// *ecdsa.PublicKey, an ed25519.PublicKey, or a []byte HS256 secret of at
// least 32 bytes; NewVerifier rejects any other value.
// Treat verification keys as immutable after publication.
func StaticKeys(keys map[string]any) KeySource { return staticKeys(maps.Clone(keys)) }

// check reports a value that can never verify a signature.
func (keys staticKeys) check() error {
	for _, key := range keys {
		var ok bool
		switch k := key.(type) {
		case *rsa.PublicKey:
			ok = k != nil && k.N != nil && k.N.BitLen() >= 2048
		case *ecdsa.PublicKey:
			ok = k != nil && k.Curve == elliptic.P256() && k.X != nil && k.Y != nil
		case ed25519.PublicKey:
			ok = len(k) == ed25519.PublicKeySize
		case []byte:
			ok = len(k) >= sha256.Size
		}
		if !ok {
			return fmt.Errorf("seal: unsupported static verification key of type %T", key)
		}
	}
	return nil
}

// Key looks up a configured verification key by its key ID.
func (keys staticKeys) Key(_ context.Context, kid, _ string) (any, error) {
	key, ok := keys[kid]
	if !ok {
		return nil, ErrUnauthenticated
	}
	return key, nil
}

// VerifierConfig defines the expected identity provider and token policy.
// Its tags let github.com/luminyra/conf and YAML decoders fill it; nest it in
// a service's configuration under env:"AUTH" to read AUTH_ISSUER,
// AUTH_AUDIENCE and so on. Keys and Now are set in code.
type VerifierConfig struct {
	// Issuer must match the iss claim exactly.
	Issuer string `yaml:"issuer" json:"issuer" env:"ISSUER" required:"true" usage:"expected iss claim"`
	// Audience lists accepted recipients. At least one must match.
	Audience []string `yaml:"audience" json:"audience" env:"AUDIENCE" required:"true" usage:"accepted aud values; one must match"`
	// Algorithms defaults to RS256, ES256, and EdDSA. HS256 requires opt-in.
	Algorithms []string `yaml:"algorithms" json:"algorithms" env:"ALGORITHMS" usage:"accepted signing algorithms; empty for RS256, ES256 and EdDSA"`
	// Keys is the trusted source of verification keys. It is not
	// configurable.
	Keys KeySource `yaml:"-" json:"-"`
	// Leeway allows clock skew for exp, nbf, and iat. Zero selects 30 seconds.
	Leeway time.Duration `yaml:"leeway" json:"leeway" env:"LEEWAY" default:"30s" usage:"allowed clock skew"`
	// Now supplies the verification time. Nil uses time.Now. It is not
	// configurable.
	Now func() time.Time `yaml:"-" json:"-"`
	// AllowEmptySubject accepts tokens without a sub claim, or with an
	// empty one. By default they are rejected, so Claims.Subject always
	// identifies the caller.
	AllowEmptySubject bool `yaml:"allow_empty_subject" json:"allow_empty_subject" env:"ALLOW_EMPTY_SUBJECT" usage:"accept tokens without a subject"`
	// Types lists the accepted values of the JOSE typ header, such as
	// AccessTokenType. When it is set, a token without typ or with another
	// value is rejected, so that an ID token or a token of another kind from
	// the same issuer is not taken for an access token (RFC 8725, section
	// 3.11). Values compare case-insensitively, and an "application/" prefix
	// is ignored on either side, so "at+jwt" matches "application/at+jwt".
	// Empty accepts any typ, or none.
	Types []string `yaml:"types" json:"types" env:"TYPES" usage:"accepted typ headers, such as at+jwt; empty accepts any"`
}

// AccessTokenType is the typ header of an RFC 9068 access token. Set it as
// SignerConfig.Type to issue access tokens, and list it in
// VerifierConfig.Types to accept nothing else.
const AccessTokenType = "at+jwt"

// mediaType normalizes a typ value for comparison: lower case, without an
// "application/" prefix (RFC 7515, section 4.1.9).
func mediaType(typ string) string {
	typ = strings.ToLower(typ)
	return strings.TrimPrefix(typ, "application/")
}

// Validate reports each invalid setting named by its key, such as issuer,
// so that conf reports it as a field of its own. It does not check Keys,
// which is set in code; NewVerifier applies the same checks and also
// requires Keys.
func (cfg VerifierConfig) Validate() error {
	var errs []error
	if cfg.Issuer == "" {
		errs = append(errs, fieldError{"issuer", errRequired})
	}
	if len(cfg.Audience) == 0 {
		errs = append(errs, fieldError{"audience", errRequired})
	} else if slices.Contains(cfg.Audience, "") {
		errs = append(errs, fieldError{"audience", errors.New("must not contain an empty value")})
	}
	for _, alg := range cfg.Algorithms {
		switch alg {
		case "RS256", "ES256", "EdDSA", "HS256":
		default:
			errs = append(errs, fieldError{"algorithms", fmt.Errorf("unsupported signing algorithm %q", alg)})
		}
	}
	if cfg.Leeway < 0 {
		errs = append(errs, fieldError{"leeway", errNegative})
	}
	if slices.ContainsFunc(cfg.Types, func(typ string) bool { return mediaType(typ) == "" }) {
		errs = append(errs, fieldError{"types", errors.New("must not contain an empty value")})
	}
	return errors.Join(errs...)
}

// Verifier validates compact signed JWTs. It is safe for concurrent use when
// its key source and clock are safe for concurrent use.
type Verifier struct {
	cfg VerifierConfig
	// outage counts consecutive verifications that failed because the key
	// source did, so an outage is logged at warning level only now and then.
	outage atomic.Int64
}

// outageWarnEvery is how many consecutive key source failures pass between
// warning records.
const outageWarnEvery = 10

// NewVerifier validates cfg and constructs a verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("seal: invalid verifier configuration: %w", err)
	}
	if cfg.Keys == nil {
		return nil, errors.New("seal: verification keys are required")
	}
	if keys, ok := cfg.Keys.(interface{ check() error }); ok {
		if err := keys.check(); err != nil {
			return nil, err
		}
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = []string{"RS256", "ES256", "EdDSA"}
	}
	cfg.Audience = slices.Clone(cfg.Audience)
	cfg.Algorithms = slices.Clone(cfg.Algorithms)
	types := make([]string, len(cfg.Types))
	for i, typ := range cfg.Types {
		types[i] = mediaType(typ)
	}
	cfg.Types = types
	return &Verifier{cfg: cfg}, nil
}

// Verify verifies the compact JWS signature, issuer, audience, subject,
// expiration, and optional not-before and issued-at claims, and the typ
// header when VerifierConfig.Types is set.
//
// An invalid token returns ErrUnauthenticated itself. When the key source
// fails instead, for example because the JWKS endpoint is unavailable, the
// error matches both ErrKeysUnavailable and the cause, and is logged at
// warning level unless ctx is done.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	reject := func(reason string) (*Claims, error) {
		slog.DebugContext(ctx, "JWT verification failed", "reason", reason)
		return nil, ErrUnauthenticated
	}
	if len(token) > maxTokenSize || strings.ContainsAny(token, "\r\n") {
		return reject("invalid compact token")
	}
	input, sig64, ok := strings.CutLast(token, ".")
	header64, payload64, split := strings.Cut(input, ".")
	if !ok || !split || strings.Contains(payload64, ".") {
		return reject("invalid compact token")
	}
	var header struct {
		Alg  string          `json:"alg"`
		KID  string          `json:"kid"`
		Typ  json.RawMessage `json:"typ"`
		Crit json.RawMessage `json:"crit"`
		B64  json.RawMessage `json:"b64"`
	}
	headerJSON, err := base64.RawURLEncoding.Strict().DecodeString(header64)
	if err != nil || jsonv2.Unmarshal(headerJSON, &header) != nil || header.Crit != nil || header.B64 != nil {
		return reject("unsupported protected header")
	}
	if !slices.Contains(v.cfg.Algorithms, header.Alg) {
		return reject("disallowed signing algorithm")
	}
	if len(v.cfg.Types) > 0 {
		var typ string
		if header.Typ == nil || jsonv2.Unmarshal(header.Typ, &typ) != nil || !slices.Contains(v.cfg.Types, mediaType(typ)) {
			return reject("unexpected token type")
		}
	}
	key, err := v.cfg.Keys.Key(ctx, header.KID, header.Alg)
	if err != nil && !errors.Is(err, ErrUnauthenticated) {
		v.keysUnavailable(ctx, err)
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
	}
	if v.outage.Load() != 0 {
		if n := v.outage.Swap(0); n != 0 {
			slog.InfoContext(ctx, "JWT verification keys available again", "failures", n)
		}
	}
	if err != nil {
		return reject("unknown verification key")
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(sig64)
	if err != nil || !validSignature(key, header.Alg, []byte(input), signature) {
		return reject("invalid signature")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(payload64)
	if err != nil {
		return reject("invalid payload encoding")
	}
	claims, err := v.claims(payload)
	if err != nil {
		return reject(err.Error())
	}
	return claims, nil
}

// keysUnavailable logs a key source failure: at warning level for the first
// of an outage and every outageWarnEvery-th after it, at debug level
// otherwise and when ctx is done, which says nothing about the source.
func (v *Verifier) keysUnavailable(ctx context.Context, err error) {
	if ctx.Err() != nil {
		slog.DebugContext(ctx, "JWT verification keys unavailable", "error", err)
		return
	}
	n := v.outage.Add(1)
	level := slog.LevelDebug
	if n%outageWarnEvery == 1 {
		level = slog.LevelWarn
	}
	slog.Log(ctx, level, "JWT verification keys unavailable", "failures", n, "error", err)
}

func validSignature(key any, alg string, input, sig []byte) bool {
	hash := sha256.Sum256(input)
	switch alg {
	case "RS256":
		k, ok := key.(*rsa.PublicKey)
		return ok && k != nil && k.N != nil && k.N.BitLen() >= 2048 && rsa.VerifyPKCS1v15(k, crypto.SHA256, hash[:], sig) == nil
	case "ES256":
		k, ok := key.(*ecdsa.PublicKey)
		return ok && k != nil && k.Curve == elliptic.P256() && k.X != nil && k.Y != nil && len(sig) == 64 &&
			ecdsa.Verify(k, hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	case "EdDSA":
		k, ok := key.(ed25519.PublicKey)
		return ok && len(k) == ed25519.PublicKeySize && ed25519.Verify(k, input, sig)
	case "HS256":
		k, ok := key.([]byte)
		if !ok || len(k) < sha256.Size {
			return false
		}
		mac := hmac.New(sha256.New, k)
		mac.Write(input)
		return hmac.Equal(mac.Sum(nil), sig)
	default:
		return false
	}
}

// Authenticate verifies a Bearer authorization field and returns a context
// carrying the verified claims. It can be passed directly to mw.Authenticate.
func (v *Verifier) Authenticate(ctx context.Context, authorization string) (context.Context, error) {
	token, ok := bearerToken(authorization)
	if !ok {
		return ctx, ErrUnauthenticated
	}
	claims, err := v.Verify(ctx, token)
	if err != nil {
		return ctx, err
	}
	return withIdentity(ctx, claims, token), nil
}

// AuthenticateRequest authenticates the single Authorization header of r
// with Authenticate. More than one Authorization header is rejected.
func (v *Verifier) AuthenticateRequest(r *http.Request) (context.Context, error) {
	return authenticateBearer(r, v.Authenticate)
}

// HTTP requires a valid Bearer token and passes its claims to next. It
// responds 401 with a Bearer challenge when the token is missing or invalid,
// and 503 when the token cannot be verified because of ErrKeysUnavailable.
func (v *Verifier) HTTP(next http.Handler) http.Handler {
	return Authenticated(v, "Bearer", next)
}

// authenticateBearer passes the single Authorization header of r to
// authenticate.
func authenticateBearer(r *http.Request, authenticate func(context.Context, string) (context.Context, error)) (context.Context, error) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return r.Context(), ErrUnauthenticated
	}
	return authenticate(r.Context(), headers[0])
}

type claimsKey struct{}

type identity struct {
	claims *Claims
	token  string
}

// WithClaims attaches c to ctx without attaching a bearer token.
func WithClaims(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, claimsKey{}, &identity{claims: c})
}

// FromContext returns the verified claims, when present.
func FromContext(ctx context.Context) (*Claims, bool) {
	id, _ := ctx.Value(claimsKey{}).(*identity)
	if id == nil {
		return nil, false
	}
	return id.claims, id.claims != nil
}

// RequireScopes checks that the authenticated identity has every requested
// scope. Without verified claims in ctx it returns an error matching
// ErrUnauthenticated; with claims that lack a scope, one matching
// ErrForbidden.
func RequireScopes(ctx context.Context, scopes ...string) error {
	c, ok := FromContext(ctx)
	if !ok {
		return fmt.Errorf("%w: missing claims", ErrUnauthenticated)
	}
	if len(coll.Difference(scopes, c.Scopes)) != 0 {
		return fmt.Errorf("%w: insufficient scope", ErrForbidden)
	}
	return nil
}
