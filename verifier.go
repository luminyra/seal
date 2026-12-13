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
	"time"

	"github.com/luminyra/coll"
	"github.com/luminyra/errs"
)

// ErrUnauthenticated indicates missing or invalid credentials.
var ErrUnauthenticated = errors.New("seal: unauthenticated")

// ErrForbidden indicates insufficient scopes on an authenticated request.
// Its Forbidden method tells a transport that does not import seal, such
// as github.com/luminyra/trans/rpc/mw, to answer PermissionDenied rather
// than Unauthenticated.
var ErrForbidden error = forbidden{errs.New("seal: forbidden", errs.Code.Attr("SEAL_FORBIDDEN"))}

type forbidden struct{ error }

func (f forbidden) Unwrap() error { return f.error }

// Forbidden reports that the caller is known but lacks permission.
func (forbidden) Forbidden() bool { return true }

// KeySource selects a trusted verification key by key ID and algorithm.
type KeySource interface {
	// Key returns an RSA or ECDSA public key pointer, an Ed25519 public key,
	// or a byte slice holding an explicitly configured HS256 secret.
	Key(ctx context.Context, kid, alg string) (any, error)
}

type staticKeys map[string]any

// StaticKeys copies a key-ID mapping. Use the empty ID for tokens without kid.
// Treat verification keys as immutable after publication.
func StaticKeys(keys map[string]any) KeySource { return staticKeys(maps.Clone(keys)) }

// Key looks up a configured verification key by its key ID.
func (keys staticKeys) Key(_ context.Context, kid, _ string) (any, error) {
	key, ok := keys[kid]
	if !ok {
		return nil, ErrUnauthenticated
	}
	return key, nil
}

// VerifierConfig defines the expected identity provider and token policy.
type VerifierConfig struct {
	// Issuer must match the iss claim exactly.
	Issuer string
	// Audience lists accepted recipients. At least one must match.
	Audience []string
	// Algorithms defaults to RS256, ES256, and EdDSA. HS256 requires opt-in.
	Algorithms []string
	// Keys is the trusted source of verification keys.
	Keys KeySource
	// Leeway allows clock skew for exp, nbf, and iat. Zero selects 30 seconds.
	Leeway time.Duration
	// Now supplies the verification time. Nil uses time.Now.
	Now func() time.Time
}

// Verifier validates compact signed JWTs. It is safe for concurrent use when
// its key source and clock are safe for concurrent use.
type Verifier struct{ cfg VerifierConfig }

// NewVerifier validates cfg and constructs a verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.Issuer == "" || len(cfg.Audience) == 0 || slices.Contains(cfg.Audience, "") || cfg.Keys == nil {
		return nil, errors.New("seal: issuer, audience and keys are required")
	}
	if cfg.Leeway < 0 {
		return nil, errors.New("seal: negative clock skew")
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
	for _, alg := range cfg.Algorithms {
		switch alg {
		case "RS256", "ES256", "EdDSA", "HS256":
		default:
			return nil, errors.New("seal: unsupported signing algorithm")
		}
	}
	cfg.Audience = slices.Clone(cfg.Audience)
	cfg.Algorithms = slices.Clone(cfg.Algorithms)
	return &Verifier{cfg: cfg}, nil
}

// Verify verifies the compact JWS signature, issuer, audience, expiration,
// and optional not-before and issued-at claims.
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
	key, err := v.cfg.Keys.Key(ctx, header.KID, header.Alg)
	if err != nil {
		return reject("verification key unavailable")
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
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ctx, ErrUnauthenticated
	}
	token = strings.TrimLeft(token, " ")
	claims, err := v.Verify(ctx, token)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, claimsKey{}, &identity{claims: claims, token: token}), nil
}

// HTTP requires a valid Bearer token and passes its claims to next.
func (v *Verifier) HTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if headers := r.Header.Values("Authorization"); len(headers) == 1 {
			if ctx, err := v.Authenticate(r.Context(), headers[0]); err == nil {
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
	})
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

// RequireScopes checks that the authenticated identity has every requested scope.
func RequireScopes(ctx context.Context, scopes ...string) error {
	c, ok := FromContext(ctx)
	if !ok {
		return fmt.Errorf("%w: missing claims", ErrForbidden)
	}
	if len(coll.Difference(scopes, c.Scopes)) != 0 {
		return fmt.Errorf("%w: insufficient scope", ErrForbidden)
	}
	return nil
}
