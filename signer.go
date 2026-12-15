package seal

import (
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/luminyra/errs"
)

// ErrInvalidToken reports a Token that cannot be signed.
var ErrInvalidToken = errs.Sentinel("seal: invalid token", errs.Code.Attr("SEAL_INVALID_TOKEN"))

// SignerConfig defines the issuer and the token policy.
type SignerConfig struct {
	// Issuer becomes the iss claim. Required.
	Issuer string
	// Keys supplies the signing key. Required.
	Keys *KeyRing
	// TTL is the default token lifetime. Zero selects 15 minutes.
	TTL time.Duration
	// MaxTTL bounds Token.TTL. Zero selects 24 hours.
	MaxTTL time.Duration
	// Type is the typ header. Empty selects "JWT". Use AccessTokenType for RFC 9068
	// access tokens.
	Type string
	// Now supplies the issue time. Nil uses time.Now.
	Now func() time.Time
}

// Token describes the claims of a new token.
type Token struct {
	// Subject becomes sub. Required.
	Subject string
	// Tenant becomes the tid claim. Empty omits it.
	Tenant string
	// Audience becomes aud: a string for one value, an array for several.
	// Required, without empty values.
	Audience []string
	// Scopes become the space-separated scope claim. Each scope must be
	// non-empty without whitespace. Duplicates are dropped in order.
	Scopes []string
	// TTL overrides SignerConfig.TTL. It must not exceed MaxTTL.
	TTL time.Duration
	// NotBefore becomes nbf when set. It must precede the expiration.
	NotBefore time.Time
	// ID becomes jti. Empty generates 16 random bytes in base64url.
	ID string
	// Extra holds custom claims, marshaled with encoding/json/v2. It must not
	// contain iss, sub, tid, aud, exp, nbf, iat, jti, scope or scp.
	Extra map[string]any
}

// Signer issues compact signed JWTs. It is safe for concurrent use when
// its clock and the ring's signing keys are safe for concurrent use.
type Signer struct {
	cfg     SignerConfig
	typJSON []byte
}

// NewSigner validates cfg and constructs a signer.
func NewSigner(cfg SignerConfig) (*Signer, error) {
	if cfg.Issuer == "" || cfg.Keys == nil || cfg.Keys.snapshot.Load() == nil {
		return nil, errors.New("seal: issuer and an initialized key ring are required")
	}
	if cfg.TTL == 0 {
		cfg.TTL = 15 * time.Minute
	}
	if cfg.MaxTTL == 0 {
		cfg.MaxTTL = 24 * time.Hour
	}
	if cfg.TTL < 0 || cfg.MaxTTL < 0 || cfg.TTL > cfg.MaxTTL {
		return nil, errors.New("seal: TTL and MaxTTL must be positive with TTL <= MaxTTL")
	}
	if cfg.Type == "" {
		cfg.Type = "JWT"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	typ, err := jsonv2.Marshal(cfg.Type, jsonv2.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("seal: invalid Type: %w", err)
	}
	return &Signer{cfg: cfg, typJSON: typ}, nil
}

type tokenClaims struct {
	Issuer    string         `json:"iss"`
	Subject   string         `json:"sub"`
	Tenant    string         `json:"tid,omitempty"`
	ExpiresAt int64          `json:"exp"`
	NotBefore *int64         `json:"nbf,omitempty"`
	IssuedAt  int64          `json:"iat"`
	ID        string         `json:"jti"`
	Scope     string         `json:"scope,omitempty"`
	Extra     map[string]any `json:",embed"`
}

func (s *Signer) claims(t Token) (tokenClaims, error) {
	if t.Subject == "" {
		return tokenClaims{}, fmt.Errorf("%w: Subject is required", ErrInvalidToken)
	}
	if len(t.Audience) == 0 || slices.Contains(t.Audience, "") {
		return tokenClaims{}, fmt.Errorf("%w: Audience requires non-empty values", ErrInvalidToken)
	}
	ttl := t.TTL
	if ttl == 0 {
		ttl = s.cfg.TTL
	}
	if ttl <= 0 || ttl > s.cfg.MaxTTL {
		return tokenClaims{}, fmt.Errorf("%w: TTL must be positive and no greater than MaxTTL", ErrInvalidToken)
	}
	now := s.cfg.Now()
	iat := now.Truncate(time.Second)
	exp := iat.Add(ttl).Truncate(time.Second)
	if !exp.After(now) {
		return tokenClaims{}, fmt.Errorf("%w: TTL must leave a future expiration after truncation", ErrInvalidToken)
	}
	var nbf *int64
	if !t.NotBefore.IsZero() {
		start := t.NotBefore.Truncate(time.Second)
		if !start.Before(exp) {
			return tokenClaims{}, fmt.Errorf("%w: NotBefore must precede expiration", ErrInvalidToken)
		}
		seconds := start.Unix()
		nbf = &seconds
	}
	for name := range t.Extra {
		switch name {
		case "iss", "sub", "tid", "aud", "exp", "nbf", "iat", "jti", "scope", "scp":
			return tokenClaims{}, fmt.Errorf("%w: Extra contains reserved claim %q", ErrInvalidToken, name)
		}
	}
	var scope strings.Builder
	seen := make(map[string]struct{})
	for _, name := range t.Scopes {
		if name == "" || strings.ContainsFunc(name, unicode.IsSpace) {
			return tokenClaims{}, fmt.Errorf("%w: Scopes must be non-empty and contain no whitespace", ErrInvalidToken)
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		if scope.Len() > 0 {
			scope.WriteByte(' ')
		}
		scope.WriteString(name)
	}
	id := t.ID
	if id == "" {
		id = randomID()
	}
	return tokenClaims{
		Issuer: s.cfg.Issuer, Subject: t.Subject, Tenant: t.Tenant,
		ExpiresAt: exp.Unix(), NotBefore: nbf, IssuedAt: iat.Unix(),
		ID: id, Scope: scope.String(), Extra: t.Extra,
	}, nil
}

const maxTokenSize = 8 << 10

// Sign returns a compact JWS signed with the ring's active key.
func (s *Signer) Sign(ctx context.Context, t Token) (string, error) {
	claims, err := s.claims(t)
	if err != nil {
		return "", err
	}
	var payload []byte
	if len(t.Audience) == 1 {
		payload, err = jsonv2.Marshal(&struct {
			tokenClaims
			Audience string `json:"aud"`
		}{claims, t.Audience[0]}, jsonv2.Deterministic(true))
	} else {
		payload, err = jsonv2.Marshal(&struct {
			tokenClaims
			Audience []string `json:"aud"`
		}{claims, t.Audience}, jsonv2.Deterministic(true))
	}
	if err != nil {
		return "", fmt.Errorf("%w: claims or Extra: %w", ErrInvalidToken, err)
	}
	key := s.cfg.Keys.snapshot.Load().active
	// The header members were marshaled when the key and signer were
	// initialized. Join them before base64url encoding the complete header.
	var headerBuf [256]byte
	header := append(headerBuf[:0], key.headerPrefix...)
	header = append(append(header, s.typJSON...), '}')
	encoding := base64.RawURLEncoding
	size := encoding.EncodedLen(len(header)) + 1 + encoding.EncodedLen(len(payload)) + 1 + encoding.EncodedLen(key.sigLen)
	if size > maxTokenSize {
		return "", fmt.Errorf("%w: encoded token exceeds 8 KiB", ErrInvalidToken)
	}
	input := encoding.AppendEncode(make([]byte, 0, size), header)
	input = encoding.AppendEncode(append(input, '.'), payload)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sig, err := sign(*key, input)
	if err != nil {
		return "", fmt.Errorf("seal: sign: %w", err)
	}
	if len(input)+1+encoding.EncodedLen(len(sig)) > maxTokenSize {
		return "", fmt.Errorf("%w: encoded token exceeds 8 KiB", ErrInvalidToken)
	}
	return string(encoding.AppendEncode(append(input, '.'), sig)), nil
}
