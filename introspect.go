package seal

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/luminyra/coll"
)

// IntrospectionConfig configures an Introspector. Its tags let
// github.com/luminyra/conf and TOML decoders fill it; nest it in a service's
// configuration under env:"INTROSPECTION" to read INTROSPECTION_URL,
// INTROSPECTION_CLIENT_SECRET and so on. Tokens, Client and Now are set in
// code.
type IntrospectionConfig struct {
	// URL is the RFC 7662 introspection endpoint. It must use https, unless
	// its host is a loopback address or AllowHTTP is set.
	URL string `toml:"url" json:"url" env:"URL" required:"true" usage:"OAuth 2.0 token introspection endpoint URL"`
	// ClientID authenticates the resource server with HTTP Basic.
	ClientID string `toml:"client_id" json:"client_id" env:"CLIENT_ID" usage:"client ID for HTTP Basic authentication"`
	// ClientSecret authenticates the resource server with HTTP Basic.
	ClientSecret string `toml:"client_secret" json:"client_secret" env:"CLIENT_SECRET" secret:"true" usage:"client secret for HTTP Basic authentication"`
	// Issuer, when set, must match the iss of an active token.
	Issuer string `toml:"issuer" json:"issuer" env:"ISSUER" usage:"expected iss of active tokens; empty for any"`
	// Audience, when set, lists accepted recipients, one of which must be in
	// the aud of an active token.
	Audience []string `toml:"audience" json:"audience" env:"AUDIENCE" usage:"accepted aud values; empty for any"`
	// TokenTypeHint is sent as token_type_hint, unless empty.
	TokenTypeHint string `toml:"token_type_hint" json:"token_type_hint" env:"TOKEN_TYPE_HINT" usage:"token_type_hint to send; empty for none"`
	// CacheTTL is how long an active token's result is reused, and never
	// past its exp. It is also how long a revoked token keeps working. Zero
	// selects one minute; a negative value asks the endpoint every time.
	CacheTTL time.Duration `toml:"cache_ttl" json:"cache_ttl" env:"CACHE_TTL" default:"1m" usage:"how long an active token is cached; negative for not at all"`
	// NegativeTTL is how long an inactive or rejected token's result is
	// reused. Zero selects ten seconds; a negative value does not cache it.
	NegativeTTL time.Duration `toml:"negative_ttl" json:"negative_ttl" env:"NEGATIVE_TTL" default:"10s" usage:"how long an inactive token is cached; negative for not at all"`
	// MaxConcurrentLoads bounds simultaneous backend loads. Zero selects 32.
	MaxConcurrentLoads int `toml:"max_concurrent_loads" json:"max_concurrent_loads" env:"MAX_CONCURRENT_LOADS" default:"32" usage:"maximum concurrent backend loads"`
	// CacheSize is the most results cached. Zero selects 10000.
	CacheSize int `toml:"cache_size" json:"cache_size" env:"CACHE_SIZE" default:"10000" usage:"most introspection results cached"`
	// Timeout bounds one introspection request. Zero selects five seconds.
	Timeout time.Duration `toml:"timeout" json:"timeout" env:"TIMEOUT" default:"5s" usage:"introspection request timeout"`
	// AllowHTTP permits a plain http URL, such as inside a service mesh that
	// encrypts traffic.
	AllowHTTP bool `toml:"allow_http" json:"allow_http" env:"ALLOW_HTTP" usage:"permit a plain http introspection URL"`
	// AllowEmptySubject accepts active tokens without a sub. By default they
	// are rejected, so Claims.Subject always identifies the caller.
	AllowEmptySubject bool `toml:"allow_empty_subject" json:"allow_empty_subject" env:"ALLOW_EMPTY_SUBJECT" usage:"accept tokens without a subject"`
	// Tokens, when set, authenticates the resource server with a Bearer
	// token instead of HTTP Basic, such as a ClientCredentials source. It
	// is not configurable.
	Tokens TokenSource `toml:"-" json:"-"`
	// Client performs introspection requests. Nil selects a default client.
	// Redirects are not followed. It is not configurable.
	Client *http.Client `toml:"-" json:"-"`
	// Now supplies the current time. Nil uses time.Now. It is not
	// configurable.
	Now func() time.Time `toml:"-" json:"-"`
}

// Validate reports each invalid setting named by its key, such as url, so
// that conf reports it as a field of its own. NewIntrospector applies the
// same checks and also requires ClientID and ClientSecret, or Tokens.
func (cfg IntrospectionConfig) Validate() error {
	var errs []error
	if endpoint, err := url.Parse(cfg.URL); err != nil || !endpoint.IsAbs() || endpoint.Hostname() == "" {
		errs = append(errs, fieldError{"url", errors.New("an absolute URL with a host is required")})
	} else if !secureURL(endpoint, cfg.AllowHTTP) {
		errs = append(errs, fieldError{"url", errors.New("must use HTTPS or explicitly permitted HTTP")})
	}
	if cfg.ClientSecret != "" && cfg.ClientID == "" {
		errs = append(errs, fieldError{"client_id", errors.New("required with a client secret")})
	}
	if cfg.ClientID != "" && cfg.ClientSecret == "" {
		errs = append(errs, fieldError{"client_secret", errors.New("required with a client ID")})
	}
	if slices.Contains(cfg.Audience, "") {
		errs = append(errs, fieldError{"audience", errors.New("must not contain an empty value")})
	}
	if cfg.MaxConcurrentLoads < 0 {
		errs = append(errs, fieldError{"max_concurrent_loads", errNegative})
	}
	if cfg.CacheSize < 0 {
		errs = append(errs, fieldError{"cache_size", errNegative})
	}
	if cfg.Timeout < 0 {
		errs = append(errs, fieldError{"timeout", errNegative})
	}
	return errors.Join(errs...)
}

// Introspector authenticates opaque bearer tokens with an RFC 7662 token
// introspection endpoint and caches the results. It is safe for concurrent
// use when its token source and clock are.
type Introspector struct {
	cfg   IntrospectionConfig
	cache *cache[string, *identity]
}

const maxIntrospectionResponse = 1 << 20

// NewIntrospector validates cfg and constructs an introspector.
func NewIntrospector(cfg IntrospectionConfig) (*Introspector, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("seal: invalid introspection configuration: %w", err)
	}
	if (cfg.ClientID == "") == (cfg.Tokens == nil) {
		return nil, errors.New("seal: introspection needs either a client ID and secret or a token source")
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = time.Minute
	}
	if cfg.NegativeTTL == 0 {
		cfg.NegativeTTL = 10 * time.Second
	}
	if cfg.CacheSize == 0 {
		cfg.CacheSize = 10000
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := http.Client{Timeout: cfg.Timeout}
	if cfg.Client != nil {
		client = *cfg.Client
	}
	// The configured endpoint must answer the request itself.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cfg.Client = &client
	cfg.Audience = slices.Clone(cfg.Audience)
	in := &Introspector{cfg: cfg}
	in.cache = newCache(cfg.CacheSize, cfg.MaxConcurrentLoads, cfg.Timeout, cfg.Now, in.load)
	in.cache.keep = strings.Clone
	return in, nil
}

// Verify introspects token and returns its claims: Subject from sub, Tenant
// from tid, Issuer, Audience, ExpiresAt, NotBefore, IssuedAt, ID from jti,
// Scopes from scope and every member of the response in Raw.
//
// An inactive token, or an active one that is expired, not yet valid, or has
// the wrong issuer or audience, gives ErrUnauthenticated. When the endpoint
// fails or times out, the error matches ErrKeysUnavailable and the cause.
// Results are cached by token, so claims are shared between requests; treat
// them as read-only.
func (in *Introspector) Verify(ctx context.Context, token string) (*Claims, error) {
	id, err := in.identity(ctx, token)
	if err != nil {
		return nil, err
	}
	return id.claims, nil
}

func (in *Introspector) identity(ctx context.Context, token string) (*identity, error) {
	if token == "" || len(token) > maxTokenSize || strings.ContainsAny(token, "\r\n") {
		return nil, ErrUnauthenticated
	}
	id, err := in.cache.get(ctx, token)
	if err != nil {
		return nil, err
	}
	if id == nil {
		return nil, ErrUnauthenticated
	}
	if !id.claims.ExpiresAt.IsZero() && !in.cfg.Now().Before(id.claims.ExpiresAt) {
		return nil, ErrUnauthenticated
	}
	return id, nil
}

// Authenticate introspects a Bearer authorization field and returns a
// context carrying the claims and the token, which Forward passes on. It
// can be passed directly to mw.Authenticate.
func (in *Introspector) Authenticate(ctx context.Context, authorization string) (context.Context, error) {
	token, ok := bearerToken(authorization)
	if !ok {
		return ctx, ErrUnauthenticated
	}
	id, err := in.identity(ctx, token)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, claimsKey{}, id), nil
}

// AuthenticateRequest authenticates the single Authorization header of r
// with Authenticate.
func (in *Introspector) AuthenticateRequest(r *http.Request) (context.Context, error) {
	return authenticateBearer(r, in.Authenticate)
}

// HTTP requires an active Bearer token and passes its claims to next. It
// responds 401 with a Bearer challenge when the token is missing or
// inactive, and 503 when the introspection endpoint fails.
func (in *Introspector) HTTP(next http.Handler) http.Handler {
	return Authenticated(in, "Bearer", next)
}

// load introspects token. An inactive or rejected token gives a nil
// identity, cached for NegativeTTL.
func (in *Introspector) load(ctx context.Context, token string) (*identity, time.Duration, error) {
	raw, err := in.introspect(ctx, token)
	if err != nil {
		return nil, 0, unavailable(err)
	}
	claims, err := in.claims(raw)
	if err != nil {
		slog.DebugContext(ctx, "token introspection rejected the token", "reason", err.Error())
		return nil, in.cfg.NegativeTTL, nil
	}
	ttl := in.cfg.CacheTTL
	if !claims.ExpiresAt.IsZero() {
		ttl = min(ttl, claims.ExpiresAt.Sub(in.cfg.Now()))
	}
	return &identity{claims: claims, token: token}, ttl, nil
}

func (in *Introspector) introspect(ctx context.Context, token string) (map[string]json.RawMessage, error) {
	form := url.Values{"token": {token}}
	if in.cfg.TokenTypeHint != "" {
		form.Set("token_type_hint", in.cfg.TokenTypeHint)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, in.cfg.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("seal: cannot create introspection request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if in.cfg.Tokens != nil {
		bearer, err := in.cfg.Tokens.Token(ctx)
		if err != nil {
			return nil, fmt.Errorf("seal: no token for the introspection endpoint: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else {
		req.SetBasicAuth(url.QueryEscape(in.cfg.ClientID), url.QueryEscape(in.cfg.ClientSecret))
	}
	resp, err := in.cfg.Client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// The error quotes the URL but not the form, so the token stays out.
		return nil, fmt.Errorf("seal: introspection request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("seal: introspection endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIntrospectionResponse+1))
	var raw map[string]json.RawMessage
	if err != nil || len(body) > maxIntrospectionResponse || jsonv2.Unmarshal(body, &raw) != nil || raw == nil {
		return nil, errors.New("seal: invalid introspection response")
	}
	return raw, nil
}

// claims checks an introspection response and returns its claims.
func (in *Introspector) claims(raw map[string]json.RawMessage) (*Claims, error) {
	var active bool
	if jsonv2.Unmarshal(raw["active"], &active) != nil || !active {
		return nil, errors.New("inactive token")
	}
	c := Claims{Raw: raw}
	for name, field := range map[string]*string{"iss": &c.Issuer, "sub": &c.Subject, "tid": &c.Tenant, "jti": &c.ID} {
		if value, ok := raw[name]; ok && (string(value) == "null" || jsonv2.Unmarshal(value, field) != nil) {
			return nil, errors.New("invalid identity member")
		}
	}
	scopes, err := scopeList(raw["scope"])
	if err != nil {
		return nil, err
	}
	c.Scopes = scopes
	if aud, ok := raw["aud"]; ok {
		if len(aud) > 0 && aud[0] == '"' {
			var single string
			err = jsonv2.Unmarshal(aud, &single)
			c.Audience = []string{single}
		} else {
			err = jsonv2.Unmarshal(aud, &c.Audience)
		}
		if err != nil {
			return nil, errors.New("invalid audience")
		}
	}
	dates := [3]*time.Time{&c.ExpiresAt, &c.IssuedAt, &c.NotBefore}
	for i, name := range []string{"exp", "iat", "nbf"} {
		date, err := numericDate(raw[name])
		if err != nil {
			return nil, err
		}
		*dates[i] = date.OrZero()
	}
	now := in.cfg.Now()
	switch {
	case in.cfg.Issuer != "" && c.Issuer != in.cfg.Issuer:
		return nil, errors.New("unexpected issuer")
	case len(in.cfg.Audience) != 0 && len(coll.Intersect(c.Audience, in.cfg.Audience)) == 0:
		return nil, errors.New("unexpected audience")
	case c.Subject == "" && !in.cfg.AllowEmptySubject:
		return nil, errors.New("missing subject")
	case !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt):
		return nil, errors.New("expired token")
	case c.NotBefore.After(now):
		return nil, errors.New("token not yet valid")
	}
	return &c, nil
}
