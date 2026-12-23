// Package workload gives each service of a platform one identity, which
// it proves in two ways that a receiver checks alike.
//
//   - Mutual TLS: the service holds a certificate whose URI names it
//     spiffe://<trust domain>/<service>, and a DNS name that is the service
//     name, signed by the platform's authority. Servers ask callers for
//     theirs, and clients check that the server is the service they meant.
//   - Service tokens: ward issues the service, by the OAuth 2.0 client
//     credentials grant, short-lived access tokens whose subject is the same
//     SPIFFE ID and whose audience is the service called. They travel in the
//     Service-Authorization header, or the service-authorization metadata of
//     gRPC, beside any Authorization of the user the call acts for, and
//     prove the caller where TLS ends before the service, such as at a
//     proxy.
//
// A server learns its caller from either proof with [Identity.Authenticate],
// or [Identity.HTTP], and reads it with [CallerOf]; [Require] admits named
// services only. Configure it from a service's [identity] section, with
// [Config]. A nil *Identity, which [New] returns when the section is
// disabled, serves and calls in plain text and learns no caller.
package workload

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/luminyra/mint"
	"github.com/luminyra/seal"
	"github.com/luminyra/seal/internal/origin"
)

const (
	// Header carries a service token in HTTP requests, as "Bearer <token>".
	Header = "Service-Authorization"
	// MetadataKey carries a service token in gRPC metadata.
	MetadataKey = "service-authorization"
	// DefaultTrustDomain is the trust domain of [Config] by default.
	DefaultTrustDomain = "luminyra.internal"
	// TokenPath and JWKSPath are where ward issues service tokens and
	// publishes the keys that sign them, below its issuer.
	TokenPath = "/oauth2/token"
	JWKSPath  = "/.well-known/jwks.json"
)

// Config is a service's [identity] section. Its tags let
// github.com/luminyra/conf fill it; nest it under env:"IDENTITY".
type Config struct {
	// Enabled serves and calls with the service's certificate.
	Enabled bool `toml:"enabled" json:"enabled" env:"ENABLED" usage:"serve and call other services with mutual TLS"`
	// TrustDomain is the platform's SPIFFE trust domain.
	TrustDomain string `toml:"trust_domain" json:"trust_domain" env:"TRUST_DOMAIN" default:"luminyra.internal" usage:"SPIFFE trust domain of the platform"`
	// CertFile and KeyFile hold the service's certificate chain and key.
	CertFile string `toml:"cert_file" json:"cert_file" env:"CERT_FILE" usage:"PEM certificate chain of the service"`
	KeyFile  string `toml:"key_file" json:"key_file" env:"KEY_FILE" usage:"PEM private key of the service"`
	// CAFile holds the platform's authorities, which sign every service.
	CAFile string `toml:"ca_file" json:"ca_file" env:"CA_FILE" usage:"PEM authorities of the platform"`
	// ReloadInterval is how often renewed files are looked for.
	ReloadInterval time.Duration `toml:"reload_interval" json:"reload_interval" env:"RELOAD_INTERVAL" default:"10s" usage:"how often renewed certificates are looked for"`
	// ClientCerts says whether servers require a caller's certificate,
	// "require", or also serve callers that present none, "optional", such
	// as browsers or webhooks behind a listener that is not only for
	// services.
	ClientCerts string `toml:"client_certs" json:"client_certs" env:"CLIENT_CERTS" default:"require" usage:"require or optional: whether callers must present a certificate"`
	// Callers are the services that may call this one, by name. Empty
	// admits every service of the trust domain.
	Callers []string `toml:"callers" json:"callers" env:"CALLERS" usage:"services that may call this one; empty for all"`
	Tokens  Tokens   `toml:"tokens" json:"tokens" env:"TOKENS"`
}

// Tokens configures ward's service tokens. Without Issuer the service
// neither sends nor accepts them.
type Tokens struct {
	// Issuer is ward's issuer, the iss of the tokens.
	Issuer string `toml:"issuer" json:"issuer" env:"ISSUER" usage:"ward issuer of service tokens"`
	// TokenURL and JWKSURL default to TokenPath and JWKSPath below Issuer.
	// Point them at ward directly when the issuer is a public name.
	TokenURL string `toml:"token_url" json:"token_url" env:"TOKEN_URL" usage:"ward token endpoint; default below the issuer"`
	JWKSURL  string `toml:"jwks_url" json:"jwks_url" env:"JWKS_URL" usage:"ward key set; default below the issuer"`
	// ClientSecret is the service's secret in ward. Without it the service
	// accepts tokens but sends none.
	ClientSecret string `toml:"client_secret" json:"client_secret" env:"CLIENT_SECRET" secret:"true" usage:"the service's secret in ward"`
	// Service is the service name of ward in the platform. With it, the
	// token and key URLs are called with mutual TLS and must be ward;
	// without it they are called with the system's roots, as a public
	// issuer is.
	Service string `toml:"service" json:"service" env:"SERVICE" usage:"ward's service name, to reach it with mutual TLS; empty for a public issuer"`
	// AllowHTTP permits plain http URLs beyond loopback addresses, such as
	// inside a mesh.
	AllowHTTP bool `toml:"allow_http" json:"allow_http" env:"ALLOW_HTTP" usage:"permit plain http token and key URLs"`
}

var serviceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type fieldError struct {
	field string
	err   error
}

func (e fieldError) Error() string { return e.field + ": " + e.err.Error() }
func (e fieldError) Field() string { return e.field }
func (e fieldError) Unwrap() error { return e.err }

// Validate checks an enabled section; a disabled one is always valid.
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	var errs []error
	if !validTrustDomain(c.TrustDomain) {
		errs = append(errs, fieldError{"trust_domain", errors.New("must be a lowercase DNS name")})
	}
	for field, value := range map[string]string{"cert_file": c.CertFile, "key_file": c.KeyFile, "ca_file": c.CAFile} {
		if value == "" {
			errs = append(errs, fieldError{field, errors.New("is required")})
		}
	}
	if c.ClientCerts != "require" && c.ClientCerts != "optional" && c.ClientCerts != "" {
		errs = append(errs, fieldError{"client_certs", errors.New(`must be "require" or "optional"`)})
	}
	if c.ReloadInterval < 0 {
		errs = append(errs, fieldError{"reload_interval", errors.New("must not be negative")})
	}
	for _, name := range c.Callers {
		if !serviceName.MatchString(name) {
			errs = append(errs, fieldError{"callers", fmt.Errorf("invalid service name %q", name)})
		}
	}
	if c.Tokens.Issuer != "" {
		for field, value := range map[string]string{"tokens.issuer": c.Tokens.Issuer, "tokens.token_url": c.Tokens.TokenURL, "tokens.jwks_url": c.Tokens.JWKSURL} {
			if value != "" && !validURL(value, c.Tokens.AllowHTTP) {
				errs = append(errs, fieldError{field, errors.New("must be an https URL, or http on a loopback address or with allow_http")})
			}
		}
		if c.Tokens.Service != "" && !serviceName.MatchString(c.Tokens.Service) {
			errs = append(errs, fieldError{"tokens.service", errors.New("must be a service name")})
		}
	} else if c.Tokens.ClientSecret != "" {
		errs = append(errs, fieldError{"tokens.issuer", errors.New("is required with a client secret")})
	}
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return errors.Join(errs...)
}

func validTrustDomain(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !serviceName.MatchString(label) {
			return false
		}
	}
	return true
}

// validURL reports whether raw is an absolute URL that seal takes for keys
// and tokens.
func validURL(raw string, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && origin.Secure(u, allowHTTP)
}

// ID returns the SPIFFE ID of service in trustDomain.
func ID(trustDomain, service string) string { return "spiffe://" + trustDomain + "/" + service }

// Identity is a service's certificate, authorities and service tokens. It is
// safe for concurrent use. A nil *Identity is valid and does nothing.
type Identity struct {
	name, domain string
	certs        *mint.Store
	roots        *mint.Bundle
	optional     bool
	callers      []string
	tokens       Tokens
	client       *http.Client
	verifier     *seal.Verifier

	mu      sync.Mutex
	sources map[string]seal.TokenSource
}

// New loads the identity of service from cfg. It returns nil, and no error,
// when cfg is disabled. Call Run to pick up renewed certificates.
func New(cfg Config, service string, logger *slog.Logger) (*Identity, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if !serviceName.MatchString(service) {
		return nil, fmt.Errorf("workload: invalid service name %q", service)
	}
	if cfg.TrustDomain == "" {
		cfg.TrustDomain = DefaultTrustDomain
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("workload: %w", err)
	}
	certs, err := mint.New(mint.Config{CertFile: cfg.CertFile, KeyFile: cfg.KeyFile, Interval: cfg.ReloadInterval, Logger: logger})
	if err != nil {
		return nil, fmt.Errorf("workload: certificate: %w", err)
	}
	roots, err := mint.NewBundle(mint.BundleConfig{File: cfg.CAFile, Interval: cfg.ReloadInterval, Logger: logger})
	if err != nil {
		return nil, fmt.Errorf("workload: authorities: %w", err)
	}
	id := &Identity{
		name: service, domain: cfg.TrustDomain, certs: certs, roots: roots,
		optional: cfg.ClientCerts == "optional", callers: slices.Clone(cfg.Callers),
		tokens: cfg.Tokens, sources: map[string]seal.TokenSource{},
	}
	if own, err := id.own(); err != nil {
		return nil, err
	} else if own != id.ID() {
		return nil, fmt.Errorf("workload: the certificate names %q, not %s", own, id.ID())
	}
	id.client = &http.Client{Timeout: 10 * time.Second}
	if cfg.Tokens.Service != "" {
		id.client = id.HTTPClient(cfg.Tokens.Service)
		id.client.Timeout = 10 * time.Second
	}
	if t := cfg.Tokens; t.Issuer != "" {
		jwks := cmp.Or(t.JWKSURL, strings.TrimSuffix(t.Issuer, "/")+JWKSPath)
		id.verifier, err = seal.NewVerifier(seal.VerifierConfig{
			Issuer: t.Issuer, Audience: []string{service}, Types: []string{seal.AccessTokenType},
			Keys: seal.JWKS(jwks, seal.JWKSConfig{Client: id.client, AllowHTTP: t.AllowHTTP}),
		})
		if err != nil {
			return nil, fmt.Errorf("workload: tokens: %w", err)
		}
	}
	return id, nil
}

// own returns the SPIFFE ID of the service's certificate.
func (i *Identity) own() (string, error) {
	for _, cert := range i.certs.Certificates() {
		if !cert.Default {
			continue
		}
		for _, name := range cert.Names {
			if strings.HasPrefix(name, "spiffe://") {
				return name, nil
			}
		}
	}
	return "", errors.New("workload: the certificate has no SPIFFE ID")
}

// Name returns the service name, or "" for a nil Identity.
func (i *Identity) Name() string {
	if i == nil {
		return ""
	}
	return i.name
}

// ID returns the service's SPIFFE ID, or "" for a nil Identity.
func (i *Identity) ID() string {
	if i == nil {
		return ""
	}
	return ID(i.domain, i.name)
}

// Run reloads renewed certificates and authorities until ctx ends.
func (i *Identity) Run(ctx context.Context) error {
	if i == nil {
		<-ctx.Done()
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- i.roots.Run(ctx) }()
	err := errors.Join(i.certs.Run(ctx), <-done)
	if ctx.Err() != nil {
		return nil // stopped, as asked
	}
	return err
}

// service returns the service name of a SPIFFE ID of the trust domain.
func (i *Identity) service(id string) (string, bool) {
	name, ok := strings.CutPrefix(id, "spiffe://"+i.domain+"/")
	return name, ok && serviceName.MatchString(name)
}

// peer returns the service of a verified certificate.
func (i *Identity) peer(cert *x509.Certificate) (string, bool) {
	for _, u := range cert.URIs {
		if u.Scheme == "spiffe" {
			return i.service(u.String())
		}
	}
	return "", false
}

func (i *Identity) admits(service string) bool {
	return len(i.callers) == 0 || slices.Contains(i.callers, service)
}

// ServerTLS returns the TLS configuration of the service's servers: its
// certificate, and the caller's verified against the platform's
// authorities, required unless client_certs is "optional". A caller's
// certificate must name a service of the trust domain that Callers admits.
// It returns nil for a nil Identity.
func (i *Identity) ServerTLS() *tls.Config {
	if i == nil {
		return nil
	}
	cfg, err := mint.ServerTLS(mint.ServerOptions{
		Certificates: i.certs, ClientCAs: i.roots, OptionalClientCert: i.optional,
		Base: &tls.Config{MinVersion: tls.VersionTLS12, VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil // optional, or refused before this
			}
			service, ok := i.peer(cs.PeerCertificates[0])
			if !ok {
				return errors.New("workload: the client certificate names no service of the trust domain")
			}
			if !i.admits(service) {
				return fmt.Errorf("workload: service %q may not call %q", service, i.name)
			}
			return nil
		}},
	})
	if err != nil {
		panic(err) // the options are fixed and valid
	}
	return cfg
}

// ClientTLS returns the TLS configuration for calling service: the
// service's certificate, and the server's verified against the platform's
// authorities and checked to name service. With service empty, the server
// must be a service of the trust domain whose name is the host dialed. It
// returns nil for a nil Identity.
func (i *Identity) ClientTLS(service string) *tls.Config {
	if i == nil {
		return nil
	}
	cfg, err := mint.ClientTLS(mint.ClientOptions{
		RootCAs: i.roots, Certificates: i.certs, ServerName: service,
		Base: &tls.Config{MinVersion: tls.VersionTLS12, VerifyConnection: func(cs tls.ConnectionState) error {
			name, ok := i.peer(cs.PeerCertificates[0])
			expected := cmp.Or(service, cs.ServerName)
			if !ok || expected != "" && name != expected {
				return fmt.Errorf("workload: the server is not service %q", expected)
			}
			return nil
		}},
	})
	if err != nil {
		panic(err)
	}
	return cfg
}

// HTTPClient returns a client that calls service, or any service named by
// the URL's host when service is empty, with ClientTLS. It returns
// http.DefaultClient for a nil Identity.
func (i *Identity) HTTPClient(service string) *http.Client {
	if i == nil {
		return http.DefaultClient
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = i.ClientTLS(service)
	return &http.Client{Transport: transport}
}

// Tokens returns the source of service tokens for calling audience, or nil
// when the service sends none: for a nil Identity, or without
// tokens.client_secret.
func (i *Identity) Tokens(audience string) seal.TokenSource {
	if i == nil || i.tokens.ClientSecret == "" {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if s, ok := i.sources[audience]; ok {
		return s
	}
	s, err := seal.ClientCredentials(seal.ClientConfig{
		TokenURL: cmp.Or(i.tokens.TokenURL, strings.TrimSuffix(i.tokens.Issuer, "/")+TokenPath),
		ClientID: i.name, ClientSecret: i.tokens.ClientSecret, Audience: audience,
		AllowHTTP: i.tokens.AllowHTTP, Client: i.client,
	})
	if err != nil {
		return nil // Validate has checked the settings
	}
	i.sources[audience] = s
	return s
}

// Transport returns base, or http.DefaultTransport, sending a service token
// for audience in Header with every request that has none. A request that
// follows a redirect to another scheme, host or port than the one its chain
// began at goes on without Header, as with seal.Transport; requests sent
// directly to different hosts each get the token. It returns base when the
// service sends no tokens.
func (i *Identity) Transport(base http.RoundTripper, audience string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	source := i.Tokens(audience)
	if source == nil {
		return base
	}
	return &transport{base: base, source: source}
}

type transport struct {
	base   http.RoundTripper
	source seal.TokenSource
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !origin.Same(r) {
		// http.Client copies a Header that the caller set to the redirected
		// request, since it does not know that it holds a credential.
		if len(r.Header.Values(Header)) > 0 {
			r = r.Clone(r.Context())
			r.Header.Del(Header)
		}
		return t.base.RoundTrip(r)
	}
	if r.Header.Get(Header) != "" {
		return t.base.RoundTrip(r)
	}
	token, err := t.source.Token(r.Context())
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, fmt.Errorf("workload: service token: %w", err)
	}
	clone := r.Clone(r.Context())
	clone.Header.Set(Header, "Bearer "+token)
	return t.base.RoundTrip(clone)
}

// Credentials returns gRPC per-RPC credentials that send a service token for
// audience under MetadataKey, or nil when the service sends no tokens. Pass
// a non-nil result to grpc.WithPerRPCCredentials.
func (i *Identity) Credentials(audience string) *Credentials {
	source := i.Tokens(audience)
	if source == nil {
		return nil
	}
	return &Credentials{source: source}
}

// Credentials implements gRPC's credentials.PerRPCCredentials.
type Credentials struct{ source seal.TokenSource }

// GetRequestMetadata returns the service token.
func (c *Credentials) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	token, err := c.source.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("workload: service token: %w", err)
	}
	return map[string]string{MetadataKey: "Bearer " + token}, nil
}

// RequireTransportSecurity reports false: a token may also cross a mesh
// that encrypts traffic.
func (c *Credentials) RequireTransportSecurity() bool { return false }

// Caller is the service that made a call.
type Caller struct {
	// Service is its name, and ID its SPIFFE ID.
	Service, ID string
	// Certificate and Token say how it proved itself.
	Certificate, Token bool
}

type callerKey struct{}

// CallerOf returns the caller that Authenticate found in ctx.
func CallerOf(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

// WithCaller returns ctx carrying c, as Authenticate does; tests use it.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// Require reports whether ctx has a caller and, when services are given, it
// is one of them: seal.ErrUnauthenticated without a caller, and an error
// matching seal.ErrForbidden for another service.
func Require(ctx context.Context, services ...string) error {
	c, ok := CallerOf(ctx)
	if !ok {
		return seal.ErrUnauthenticated
	}
	if len(services) > 0 && !slices.Contains(services, c.Service) {
		return fmt.Errorf("%w: service %q may not make this call", seal.ErrForbidden, c.Service)
	}
	return nil
}

// Authenticate finds the calling service in the verified client certificate
// of state, which may be nil, and in authorization, the value of Header or
// MetadataKey, which may be empty, and returns ctx carrying it. A caller
// that presents neither leaves ctx as it is, and ctx keeps a caller found
// before, such as by HTTP in front of a gateway. A token that fails
// verification, or names another service than the certificate, is
// seal.ErrUnauthenticated, and a service that Callers does not admit
// matches seal.ErrForbidden. Tokens are ignored when the section configures
// no issuer. A nil Identity returns ctx.
func (i *Identity) Authenticate(ctx context.Context, state *tls.ConnectionState, authorization string) (context.Context, error) {
	if i == nil {
		return ctx, nil
	}
	var c Caller
	if state != nil && len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0 {
		if name, ok := i.peer(state.VerifiedChains[0][0]); ok {
			c = Caller{Service: name, ID: ID(i.domain, name), Certificate: true}
		}
	}
	if authorization != "" && i.verifier != nil {
		// The scheme is case-insensitive (RFC 9110), as in seal.
		scheme, token, ok := strings.Cut(authorization, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return ctx, seal.ErrUnauthenticated
		}
		token = strings.TrimLeft(token, " ")
		claims, err := i.verifier.Verify(ctx, token)
		if err != nil {
			return ctx, err
		}
		name, ok := i.service(claims.Subject)
		if !ok || c.Certificate && name != c.Service {
			return ctx, seal.ErrUnauthenticated
		}
		c.Service, c.ID, c.Token = name, claims.Subject, true
	}
	if c.Service == "" {
		return ctx, nil
	}
	if !i.admits(c.Service) {
		return ctx, fmt.Errorf("%w: service %q may not call %q", seal.ErrForbidden, c.Service, i.name)
	}
	return WithCaller(ctx, c), nil
}

// HTTP finds the calling service of each request with Authenticate and
// passes the request on without Header. It answers 401 for a token that
// fails, 403 for a service that may not call, and 503 when ward's keys are
// unavailable. A nil Identity returns next.
func (i *Identity) HTTP(next http.Handler) http.Handler {
	if i == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := i.Authenticate(r.Context(), r.TLS, r.Header.Get(Header))
		switch {
		case err == nil:
			r = r.WithContext(ctx)
			r.Header.Del(Header)
			next.ServeHTTP(w, r)
		case errors.Is(err, seal.ErrKeysUnavailable):
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		case errors.Is(err, seal.ErrForbidden):
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		default:
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		}
	})
}
