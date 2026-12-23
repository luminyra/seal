package seal

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/luminyra/seal/internal/origin"
)

// ProviderMetadata is the part of an OpenID Provider's discovery document
// that seal uses, as defined by OpenID Connect Discovery 1.0.
type ProviderMetadata struct {
	// Issuer equals the issuer URL that the document was fetched for.
	Issuer string `json:"issuer"`
	// JWKSURI is the URL of the provider's key set.
	JWKSURI string `json:"jwks_uri"`
	// TokenEndpoint is the OAuth 2.0 token endpoint, or empty.
	TokenEndpoint string `json:"token_endpoint"`
	// IntrospectionEndpoint is the RFC 7662 introspection endpoint, or
	// empty.
	IntrospectionEndpoint string `json:"introspection_endpoint"`
}

// discoveryPath follows the issuer URL to form the discovery document URL.
const discoveryPath = "/.well-known/openid-configuration"

// Discover fetches the discovery document of an OpenID Provider from the
// issuer URL followed by /.well-known/openid-configuration, and checks that
// its issuer equals issuer exactly and that its jwks_uri meets the URL rule
// of JWKS. cfg supplies the client, the HTTPS rule and AllowHTTP; its other
// settings are not used.
func Discover(ctx context.Context, issuer string, cfg JWKSConfig) (*ProviderMetadata, error) {
	cfg, _ = cfg.normalize()
	meta, _, err := discover(ctx, issuer, cfg)
	return meta, err
}

func discover(ctx context.Context, issuer string, cfg JWKSConfig) (*ProviderMetadata, time.Duration, error) {
	if err := checkIssuerURL(issuer, cfg.AllowHTTP); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(issuer, "/")+discoveryPath, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("seal: invalid OpenID Provider URL: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := cfg.Client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("seal: OpenID Provider discovery failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("seal: unsuccessful OpenID Provider discovery response: HTTP %d", resp.StatusCode)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var meta ProviderMetadata
	if err != nil || len(data) > limit || jsonv2.Unmarshal(data, &meta) != nil {
		return nil, 0, errors.New("seal: invalid OpenID Provider discovery response")
	}
	if meta.Issuer != issuer {
		return nil, 0, fmt.Errorf("seal: OpenID Provider discovery names issuer %q instead of %q", meta.Issuer, issuer)
	}
	if u, err := url.Parse(meta.JWKSURI); err != nil || !u.IsAbs() || u.Hostname() == "" || !origin.Secure(u, cfg.AllowHTTP) {
		return nil, 0, errors.New("seal: OpenID Provider discovery has no secure jwks_uri")
	}
	return &meta, cacheTTL(resp.Header.Values("Cache-Control"), cfg.TTL), nil
}

func checkIssuerURL(issuer string, allowHTTP bool) error {
	u, err := url.Parse(issuer)
	if err != nil || !u.IsAbs() || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("seal: an absolute issuer URL with a host and no query or fragment is required")
	}
	if !origin.Secure(u, allowHTTP) {
		return errors.New("seal: the issuer URL must use HTTPS or explicitly permitted HTTP")
	}
	return nil
}

// oidcKeys finds the key set of an OpenID Provider through discovery and
// delegates to a JWKS source for it.
type oidcKeys struct {
	issuer string
	cfg    JWKSConfig
	err    error // why issuer or cfg cannot be used, reported by NewVerifier

	mu      sync.Mutex
	keys    *remoteKeys  // key set of the last discovered jwks_uri; nil before
	expires time.Time    // end of the freshness of the discovery document
	retry   time.Time    // earliest next discovery after a failure
	failure error        // error of the last discovery, if it failed
	call    *jwksRefresh // the discovery in progress, if any
}

// OIDC returns a KeySource for the OpenID Provider at the issuer URL. It
// fetches the discovery document on first use, as Discover does, and serves
// keys from a JWKS source for its jwks_uri with cfg. The document is
// refreshed like a key set: when it expires, after the smaller of TTL and
// its max-age but at least MinRefresh unless TTL is shorter, and every five
// seconds while that fails. A new jwks_uri replaces the key source; until
// then the last one stays in use, refreshing its keys on its own schedule.
//
// The issuer URL must be absolute and use https, unless its host is a
// loopback address or AllowHTTP is set; NewVerifier rejects any other. Set
// VerifierConfig.Issuer to the same URL.
func OIDC(issuer string, cfg JWKSConfig) KeySource {
	cfg, invalid := cfg.normalize()
	return &oidcKeys{issuer: issuer, cfg: cfg, err: errors.Join(checkIssuerURL(issuer, cfg.AllowHTTP), invalid)}
}

// check reports an issuer URL or configuration that NewVerifier should
// reject.
func (s *oidcKeys) check() error { return s.err }

// Key resolves kid for alg in the key set of the discovered jwks_uri,
// discovering it first when needed.
func (s *oidcKeys) Key(ctx context.Context, kid, alg string) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	now := s.cfg.Now()
	keys := s.keys
	if keys != nil && now.Before(s.expires) {
		s.mu.Unlock()
		return keys.Key(ctx, kid, alg)
	}
	call := s.call
	if call == nil && !now.Before(s.retry) {
		call = &jwksRefresh{done: make(chan struct{})}
		s.call = call
		go s.refresh(context.WithoutCancel(ctx), call)
	}
	failure := s.failure
	s.mu.Unlock()
	// A stale document still names the key set: use it while rediscovery
	// runs in the background.
	if keys != nil {
		return keys.Key(ctx, kid, alg)
	}
	if call == nil {
		return nil, failure
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-call.done:
	}
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	s.mu.Lock()
	keys = s.keys
	s.mu.Unlock()
	if keys == nil {
		return nil, call.err
	}
	return keys.Key(ctx, kid, alg)
}

func (s *oidcKeys) refresh(ctx context.Context, call *jwksRefresh) {
	ctx, cancel := context.WithTimeout(ctx, jwksRequestTimeout)
	defer cancel()
	meta, ttl, err := discover(ctx, s.issuer, s.cfg)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	if err == nil {
		if s.keys == nil || s.keys.url != meta.JWKSURI {
			s.keys = newRemoteKeys(meta.JWKSURI, s.cfg, nil)
		}
		s.expires = now.Add(max(ttl, min(s.cfg.MinRefresh, s.cfg.TTL)))
	} else {
		s.retry = now.Add(min(jwksRetryDelay, s.cfg.MinRefresh))
	}
	s.failure = err
	call.err = err
	s.call = nil
	close(call.done)
}
