package seal

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luminyra/seal/internal/origin"
)

// JWKSConfig controls how the verifier fetches and caches a trusted key set.
// Its tags let github.com/luminyra/conf and TOML decoders fill it; nest it in
// a service's configuration under env:"JWKS" to read JWKS_TTL and so on.
// Client and Now are set in code.
type JWKSConfig struct {
	// TTL caps key-set freshness. Zero selects one hour.
	TTL time.Duration `toml:"ttl" json:"ttl" env:"TTL" default:"1h" usage:"longest time a fetched key set is fresh"`
	// MinRefresh is the shortest interval between a successful fetch and a
	// refresh triggered by an unknown key ID, so tokens with made-up key IDs
	// cannot flood the issuer. It does not delay refreshing an expired key
	// set. It is also the least freshness taken from a Cache-Control header,
	// unless TTL is shorter. Zero selects one minute.
	MinRefresh time.Duration `toml:"min_refresh" json:"min_refresh" env:"MIN_REFRESH" default:"1m" usage:"shortest interval between refreshes for unknown key IDs"`
	// MaxStale is how long after expiry the last fetched key set stays in use
	// while refreshing it fails or takes longer than a second. Zero selects one hour; a negative value
	// rejects every token once the key set expires and cannot be refreshed.
	MaxStale time.Duration `toml:"max_stale" json:"max_stale" env:"MAX_STALE" default:"1h" usage:"how long an expired key set stays in use while refreshing fails; negative for not at all"`
	// AllowHTTP permits a plain http URL whose host is not a loopback
	// address, such as inside a service mesh that encrypts traffic. Without
	// it the URL, and any redirect, must use https.
	AllowHTTP bool `toml:"allow_http" json:"allow_http" env:"ALLOW_HTTP" usage:"permit a plain http JWKS URL"`
	// Client performs key-set requests. Nil selects a client with a
	// ten-second timeout. Its redirects must meet the same URL rule. It is
	// not configurable.
	Client *http.Client `toml:"-" json:"-"`
	// Now supplies the current time. Nil uses time.Now. It is not
	// configurable.
	Now func() time.Time `toml:"-" json:"-"`
}

// Validate reports a negative TTL or MinRefresh, named by its key, so that
// conf reports it as a field of its own. NewVerifier rejects a JWKS key
// source whose configuration fails it.
func (cfg JWKSConfig) Validate() error {
	var errs []error
	if cfg.TTL < 0 {
		errs = append(errs, fieldError{"ttl", errNegative})
	}
	if cfg.MinRefresh < 0 {
		errs = append(errs, fieldError{"min_refresh", errNegative})
	}
	return errors.Join(errs...)
}

const (
	// jwksRequestTimeout bounds a fetch, which does not end with the context
	// of the caller that started it.
	jwksRequestTimeout = 10 * time.Second
	// jwksRetryDelay is the pause after a failed fetch, unless MinRefresh is
	// shorter, so an unavailable issuer is not asked on every request.
	jwksRetryDelay = 5 * time.Second
	// jwksPatience is how long a fetch may run before lookups of keys in the
	// expired set stop waiting for it. A fetch that answers sooner decides,
	// so a key the issuer has withdrawn is not accepted.
	jwksPatience = time.Second
)

type remoteKeys struct {
	url    string
	cfg    JWKSConfig
	urlErr error // why url cannot be used, reported by NewVerifier and fetch
	cfgErr error // why cfg is invalid, reported by NewVerifier

	mu      sync.Mutex
	keys    map[string]verificationKey // last fetched set; nil before the first success
	fetched time.Time                  // when keys were fetched
	expires time.Time                  // end of the freshness of keys
	retry   time.Time                  // earliest next fetch after a failure
	failure error                      // error of the last fetch, if it failed
	call    *jwksRefresh               // the fetch in progress, if any
}

type jwksRefresh struct {
	started time.Time
	done    chan struct{}
	err     error
}

type verificationKey struct {
	value any
	alg   string
}

// JWKS returns a KeySource for the given trusted key-set URL. It fetches on
// first use and refreshes on expiry, or on an unknown key ID subject to
// MinRefresh. Concurrent callers share one request and can cancel their waits
// independently. While a refresh fails, the previous key set stays in use for
// up to MaxStale after expiry, and fetches are retried at most every five
// seconds, or every MinRefresh if that is shorter, and lookups that the key
// set cannot answer report the fetch error rather than ErrUnauthenticated.
//
// The URL must be absolute and use https, unless its host is a loopback
// address or AllowHTTP is set; NewVerifier rejects any other. Symmetric
// (oct) keys in the fetched set are ignored.
func JWKS(rawURL string, cfg JWKSConfig) KeySource {
	cfg, invalid := cfg.normalize()
	return newRemoteKeys(rawURL, cfg, invalid)
}

// normalize fills in the defaults of cfg, and a client whose redirects must
// meet the URL rule, and reports what Validate does.
func (cfg JWKSConfig) normalize() (JWKSConfig, error) {
	invalid := cfg.Validate()
	if cfg.TTL <= 0 {
		cfg.TTL = time.Hour
	}
	if cfg.MinRefresh <= 0 {
		cfg.MinRefresh = time.Minute
	}
	if cfg.MaxStale == 0 {
		cfg.MaxStale = time.Hour
	}
	cfg.MaxStale = max(cfg.MaxStale, 0)
	client := http.Client{Timeout: jwksRequestTimeout}
	if cfg.Client != nil {
		client = *cfg.Client
	}
	next := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !origin.Secure(req.URL, cfg.AllowHTTP) {
			return errors.New("seal: redirect to a URL without HTTPS")
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("seal: stopped after 10 redirects")
		}
		return nil
	}
	cfg.Client = &client
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if invalid != nil {
		invalid = fmt.Errorf("seal: invalid JWKS configuration: %w", invalid)
	}
	return cfg, invalid
}

// newRemoteKeys returns a JWKS key source with a normalized configuration.
func newRemoteKeys(rawURL string, cfg JWKSConfig, invalid error) *remoteKeys {
	s := &remoteKeys{url: rawURL, cfg: cfg, cfgErr: invalid}
	if u, err := url.Parse(rawURL); err != nil || !u.IsAbs() || u.Hostname() == "" {
		s.urlErr = errors.New("seal: an absolute JWKS URL with a host is required")
	} else if !origin.Secure(u, cfg.AllowHTTP) {
		s.urlErr = errors.New("seal: the JWKS URL must use HTTPS or explicitly permitted HTTP")
	}
	return s
}

// check reports a URL or configuration that NewVerifier should reject.
func (s *remoteKeys) check() error { return errors.Join(s.urlErr, s.cfgErr) }

// Key resolves kid for alg, refreshing the cached key set when it has expired
// or, within the rate limit, when it lacks kid. It waits for the refresh,
// but no longer than until jwksPatience after its start if the expired set
// has the key and is within MaxStale.
func (s *remoteKeys) Key(ctx context.Context, kid, alg string) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	now := s.cfg.Now()
	key, known := s.keys[kid]
	fresh := s.keys != nil && now.Before(s.expires)
	if known && fresh {
		s.mu.Unlock()
		return key.forAlgorithm(alg)
	}
	call := s.call
	if call == nil && !now.Before(s.retry) && (!fresh || now.Sub(s.fetched) >= s.cfg.MinRefresh) {
		call = &jwksRefresh{started: time.Now(), done: make(chan struct{})}
		s.call = call
		go s.refresh(context.WithoutCancel(ctx), call)
	}
	failure := s.failure
	stale := now.Before(s.expires.Add(s.cfg.MaxStale))
	s.mu.Unlock()
	if call == nil {
		return s.resolve(kid, alg, failure)
	}
	var patience <-chan time.Time // never fires without a stale key to use
	if _, err := key.forAlgorithm(alg); stale && err == nil {
		timer := time.NewTimer(jwksPatience - time.Since(call.started))
		defer timer.Stop()
		patience = timer.C
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-patience:
		select {
		case <-call.done: // both were ready
			return s.resolve(kid, alg, call.err)
		default:
			return key.forAlgorithm(alg)
		}
	case <-call.done:
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return s.resolve(kid, alg, call.err)
	}
}

// resolve looks kid up in the key set, which may be stale but within
// MaxStale. It reports failure, or ErrUnauthenticated if that is nil, when the
// key set cannot be used or lacks kid.
func (s *remoteKeys) resolve(kid, alg string, failure error) (any, error) {
	s.mu.Lock()
	key, known := s.keys[kid]
	usable := s.cfg.Now().Before(s.expires.Add(s.cfg.MaxStale))
	s.mu.Unlock()
	if known && usable {
		return key.forAlgorithm(alg)
	}
	if failure == nil {
		failure = ErrUnauthenticated
	}
	return nil, failure
}

func (s *remoteKeys) refresh(ctx context.Context, call *jwksRefresh) {
	ctx, cancel := context.WithTimeout(ctx, jwksRequestTimeout)
	defer cancel()
	keys, ttl, err := s.fetch(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	if err == nil {
		// Freshness from Cache-Control has a floor, so no-cache or a tiny
		// max-age does not cause a fetch per request.
		ttl = max(ttl, min(s.cfg.MinRefresh, s.cfg.TTL))
		s.keys, s.fetched, s.expires = keys, now, now.Add(ttl)
	} else {
		s.retry = now.Add(min(jwksRetryDelay, s.cfg.MinRefresh))
	}
	s.failure = err
	call.err = err
	s.call = nil
	close(call.done)
}

func (k verificationKey) forAlgorithm(alg string) (any, error) {
	if k.value == nil || k.alg != alg {
		return nil, ErrUnauthenticated
	}
	return k.value, nil
}

func (s *remoteKeys) fetch(ctx context.Context) (map[string]verificationKey, time.Duration, error) {
	if s.urlErr != nil {
		return nil, 0, s.urlErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("seal: invalid JWKS URL: %w", err)
	}
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("seal: JWKS request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("seal: unsuccessful JWKS response: HTTP %d", resp.StatusCode)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err != nil || len(data) > limit || jsonv2.Unmarshal(data, &set) != nil || set.Keys == nil {
		return nil, 0, errors.New("seal: invalid JWKS response")
	}
	keys := make(map[string]verificationKey, len(set.Keys))
	var ambiguous []string
	for _, j := range set.Keys {
		// A secret published over HTTP is no secret: verify HS256 only
		// with keys provisioned directly through StaticKeys.
		if k := j.verificationKey(); k.value != nil && k.alg != "HS256" {
			if _, found := keys[j.KID]; found {
				ambiguous = append(ambiguous, j.KID)
			}
			keys[j.KID] = k
		}
	}
	// Two usable keys under one identifier leave no way to tell which signed
	// a token: drop that identifier, but keep verifying with the others.
	for _, kid := range ambiguous {
		if _, found := keys[kid]; found {
			delete(keys, kid)
			slog.WarnContext(ctx, "JWKS publishes several keys under one key identifier; ignoring them", "kid", kid)
		}
	}
	return keys, cacheTTL(resp.Header.Values("Cache-Control"), s.cfg.TTL), nil
}

func cacheTTL(headers []string, ttl time.Duration) time.Duration {
	for _, header := range headers {
		for directive := range strings.SplitSeq(header, ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
			switch strings.ToLower(name) {
			case "no-store", "no-cache":
				return 0
			case "max-age":
				seconds, err := strconv.ParseUint(strings.Trim(value, `"`), 10, 63)
				if err == nil && seconds <= uint64(ttl/time.Second) {
					ttl = time.Duration(seconds) * time.Second
				}
			}
		}
	}
	return ttl
}
