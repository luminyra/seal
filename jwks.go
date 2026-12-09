package seal

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/luminyra/memo"
)

// JWKSConfig controls how the verifier fetches and caches a trusted key set.
type JWKSConfig struct {
	// TTL caps key-set freshness. Zero selects one hour.
	TTL time.Duration
	// MinRefresh bounds the rate of requests, including unknown key IDs.
	// Zero selects one minute.
	MinRefresh time.Duration
	// Client performs key-set requests. Nil selects a client with a ten-second timeout.
	Client *http.Client
}

type remoteKeys struct {
	url     string
	cfg     JWKSConfig
	cache   *memo.Cache[int, map[string]verificationKey]
	refresh chan struct{}
	last    time.Time // protected by refresh
}

type verificationKey struct {
	value any
	alg   string
}

// JWKS returns a KeySource for the given trusted key-set URL. It fetches on
// first use and refreshes on expiry or an unknown key ID, subject to MinRefresh.
func JWKS(url string, cfg JWKSConfig) KeySource {
	if cfg.TTL <= 0 {
		cfg.TTL = time.Hour
	}
	if cfg.MinRefresh <= 0 {
		cfg.MinRefresh = time.Minute
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	cache, _ := memo.New(memo.Config[int, map[string]verificationKey]{Capacity: 1})
	return &remoteKeys{url: url, cfg: cfg, cache: cache, refresh: make(chan struct{}, 1)}
}

func (s *remoteKeys) lookup(ctx context.Context, kid string) (verificationKey, bool) {
	set, _, _ := s.cache.Get(ctx, 0)
	key, ok := set[kid]
	return key, ok
}

// Key resolves kid for alg, refreshing the cached key set within the rate limit.
func (s *remoteKeys) Key(ctx context.Context, kid, alg string) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if key, ok := s.lookup(ctx, kid); ok {
		return key.forAlgorithm(alg)
	}
	select {
	case s.refresh <- struct{}{}:
		defer func() { <-s.refresh }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// Cancellation and acquisition can become ready together. A caller that
	// has already left must not spend the next refresh opportunity.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if key, ok := s.lookup(ctx, kid); ok {
		return key.forAlgorithm(alg)
	}
	if time.Since(s.last) < s.cfg.MinRefresh {
		return nil, ErrUnauthenticated
	}
	s.last = time.Now()
	keys, ttl, err := s.fetch(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if ttl > 0 {
		s.cache.SetWithTTL(0, keys, ttl)
	} else {
		s.cache.Delete(0)
	}
	return keys[kid].forAlgorithm(alg)
}

func (k verificationKey) forAlgorithm(alg string) (any, error) {
	if k.value == nil || k.alg != alg {
		return nil, ErrUnauthenticated
	}
	return k.value, nil
}

func (s *remoteKeys) fetch(ctx context.Context) (map[string]verificationKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, 0, errors.New("seal: invalid JWKS URL")
	}
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		return nil, 0, errors.New("seal: JWKS request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, errors.New("seal: unsuccessful JWKS response")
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
	for _, j := range set.Keys {
		if k := j.verificationKey(); k.value != nil {
			if _, found := keys[j.KID]; found {
				return nil, 0, errors.New("seal: ambiguous key identifier in JWKS")
			}
			keys[j.KID] = k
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
