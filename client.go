package seal

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

// TokenSource supplies bearer tokens for outgoing requests.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// ClientConfig configures the OAuth 2.0 client credentials grant.
type ClientConfig struct {
	// TokenURL is the token endpoint. It must use https, unless its host is
	// a loopback address or AllowHTTP is set.
	TokenURL string
	// ClientID and ClientSecret authenticate the client with HTTP Basic.
	ClientID, ClientSecret string
	// Scopes requests a subset of the client's scopes. Empty requests all.
	Scopes []string
	// AllowHTTP permits a plain http TokenURL, such as inside a service mesh
	// that encrypts traffic.
	AllowHTTP bool
	// Client performs token requests. Nil selects a client with a ten-second
	// timeout.
	Client *http.Client
	// Now supplies the current time. Nil uses time.Now.
	Now func() time.Time
}

const (
	tokenRequestTimeout = 10 * time.Second
	maxTokenResponse    = 1 << 20
)

// ClientCredentials returns a TokenSource that fetches and caches OAuth 2.0
// client credentials tokens, refreshing them shortly before expiration.
// Concurrent callers share one request and can cancel their waits independently.
func ClientCredentials(cfg ClientConfig) (TokenSource, error) {
	endpoint, err := url.Parse(cfg.TokenURL)
	if err != nil || !endpoint.IsAbs() || endpoint.Hostname() == "" {
		return nil, errors.New("seal: an absolute token URL with a host is required")
	}
	if endpoint.Scheme != "https" {
		host := endpoint.Hostname()
		ip, _ := netip.ParseAddr(host)
		if endpoint.Scheme != "http" || !(cfg.AllowHTTP || strings.EqualFold(host, "localhost") || ip.IsLoopback()) {
			return nil, errors.New("seal: the token URL must use HTTPS or explicitly permitted HTTP")
		}
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("seal: client ID and client secret are required")
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	for _, scope := range cfg.Scopes {
		if scope == "" || strings.ContainsFunc(scope, unicode.IsSpace) {
			return nil, errors.New("seal: scopes must be non-empty and contain no whitespace")
		}
	}
	if len(cfg.Scopes) != 0 {
		form.Set("scope", strings.Join(cfg.Scopes, " "))
	}
	client := http.Client{Timeout: tokenRequestTimeout}
	if cfg.Client != nil {
		client = *cfg.Client
	}
	// The configured endpoint must answer the request itself.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &credentialSource{
		request: &credentialRequest{
			endpoint: endpoint.String(), form: form.Encode(), id: url.QueryEscape(cfg.ClientID),
			secret: cfg.ClientSecret, client: &client,
		},
		now: cfg.Now,
	}, nil
}

type credentialSource struct {
	request *credentialRequest
	now     func() time.Time

	mu      sync.Mutex
	cached  *cachedToken
	refresh *credentialRefresh
}

type credentialRequest struct {
	endpoint, form, id, secret string
	client                     *http.Client
}

type cachedToken struct {
	value      string
	receivedAt time.Time
	lifetime   int64
	advance    time.Duration
}

func (t *cachedToken) validAt(now time.Time) bool {
	if t.lifetime <= math.MaxInt64/int64(time.Second) {
		return now.Sub(t.receivedAt) < time.Duration(t.lifetime)*time.Second
	}
	// A valid seconds value can exceed the range of a nanosecond duration.
	// Subtract Unix seconds using unsigned arithmetic to avoid overflow.
	seconds := uint64(now.Unix()) - uint64(t.receivedAt.Unix())
	return now.Before(t.receivedAt) || seconds < uint64(t.lifetime) ||
		seconds == uint64(t.lifetime) && now.Nanosecond() < t.receivedAt.Nanosecond()
}

type credentialRefresh struct {
	done  chan struct{}
	token *cachedToken
	err   error
}

func (s *credentialSource) Token(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	cached := s.cached
	if cached != nil && cached.validAt(s.now().Add(cached.advance)) {
		s.mu.Unlock()
		return cached.value, nil
	}
	call := s.refresh
	if call == nil {
		call = &credentialRefresh{done: make(chan struct{})}
		s.refresh = call
		go s.fetch(context.WithoutCancel(ctx), call, cached)
	}
	s.mu.Unlock()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-call.done:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if call.token != nil {
			return call.token.value, nil
		}
		if cached != nil && cached.validAt(s.now()) {
			return cached.value, nil
		}
		return "", call.err
	}
}

func (s *credentialSource) fetch(ctx context.Context, call *credentialRefresh, previous *cachedToken) {
	ctx, cancel := context.WithTimeout(ctx, tokenRequestTimeout)
	defer cancel()
	token, err := s.request.fetch(ctx, s.now, previous)
	s.mu.Lock()
	defer s.mu.Unlock()
	if token != nil {
		s.cached = token
	}
	call.token, call.err = token, err
	s.refresh = nil
	close(call.done)
}

type credentialResponse struct {
	Token       string `json:"access_token"`
	Type        string `json:"token_type"`
	Seconds     int64  `json:"expires_in"`
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (c *credentialRequest) fetch(ctx context.Context, now func() time.Time, previous *cachedToken) (*cachedToken, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(c.form))
	if err != nil {
		return nil, errors.New("seal: cannot create token request")
	}
	encodedSecret := url.QueryEscape(c.secret)
	req.SetBasicAuth(c.id, encodedSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("seal: token request failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponse+1))
	if err != nil {
		return nil, errors.New("seal: cannot read token response")
	}
	if len(body) > maxTokenResponse {
		return nil, errors.New("seal: token response exceeds 1 MiB")
	}
	var result credentialResponse
	jsonErr := json.Unmarshal(body, &result)
	if resp.StatusCode != http.StatusOK {
		if jsonErr != nil || result.Code == "" && result.Description == "" {
			return nil, fmt.Errorf("seal: token endpoint returned HTTP %d", resp.StatusCode)
		}
		secrets := []string{c.secret, encodedSecret, strings.TrimPrefix(req.Header.Get("Authorization"), "Basic "), result.Token}
		if previous != nil {
			secrets = append(secrets, previous.value)
		}
		parts := [2]string{result.Code, result.Description}
		for i, part := range parts {
			for _, secret := range secrets {
				if secret != "" {
					part = strings.ReplaceAll(part, secret, "[redacted]")
				}
			}
			parts[i] = part
		}
		return nil, fmt.Errorf("seal: token endpoint returned HTTP %d: %s", resp.StatusCode,
			strings.Trim(strings.Join(parts[:], " "), " "))
	}
	if jsonErr != nil || result.Token == "" || !strings.EqualFold(result.Type, "Bearer") || result.Seconds <= 0 {
		return nil, errors.New("seal: invalid client credentials token response")
	}
	advance := time.Duration(min(result.Seconds, 300)) * time.Second / 5
	return &cachedToken{value: result.Token, receivedAt: now(), lifetime: result.Seconds, advance: advance}, nil
}
