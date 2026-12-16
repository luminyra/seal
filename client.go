package seal

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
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

// ClientConfig configures the OAuth 2.0 client credentials grant. Its tags
// let github.com/luminyra/conf and TOML decoders fill it; nest it in a
// service's configuration under env:"OAUTH" to read OAUTH_TOKEN_URL,
// OAUTH_CLIENT_SECRET and so on. Client and Now are set in code.
type ClientConfig struct {
	// TokenURL is the token endpoint. It must use https, unless its host is
	// a loopback address or AllowHTTP is set.
	TokenURL string `toml:"token_url" json:"token_url" env:"TOKEN_URL" required:"true" usage:"OAuth 2.0 token endpoint URL"`
	// ClientID authenticates the client with HTTP Basic.
	ClientID string `toml:"client_id" json:"client_id" env:"CLIENT_ID" required:"true" usage:"OAuth 2.0 client ID"`
	// ClientSecret authenticates the client with HTTP Basic.
	ClientSecret string `toml:"client_secret" json:"client_secret" env:"CLIENT_SECRET" required:"true" secret:"true" usage:"OAuth 2.0 client secret"`
	// Audience names the service the token is for, sent as the audience
	// parameter. Empty leaves the audience to the server.
	Audience string `toml:"audience" json:"audience" env:"AUDIENCE" usage:"service the token is for; empty for the server's default"`
	// Scopes requests a subset of the client's scopes. Empty requests all.
	Scopes []string `toml:"scopes" json:"scopes" env:"SCOPES" usage:"scopes to request; empty for all"`
	// AllowHTTP permits a plain http TokenURL, such as inside a service mesh
	// that encrypts traffic.
	AllowHTTP bool `toml:"allow_http" json:"allow_http" env:"ALLOW_HTTP" usage:"permit a plain http token URL"`
	// Client performs token requests. Nil selects a client with a ten-second
	// timeout. It is not configurable.
	Client *http.Client `toml:"-" json:"-"`
	// Now supplies the current time. Nil uses time.Now. It is not
	// configurable.
	Now func() time.Time `toml:"-" json:"-"`
}

// Validate reports each invalid setting named by its key, such as
// token_url, so that conf reports it as a field of its own. ClientCredentials
// applies the same checks.
func (cfg ClientConfig) Validate() error {
	var errs []error
	if endpoint, err := url.Parse(cfg.TokenURL); err != nil || !endpoint.IsAbs() || endpoint.Hostname() == "" {
		errs = append(errs, fieldError{"token_url", errors.New("an absolute URL with a host is required")})
	} else if !secureURL(endpoint, cfg.AllowHTTP) {
		errs = append(errs, fieldError{"token_url", errors.New("must use HTTPS or explicitly permitted HTTP")})
	}
	if cfg.ClientID == "" {
		errs = append(errs, fieldError{"client_id", errRequired})
	}
	if cfg.ClientSecret == "" {
		errs = append(errs, fieldError{"client_secret", errRequired})
	}
	if strings.ContainsFunc(cfg.Audience, unicode.IsSpace) {
		errs = append(errs, fieldError{"audience", errors.New("must contain no whitespace")})
	}
	for _, scope := range cfg.Scopes {
		if scope == "" || strings.ContainsFunc(scope, unicode.IsSpace) {
			errs = append(errs, fieldError{"scopes", errors.New("each scope must be non-empty and contain no whitespace")})
			break
		}
	}
	return errors.Join(errs...)
}

const (
	tokenRequestTimeout = 10 * time.Second
	maxTokenResponse    = 1 << 20
	maxTokenLifetime    = 24 * time.Hour
)

// ClientCredentials returns a TokenSource that fetches and caches OAuth 2.0
// client credentials tokens, refreshing them shortly before expiration, and
// at least once a day however long the server says they last. While the
// cached token is still valid, callers get it at once and the refresh runs in
// the background, retried at most every five seconds if it fails. Once it
// has expired, concurrent callers share one request and can cancel their
// waits independently.
func ClientCredentials(cfg ClientConfig) (TokenSource, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("seal: invalid client configuration: %w", err)
	}
	endpoint, _ := url.Parse(cfg.TokenURL)
	form := url.Values{"grant_type": {"client_credentials"}}
	if cfg.Audience != "" {
		form.Set("audience", cfg.Audience)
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

// secureURL reports whether u uses https, or http with a loopback host or
// allowHTTP set.
func secureURL(u *url.URL, allowHTTP bool) bool {
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	host := u.Hostname()
	ip, _ := netip.ParseAddr(host)
	return strings.EqualFold(u.Scheme, "http") && (allowHTTP || strings.EqualFold(host, "localhost") || ip.IsLoopback())
}

type credentialSource struct {
	request *credentialRequest
	now     func() time.Time

	mu      sync.Mutex
	cached  *cachedToken
	refresh *credentialRefresh
	retry   time.Time // earliest next early refresh after a failure
}

type credentialRequest struct {
	endpoint, form, id, secret string
	client                     *http.Client
}

type cachedToken struct {
	value     string
	expiresAt time.Time
	advance   time.Duration
}

func (t *cachedToken) validAt(now time.Time) bool { return now.Before(t.expiresAt) }

type credentialRefresh struct {
	done  chan struct{}
	token *cachedToken
	err   error
}

// credentialRetryDelay is the pause after a failed refresh while the cached
// token is still valid, so a slow or failing token endpoint is not asked on
// every request.
const credentialRetryDelay = 5 * time.Second

func (s *credentialSource) Token(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	now := s.now()
	cached := s.cached
	if cached != nil && cached.validAt(now.Add(cached.advance)) {
		s.mu.Unlock()
		return cached.value, nil
	}
	valid := cached != nil && cached.validAt(now)
	call := s.refresh
	if call == nil && (!valid || !now.Before(s.retry)) {
		call = &credentialRefresh{done: make(chan struct{})}
		s.refresh = call
		go s.fetch(context.WithoutCancel(ctx), call, cached)
	}
	s.mu.Unlock()
	// Within the refresh window the cached token is still good: refresh in
	// the background rather than make the caller wait for the endpoint.
	if valid {
		return cached.value, nil
	}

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
	} else {
		s.retry = s.now().Add(credentialRetryDelay)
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
	// A day at most keeps the arithmetic in range for any expires_in.
	lifetime := time.Duration(min(result.Seconds, int64(maxTokenLifetime/time.Second))) * time.Second
	advance := min(lifetime/5, time.Minute)
	return &cachedToken{value: result.Token, expiresAt: now().Add(lifetime), advance: advance}, nil
}
