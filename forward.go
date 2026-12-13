package seal

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
)

type forwardedTokens struct {
	fallback TokenSource
}

// Forward returns a TokenSource that supplies the bearer token used to
// authenticate the current request, and asks fallback when there is none.
// A nil fallback reports ErrUnauthenticated.
//
// The token goes on unchanged, so the downstream service accepts it only if
// it trusts the same issuer and finds its own audience in the token: issue
// tokens whose aud lists every service they may reach, or use a
// ClientCredentials source for calls that act as the service itself.
func Forward(fallback TokenSource) TokenSource {
	return forwardedTokens{fallback: fallback}
}

func (f forwardedTokens) Token(ctx context.Context) (string, error) {
	if id, _ := ctx.Value(claimsKey{}).(*identity); id != nil && id.token != "" {
		return id.token, nil
	}
	if f.fallback == nil {
		return "", ErrUnauthenticated
	}
	return f.fallback.Token(ctx)
}

// Transport is an http.RoundTripper that sets the Authorization header from
// Source on requests that do not already have one.
//
// A request that follows a redirect gets the token only if it has the same
// scheme and host, port included, as the request that began the redirect
// chain. This is stricter than [http.Client], which keeps an explicit
// Authorization header on redirects to subdomains, so a redirect to another
// host, port or scheme, including from https to http, never receives it.
type Transport struct {
	// Base performs the request. Nil uses http.DefaultTransport.
	Base http.RoundTripper
	// Source supplies the bearer token when the request needs one.
	// A nil Source reports ErrUnauthenticated for those requests.
	Source TokenSource
}

// RoundTrip sends r, adding an Authorization header to a copy when needed.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Authorization") {
			return base.RoundTrip(r)
		}
	}
	if !sameOrigin(r) {
		return base.RoundTrip(r)
	}
	var token string
	err := error(ErrUnauthenticated)
	if t.Source != nil {
		token, err = t.Source.Token(r.Context())
	}
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	clone := r.Clone(r.Context())
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	clone.Header.Set("Authorization", "Bearer "+token)
	return base.RoundTrip(clone)
}

// sameOrigin reports whether r began its redirect chain, or has the scheme
// and host of the request that did.
func sameOrigin(r *http.Request) bool {
	first := r
	for first.Response != nil && first.Response.Request != nil {
		first = first.Response.Request
	}
	return first == r || strings.EqualFold(first.URL.Scheme, r.URL.Scheme) && origin(first.URL) == origin(r.URL)
}

// origin returns the lowercase host and port of u, filling in the default
// port of its scheme.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// LogAttrs returns the user.id and tenant.id attributes of the verified
// claims in ctx, each only when it is not empty, or nil. Pass it to
// obs.NewHandler.
func LogAttrs(ctx context.Context) []slog.Attr {
	claims, ok := FromContext(ctx)
	if !ok {
		return nil
	}
	var attrs []slog.Attr
	if claims.Subject != "" {
		attrs = append(attrs, slog.String("user.id", claims.Subject))
	}
	if claims.Tenant != "" {
		attrs = append(attrs, slog.String("tenant.id", claims.Tenant))
	}
	return attrs
}
