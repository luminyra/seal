// Package origin tells which URLs may be sent credentials or be trusted for
// keys, and whether a redirected request may still carry the credentials
// meant for the origin that its redirect chain began at.
package origin

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// Same reports whether r began its redirect chain, or has the scheme
// and host of the request that did.
func Same(r *http.Request) bool {
	first := r
	for first.Response != nil && first.Response.Request != nil {
		first = first.Response.Request
	}
	return first == r || strings.EqualFold(first.URL.Scheme, r.URL.Scheme) && hostPort(first.URL) == hostPort(r.URL)
}

// hostPort returns the lowercase host and port of u, filling in the default
// port of its scheme.
func hostPort(u *url.URL) string {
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

// Secure reports whether u uses https, or http with a loopback host or
// allowHTTP set.
func Secure(u *url.URL, allowHTTP bool) bool {
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	host := u.Hostname()
	ip, _ := netip.ParseAddr(host)
	return strings.EqualFold(u.Scheme, "http") && (allowHTTP || strings.EqualFold(host, "localhost") || ip.IsLoopback())
}
