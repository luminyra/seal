package seal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
)

// MTLSConfig configures MTLS. Its tags let github.com/luminyra/conf and YAML
// decoders fill it; nest it in a service's configuration under env:"MTLS" to
// read MTLS_ALLOW.
type MTLSConfig struct {
	// Allow lists the accepted client identities, each a kind and a
	// path.Match pattern: "uri:", "dns:", "email:" or "cn:" followed by a
	// pattern for a URI, DNS or email subject alternative name or the
	// subject common name, such as "dns:*.orders.internal" or
	// "cn:billing". An entry starting with "spiffe://" is a URI pattern,
	// such as "spiffe://prod.example/ns/*/sa/orders". In a pattern, "*"
	// matches any run of characters other than "/".
	Allow []string `yaml:"allow" json:"allow" env:"ALLOW" required:"true" usage:"accepted client identities, such as spiffe://example.org/ns/*/sa/orders or dns:*.internal"`
	// Scopes grants scopes to the clients matching an Allow entry, keyed by
	// the entry. A client gets the scopes of every entry it matches. It is
	// read from files only, not from the environment.
	Scopes map[string][]string `yaml:"scopes" json:"scopes" env:"-" usage:"scopes granted per Allow entry"`
}

type mtlsPattern struct {
	entry, kind, pattern string
	scopes               []string
}

// Validate reports each invalid setting named by its key, such as allow,
// so that conf reports it as a field of its own. NewMTLS applies the same
// checks.
func (cfg MTLSConfig) Validate() error {
	_, err := cfg.patterns()
	return err
}

func (cfg MTLSConfig) patterns() ([]mtlsPattern, error) {
	var errs []error
	if len(cfg.Allow) == 0 {
		errs = append(errs, fieldError{"allow", errRequired})
	}
	patterns := make([]mtlsPattern, 0, len(cfg.Allow))
	for _, entry := range cfg.Allow {
		kind, pattern, _ := strings.Cut(entry, ":")
		if strings.HasPrefix(entry, "spiffe://") {
			kind, pattern = "uri", entry
		}
		if _, err := path.Match(pattern, ""); err != nil || pattern == "" || !slices.Contains([]string{"uri", "dns", "email", "cn"}, kind) {
			errs = append(errs, fieldError{"allow", fmt.Errorf("invalid entry %q", entry)})
			continue
		}
		patterns = append(patterns, mtlsPattern{entry: entry, kind: kind, pattern: pattern, scopes: slices.Clone(cfg.Scopes[entry])})
	}
	for entry := range cfg.Scopes {
		if !slices.Contains(cfg.Allow, entry) {
			errs = append(errs, fieldError{"scopes", fmt.Errorf("entry %q is not in allow", entry)})
		}
	}
	return patterns, errors.Join(errs...)
}

// MTLS authenticates clients by the certificate they presented in a mutual
// TLS handshake, which the server must have verified: set tls.Config
// ClientAuth to tls.RequireAndVerifyClientCert, or VerifyClientCertIfGiven,
// and ClientCAs to the trusted roots. It is safe for concurrent use.
type MTLS struct {
	allow []mtlsPattern
}

// NewMTLS validates cfg and constructs an MTLS authenticator.
func NewMTLS(cfg MTLSConfig) (*MTLS, error) {
	patterns, err := cfg.patterns()
	if err != nil {
		return nil, fmt.Errorf("seal: invalid mTLS configuration: %w", err)
	}
	return &MTLS{allow: patterns}, nil
}

// Identify returns the claims of the verified client certificate in state,
// the leaf of its first verified chain. Subject is its first SPIFFE ID,
// otherwise its first URI, DNS name or email address, otherwise its subject
// common name. Issuer is the issuer distinguished name, ID the serial
// number in hexadecimal, NotBefore and ExpiresAt the validity of the
// certificate and Scopes those of the Allow entries it matches. Raw is nil.
//
// Without a verified chain, or a usable subject, it returns
// ErrUnauthenticated; for a certificate that matches no Allow entry, an
// error matching ErrForbidden. Pass the state that a gRPC server gets from
// credentials.TLSInfo here.
func (m *MTLS) Identify(state *tls.ConnectionState) (*Claims, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil, ErrUnauthenticated
	}
	leaf := state.VerifiedChains[0][0]
	var uris []string
	for _, u := range leaf.URIs {
		uris = append(uris, u.String())
	}
	var subject string
	if i := slices.IndexFunc(leaf.URIs, func(u *url.URL) bool { return strings.EqualFold(u.Scheme, "spiffe") }); i >= 0 {
		subject = uris[i]
	} else {
		subject = firstNonEmpty(uris, leaf.DNSNames, leaf.EmailAddresses, []string{leaf.Subject.CommonName})
	}
	if subject == "" {
		return nil, ErrUnauthenticated
	}
	var scopes []string
	matched := false
	for _, p := range m.allow {
		if p.matches(leaf, uris) {
			matched = true
			scopes = append(scopes, p.scopes...)
		}
	}
	if !matched {
		return nil, fmt.Errorf("%w: client certificate not allowed", ErrForbidden)
	}
	slices.Sort(scopes)
	return &Claims{
		Subject: subject, Issuer: leaf.Issuer.String(), ID: leaf.SerialNumber.Text(16),
		NotBefore: leaf.NotBefore, ExpiresAt: leaf.NotAfter, Scopes: slices.Compact(scopes),
	}, nil
}

func firstNonEmpty(lists ...[]string) string {
	for _, list := range lists {
		for _, s := range list {
			if s != "" {
				return s
			}
		}
	}
	return ""
}

func (p mtlsPattern) matches(leaf *x509.Certificate, uris []string) bool {
	var names []string
	switch p.kind {
	case "uri":
		names = uris
	case "dns":
		names = leaf.DNSNames
	case "email":
		names = leaf.EmailAddresses
	default:
		names = []string{leaf.Subject.CommonName}
	}
	return slices.ContainsFunc(names, func(name string) bool {
		ok, _ := path.Match(p.pattern, name)
		return ok && name != ""
	})
}

// AuthenticateTLS returns a context carrying the claims of the client
// certificate in state, as Identify reports them.
func (m *MTLS) AuthenticateTLS(ctx context.Context, state *tls.ConnectionState) (context.Context, error) {
	claims, err := m.Identify(state)
	if err != nil {
		slog.DebugContext(ctx, "mTLS authentication failed", "error", err)
		return ctx, err
	}
	return withIdentity(ctx, claims, ""), nil
}

// AuthenticateRequest authenticates the client certificate of the TLS
// connection that r arrived on.
func (m *MTLS) AuthenticateRequest(r *http.Request) (context.Context, error) {
	return m.AuthenticateTLS(r.Context(), r.TLS)
}

// HTTP requires an allowed client certificate and passes its claims to
// next. It responds 401 when the request has no verified certificate and 403
// when the certificate matches no Allow entry.
func (m *MTLS) HTTP(next http.Handler) http.Handler {
	return Authenticated(m, "", next)
}
