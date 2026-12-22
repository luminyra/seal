// Package pass carries a caller's verified identity from a gateway to the
// services behind it, in headers that the gateway signs and the services
// check.
//
// A gateway authenticates the caller, builds an Identity (FromClaims turns
// verified JWT claims into one), deletes any identity headers the caller
// sent and writes its own with a Signer. A service reads them with a
// Verifier, which checks an HMAC-SHA256 signature over every identity header
// and a timestamp with a secret it shares with the gateway, so it trusts the
// identity without verifying the token again. The same headers travel over
// HTTP (HeaderCarrier) and in message headers such as NATS's (MapCarrier).
package pass

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Prefix starts the name of every identity header. Strip deletes every
// header that starts with it, including names pass does not know.
const Prefix = "Identity-"

// The identity headers. Lists hold their items separated by one space.
const (
	HeaderIssuer     = "Identity-Issuer"
	HeaderSubject    = "Identity-Subject"
	HeaderApp        = "Identity-App"
	HeaderSession    = "Identity-Session"
	HeaderDevice     = "Identity-Device"
	HeaderPlatform   = "Identity-Platform"
	HeaderRoles      = "Identity-Roles"
	HeaderOrg        = "Identity-Org"
	HeaderOrgRoles   = "Identity-Org-Roles"
	HeaderScopes     = "Identity-Scopes"
	HeaderAuthMethod = "Identity-Auth-Method"
	HeaderClientIP   = "Identity-Client-Ip"
	// HeaderSignature carries "t=<Unix seconds>,v1=<signature>", written by
	// a Signer and checked by a Verifier.
	HeaderSignature = "Identity-Signature"
)

// Identity is who made a request, as the gateway established it. Every
// field is optional; an empty one is not sent.
type Identity struct {
	// Issuer is the issuer that vouched for the caller, such as a JWT's iss.
	Issuer string
	// Subject identifies the caller, such as a JWT's sub.
	Subject string
	// App is the application the credential was issued for, such as a
	// JWT's aud.
	App string
	// Session is the sign-in session, such as a JWT's sid.
	Session string
	// Device identifies the caller's device or installation.
	Device string
	// Platform is the client platform, such as ios, android or web.
	Platform string
	// Roles are the caller's roles in App.
	Roles []string
	// Org is the organization the caller acts in.
	Org string
	// OrgRoles are the caller's roles in Org.
	OrgRoles []string
	// Scopes are the granted OAuth scopes.
	Scopes []string
	// AuthMethod is how the gateway authenticated the caller, such as jwt,
	// api_key, hmac, mtls or introspection.
	AuthMethod string
	// ClientIP is the address of the client as the gateway saw it.
	ClientIP string
}

// ErrInvalid reports an identity value that headers cannot carry: one with
// a control character or surrounding whitespace, or a list item that is
// empty or contains whitespace.
var ErrInvalid = errors.New("pass: invalid identity value")

// field is one identity header and its value in an Identity.
type field struct {
	name   string
	scalar func(*Identity) *string
	list   func(*Identity) *[]string
}

// fields lists the identity headers in the order the signature covers them.
// Never reorder it: that would change every signature.
var fields = []field{
	{name: HeaderIssuer, scalar: func(id *Identity) *string { return &id.Issuer }},
	{name: HeaderSubject, scalar: func(id *Identity) *string { return &id.Subject }},
	{name: HeaderApp, scalar: func(id *Identity) *string { return &id.App }},
	{name: HeaderSession, scalar: func(id *Identity) *string { return &id.Session }},
	{name: HeaderDevice, scalar: func(id *Identity) *string { return &id.Device }},
	{name: HeaderPlatform, scalar: func(id *Identity) *string { return &id.Platform }},
	{name: HeaderRoles, list: func(id *Identity) *[]string { return &id.Roles }},
	{name: HeaderOrg, scalar: func(id *Identity) *string { return &id.Org }},
	{name: HeaderOrgRoles, list: func(id *Identity) *[]string { return &id.OrgRoles }},
	{name: HeaderScopes, list: func(id *Identity) *[]string { return &id.Scopes }},
	{name: HeaderAuthMethod, scalar: func(id *Identity) *string { return &id.AuthMethod }},
	{name: HeaderClientIP, scalar: func(id *Identity) *string { return &id.ClientIP }},
}

// encode returns the header value of each field, in the order of fields.
func (id Identity) encode() ([]string, error) {
	values := make([]string, len(fields))
	for i, f := range fields {
		if f.scalar != nil {
			v := *f.scalar(&id)
			if !validValue(v) {
				return nil, fmt.Errorf("%w: %s", ErrInvalid, f.name)
			}
			values[i] = v
			continue
		}
		items := *f.list(&id)
		for _, item := range items {
			if item == "" || strings.ContainsRune(item, ' ') || !validValue(item) {
				return nil, fmt.Errorf("%w: %s", ErrInvalid, f.name)
			}
		}
		values[i] = strings.Join(items, " ")
	}
	return values, nil
}

// decode reads the header value of each field from c.
func decode(c Carrier) (Identity, []string, error) {
	var id Identity
	values := make([]string, len(fields))
	for i, f := range fields {
		v := c.Get(f.name)
		if !validValue(v) {
			return Identity{}, nil, fmt.Errorf("%w: %s", ErrInvalid, f.name)
		}
		values[i] = v
		if f.scalar != nil {
			*f.scalar(&id) = v
			continue
		}
		if v != "" {
			items := strings.Split(v, " ")
			if strings.Contains(v, "  ") {
				return Identity{}, nil, fmt.Errorf("%w: %s", ErrInvalid, f.name)
			}
			*f.list(&id) = items
		}
	}
	return id, values, nil
}

// validValue reports whether a header carries v unchanged: no control
// characters and no surrounding whitespace, which receivers trim.
func validValue(v string) bool {
	for i := range len(v) {
		if b := v[i]; b < ' ' || b == 0x7f {
			return false
		}
	}
	return strings.TrimSpace(v) == v
}

// Strip deletes every header whose name starts with Prefix. A gateway calls
// it on each inbound request, so that a caller cannot pose as anyone; Write
// and Signer.Write call it themselves.
func Strip(c Carrier) {
	for _, key := range c.Keys() {
		if len(key) >= len(Prefix) && strings.EqualFold(key[:len(Prefix)], Prefix) {
			c.Del(key)
		}
	}
}

// Write strips c and writes the headers of id, unsigned. Use it only where
// the network already ensures that nothing but the gateway reaches the
// service; otherwise use a Signer. On ErrInvalid, c is stripped and nothing
// is written.
func Write(c Carrier, id Identity) error {
	_, err := write(c, id)
	return err
}

func write(c Carrier, id Identity) ([]string, error) {
	Strip(c)
	values, err := id.encode()
	if err != nil {
		return nil, err
	}
	for i, v := range values {
		if v != "" {
			c.Set(fields[i].name, v)
		}
	}
	return values, nil
}

// Read returns the identity in the headers of c without checking a
// signature: it trusts whoever sent them. Use a Verifier unless the network
// ensures that only the gateway reaches the service. Read rejects a value
// that Write could not have written, such as a header sent twice, with
// ErrInvalid.
func Read(c Carrier) (Identity, error) {
	id, _, err := decode(c)
	return id, err
}

type identityKey struct{}

// WithIdentity returns ctx carrying id.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// FromContext returns the identity that WithIdentity or
// Verifier.AuthenticateRequest attached to ctx.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// Carrier is a set of headers that pass reads and writes. HeaderCarrier
// adapts http.Header and MapCarrier a map such as dove.Message.Headers.
type Carrier interface {
	// Get returns the value of the named header, or "" when there is none.
	Get(name string) string
	// Set replaces the named header with value.
	Set(name, value string)
	// Del deletes the named header.
	Del(name string)
	// Keys lists the header names present.
	Keys() []string
}

// HeaderCarrier adapts an http.Header.
type HeaderCarrier http.Header

// Get returns the value of the named header. A header present more than
// once returns its values joined by line feeds, which Read and
// Verifier.Read reject, so that a duplicate cannot pick which value counts.
func (h HeaderCarrier) Get(name string) string {
	return strings.Join(http.Header(h).Values(name), "\n")
}

// Set replaces the named header with value.
func (h HeaderCarrier) Set(name, value string) { http.Header(h).Set(name, value) }

// Del deletes the named header in any case, including a key that was stored
// without http.Header's canonical form.
func (h HeaderCarrier) Del(name string) {
	for k := range h {
		if strings.EqualFold(k, name) {
			delete(h, k)
		}
	}
}

// Keys lists the header names present.
func (h HeaderCarrier) Keys() []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	return keys
}

// MapCarrier adapts a map of single-valued headers whose names may be in
// any case, such as dove.Message.Headers. Names compare case-insensitively.
type MapCarrier map[string]string

// Get returns the value of the named header. Several keys that differ only
// in case return their values joined by line feeds, which Read and
// Verifier.Read reject.
func (m MapCarrier) Get(name string) string {
	var values []string
	for k, v := range m {
		if strings.EqualFold(k, name) {
			values = append(values, v)
		}
	}
	return strings.Join(values, "\n")
}

// Set replaces the named header, in any case, with value under name.
func (m MapCarrier) Set(name, value string) {
	m.Del(name)
	m[name] = value
}

// Del deletes the named header in any case.
func (m MapCarrier) Del(name string) {
	for k := range m {
		if strings.EqualFold(k, name) {
			delete(m, k)
		}
	}
}

// Keys lists the header names present.
func (m MapCarrier) Keys() []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
