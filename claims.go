package seal

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/luminyra/coll"
	"github.com/luminyra/fp"
)

// Claims contains the verified identity, validity interval, and authorization data.
type Claims struct {
	// Subject is the sub claim. It is never empty unless
	// VerifierConfig.AllowEmptySubject is set.
	Subject string
	// Tenant is the tid claim: the tenant the subject acts in. Empty when
	// the token has none.
	Tenant string
	// Issuer identifies the trusted issuer.
	Issuer string
	// Audience lists the token recipients.
	Audience []string
	// ExpiresAt is the required expiration time.
	ExpiresAt time.Time
	// NotBefore is the optional start of validity.
	NotBefore time.Time
	// IssuedAt is the optional issue time.
	IssuedAt time.Time
	// ID is the jti claim.
	ID string
	// Scopes combines scp and scope, each a space-separated string or an
	// array of strings.
	Scopes []string
	// Raw retains every original claim.
	Raw map[string]json.RawMessage
}

// identityMember is a string claim and the field of Claims that holds it.
type identityMember struct {
	name  string
	field *string
}

// identityMembers lists the string identity claims of c. An array, unlike
// a map literal, costs no allocation on every verification.
func identityMembers(c *Claims) [4]identityMember {
	return [4]identityMember{{"iss", &c.Issuer}, {"sub", &c.Subject}, {"tid", &c.Tenant}, {"jti", &c.ID}}
}

func (v *Verifier) claims(payload []byte) (*Claims, error) {
	var c Claims
	if err := jsonv2.Unmarshal(payload, &c.Raw); err != nil || c.Raw == nil {
		return nil, errors.New("invalid claims object")
	}
	for _, m := range identityMembers(&c) {
		if raw, ok := c.Raw[m.name]; ok && (string(raw) == "null" || jsonv2.Unmarshal(raw, m.field) != nil) {
			return nil, errors.New("invalid identity claim")
		}
	}
	for _, name := range []string{"scp", "scope"} {
		scopes, err := scopeList(c.Raw[name])
		if err != nil {
			return nil, err
		}
		c.Scopes = append(c.Scopes, scopes...)
	}
	if c.Issuer != v.cfg.Issuer {
		return nil, errors.New("unexpected issuer")
	}
	if c.Subject == "" && !v.cfg.AllowEmptySubject {
		return nil, errors.New("missing subject")
	}
	raw := c.Raw["aud"]
	if len(raw) > 0 && raw[0] == '"' {
		var single string
		if err := jsonv2.Unmarshal(raw, &single); err != nil {
			return nil, errors.New("invalid audience")
		}
		c.Audience = []string{single}
	} else if err := jsonv2.Unmarshal(raw, &c.Audience); err != nil {
		return nil, errors.New("invalid audience")
	}
	if len(coll.Intersect(c.Audience, v.cfg.Audience)) == 0 {
		return nil, errors.New("unexpected audience")
	}

	exp, err := numericDate(c.Raw["exp"])
	if err != nil {
		return nil, err
	}
	iat, err := numericDate(c.Raw["iat"])
	if err != nil {
		return nil, err
	}
	nbf, err := numericDate(c.Raw["nbf"])
	if err != nil {
		return nil, err
	}
	c.ExpiresAt, c.IssuedAt, c.NotBefore = exp.OrZero(), iat.OrZero(), nbf.OrZero()
	now := v.cfg.Now()
	if exp.IsNone() || !now.Before(c.ExpiresAt.Add(v.cfg.Leeway)) {
		return nil, errors.New("missing expiration or expired token")
	}
	if c.NotBefore.After(now.Add(v.cfg.Leeway)) || c.IssuedAt.After(now.Add(v.cfg.Leeway)) {
		return nil, errors.New("token not yet valid")
	}
	return &c, nil
}

// scopeList reads a scope claim written either as one space-separated
// string, as OAuth 2.0 does, or as an array of strings. A missing claim has
// no scopes; any other JSON value is invalid.
func scopeList(raw json.RawMessage) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) > 0 && raw[0] == '"' {
		var list string
		if err := jsonv2.Unmarshal(raw, &list); err != nil {
			return nil, errors.New("invalid scope claim")
		}
		return strings.Fields(list), nil
	}
	var scopes []string
	if string(raw) == "null" || jsonv2.Unmarshal(raw, &scopes) != nil {
		return nil, errors.New("invalid scope claim")
	}
	return scopes, nil
}

func numericDate(raw json.RawMessage) (fp.Option[time.Time], error) {
	if raw == nil {
		return fp.None[time.Time](), nil
	}
	var seconds float64
	if string(raw) == "null" || jsonv2.Unmarshal(raw, &seconds) != nil || math.Abs(seconds) >= 1<<62 {
		return fp.None[time.Time](), errors.New("invalid numeric date")
	}
	whole, fraction := math.Modf(seconds)
	return fp.Some(time.Unix(int64(whole), int64(fraction*float64(time.Second))).UTC()), nil
}
