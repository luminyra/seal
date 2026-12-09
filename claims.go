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
	// Subject is the sub claim.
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
	// Scopes combines scope (space-separated) and scp (array).
	Scopes []string
	// Raw retains every original claim.
	Raw map[string]json.RawMessage
}

func (v *Verifier) claims(payload []byte) (*Claims, error) {
	var c Claims
	if err := jsonv2.Unmarshal(payload, &c.Raw); err != nil || c.Raw == nil {
		return nil, errors.New("invalid claims object")
	}
	var scope string
	for name, field := range map[string]any{
		"iss": &c.Issuer, "sub": &c.Subject, "tid": &c.Tenant, "jti": &c.ID, "scope": &scope, "scp": &c.Scopes,
	} {
		if raw, ok := c.Raw[name]; ok && (string(raw) == "null" || jsonv2.Unmarshal(raw, field) != nil) {
			return nil, errors.New("invalid identity or scope claim")
		}
	}
	if c.Issuer != v.cfg.Issuer {
		return nil, errors.New("unexpected issuer")
	}
	c.Scopes = append(c.Scopes, strings.Fields(scope)...)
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
