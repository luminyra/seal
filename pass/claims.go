package pass

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/luminyra/seal"
)

// The JWT claims that FromClaims reads besides the registered ones.
const (
	ClaimSession  = "sid"
	ClaimDevice   = "device_id"
	ClaimPlatform = "platform"
	ClaimRoles    = "roles"
	ClaimOrg      = "org_id"
	ClaimOrgRoles = "org_roles"
)

// FromClaims returns the identity in verified JWT claims: Issuer from iss,
// Subject from sub, App from the first aud value, Session from sid, Device
// from device_id or else sid, Platform from platform, Roles from roles, Org
// from org_id or else tid, OrgRoles from org_roles and Scopes from scope and
// scp. roles and org_roles may each be an array of strings or a
// space-separated string. AuthMethod is "jwt"; set ClientIP yourself. A
// claim of another JSON type is an error.
func FromClaims(c *seal.Claims) (Identity, error) {
	if c == nil {
		return Identity{}, errors.New("pass: no claims")
	}
	id := Identity{
		Issuer: c.Issuer, Subject: c.Subject, Org: c.Tenant,
		Scopes: slices.Clone(c.Scopes), AuthMethod: "jwt",
	}
	if len(c.Audience) > 0 {
		id.App = c.Audience[0]
	}
	for name, dst := range map[string]*string{
		ClaimSession: &id.Session, ClaimDevice: &id.Device, ClaimPlatform: &id.Platform, ClaimOrg: &id.Org,
	} {
		raw, ok := c.Raw[name]
		if !ok {
			continue
		}
		var v string
		if string(raw) == "null" || jsonv2.Unmarshal(raw, &v) != nil {
			return Identity{}, fmt.Errorf("pass: the %s claim is not a string", name)
		}
		if v != "" {
			*dst = v
		}
	}
	if id.Device == "" {
		id.Device = id.Session
	}
	var err error
	if id.Roles, err = stringList(c.Raw, ClaimRoles); err != nil {
		return Identity{}, err
	}
	if id.OrgRoles, err = stringList(c.Raw, ClaimOrgRoles); err != nil {
		return Identity{}, err
	}
	return id, nil
}

func stringList(raw map[string]json.RawMessage, name string) ([]string, error) {
	value, ok := raw[name]
	if !ok {
		return nil, nil
	}
	var list []string
	if len(value) > 0 && value[0] == '"' {
		var s string
		if err := jsonv2.Unmarshal(value, &s); err == nil {
			return strings.Fields(s), nil
		}
	} else if string(value) != "null" && jsonv2.Unmarshal(value, &list) == nil {
		return list, nil
	}
	return nil, fmt.Errorf("pass: the %s claim is not a string or an array of strings", name)
}

// Claims returns seal claims for id, so that seal.FromContext,
// seal.RequireScopes and seal.LogAttrs work in a service that trusts the
// gateway: Subject, Issuer, Scopes, Tenant from Org, Audience from App, and
// Raw holding the JWT claims FromClaims reads. They carry no validity
// times.
func (id Identity) Claims() *seal.Claims {
	c := &seal.Claims{
		Subject: id.Subject, Tenant: id.Org, Issuer: id.Issuer, Scopes: slices.Clone(id.Scopes),
		Raw: map[string]json.RawMessage{},
	}
	if id.App != "" {
		c.Audience = []string{id.App}
	}
	for name, v := range map[string]any{
		"iss": id.Issuer, "sub": id.Subject, "aud": id.App, ClaimSession: id.Session, ClaimDevice: id.Device,
		ClaimPlatform: id.Platform, ClaimOrg: id.Org, ClaimRoles: id.Roles, ClaimOrgRoles: id.OrgRoles,
		"scope": strings.Join(id.Scopes, " "),
	} {
		switch v := v.(type) {
		case string:
			if v == "" {
				continue
			}
		case []string:
			if len(v) == 0 {
				continue
			}
		}
		c.Raw[name], _ = jsonv2.Marshal(v)
	}
	return c
}
