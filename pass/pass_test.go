package pass

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/seal"
)

var (
	secretA = []byte("gateway secret A, 32 or more bytes long")
	secretB = []byte("gateway secret B, 32 or more bytes long")
	now     = time.Unix(1_800_000_000, 0)
)

func clock() time.Time { return now }

func full() Identity {
	return Identity{
		Issuer: "https://ward.example", Subject: "user-7", App: "chat", Session: "s-1", Device: "d-1",
		Platform: "ios", Roles: []string{"admin", "member"}, Org: "org-3", OrgRoles: []string{"owner"},
		Scopes: []string{"chat:read", "chat:write"}, AuthMethod: "jwt", ClientIP: "203.0.113.9",
	}
}

func newSigner(t *testing.T, secret []byte) *Signer {
	t.Helper()
	s, err := NewSigner(SignerConfig{Secret: secret, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newVerifier(t *testing.T, secrets ...[]byte) *Verifier {
	t.Helper()
	v, err := NewVerifier(VerifierConfig{Secrets: secrets, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestUnsignedRoundTrip(t *testing.T) {
	for _, c := range []Carrier{HeaderCarrier(http.Header{}), MapCarrier{}} {
		c.Set("identity-subject", "forged")
		c.Set("Identity-Future-Field", "forged")
		c.Set("Content-Type", "text/plain")
		if err := Write(c, full()); err != nil {
			t.Fatal(err)
		}
		got, err := Read(c)
		if err != nil || !reflect.DeepEqual(got, full()) {
			t.Fatalf("%T: %+v %v", c, got, err)
		}
		if c.Get("Identity-Future-Field") != "" || c.Get("Content-Type") != "text/plain" {
			t.Fatalf("%T: stripped the wrong headers", c)
		}
		if c.Get(HeaderSignature) != "" {
			t.Fatal("Write signed")
		}
		if c.Get(HeaderRoles) != "admin member" {
			t.Fatal(c.Get(HeaderRoles))
		}
	}
	empty := MapCarrier{}
	if err := Write(empty, Identity{Subject: "u"}); err != nil || len(empty) != 1 {
		t.Fatal(empty, err)
	}
	if id, err := Read(MapCarrier{}); err != nil || !reflect.DeepEqual(id, Identity{}) {
		t.Fatal(id, err)
	}
}

func TestStrip(t *testing.T) {
	h := http.Header{"Identity-Subject": {"a"}, "Identity-": {"b"}, "Identity": {"c"}, "Identit": {"d"}, "X-Identity-Subject": {"e"}}
	Strip(HeaderCarrier(h))
	if len(h) != 3 || h.Get("Identity") != "c" || h.Get("X-Identity-Subject") != "e" {
		t.Fatal(h)
	}
	// Keys that code wrote to the map directly may not be canonical.
	h = http.Header{"identity-subject": {"a"}, "Identity-Subject": {"b"}, "IDENTITY-x": {"c"}, "other": {"d"}}
	Strip(HeaderCarrier(h))
	if len(h) != 1 || h["other"] == nil {
		t.Fatal(h)
	}
	m := MapCarrier{"IDENTITY-SUBJECT": "a", "identity-org": "b", "Other": "c"}
	Strip(m)
	if len(m) != 1 || m["Other"] != "c" {
		t.Fatal(m)
	}
}

func TestInvalidValues(t *testing.T) {
	for _, change := range []func(*Identity){
		func(id *Identity) { id.Subject = "a\nb" },
		func(id *Identity) { id.Subject = " padded" },
		func(id *Identity) { id.Issuer = "tab\t" },
		func(id *Identity) { id.ClientIP = "del\x7f" },
		func(id *Identity) { id.Roles = []string{"two words"} },
		func(id *Identity) { id.Scopes = []string{""} },
		func(id *Identity) { id.OrgRoles = []string{"x\r"} },
	} {
		id := full()
		change(&id)
		h := http.Header{"Identity-Subject": {"forged"}}
		if err := Write(HeaderCarrier(h), id); !errors.Is(err, ErrInvalid) || len(h) != 0 {
			t.Errorf("%+v: %v, headers %v", id, err, h)
		}
		if err := newSigner(t, secretA).Write(HeaderCarrier(h), id); !errors.Is(err, ErrInvalid) || len(h) != 0 {
			t.Errorf("signed %+v: %v, headers %v", id, err, h)
		}
	}
	for _, c := range []Carrier{
		HeaderCarrier{"Identity-Subject": {"a", "b"}},
		MapCarrier{"Identity-Subject": "a", "identity-subject": "b"},
		MapCarrier{"Identity-Roles": "a  b"},
		MapCarrier{"Identity-Scopes": "a\tb"},
	} {
		if _, err := Read(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v: %v", c, err)
		}
		if _, err := newVerifier(t, secretA).Read(c); !errors.Is(err, seal.ErrUnauthenticated) || !errors.Is(err, ErrInvalid) {
			t.Errorf("verified %v: %v", c, err)
		}
	}
	// Non-ASCII text passes as it is.
	id := Identity{Subject: "用户-7", Platform: "web"}
	m := MapCarrier{}
	if err := Write(m, id); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(m); err != nil || !reflect.DeepEqual(got, id) {
		t.Fatal(got, err)
	}
}

func TestSignedRoundTrip(t *testing.T) {
	v := newVerifier(t, secretA)
	for _, c := range []Carrier{HeaderCarrier(http.Header{}), MapCarrier{}} {
		if err := newSigner(t, secretA).Write(c, full()); err != nil {
			t.Fatal(err)
		}
		got, err := v.Read(c)
		if err != nil || !reflect.DeepEqual(got, full()) {
			t.Fatalf("%T: %+v %v", c, got, err)
		}
	}
	// A signature over an empty identity is valid too.
	m := MapCarrier{}
	if err := newSigner(t, secretA).Write(m, Identity{}); err != nil {
		t.Fatal(err)
	}
	if id, err := v.Read(m); err != nil || !reflect.DeepEqual(id, Identity{}) {
		t.Fatal(id, err)
	}
}

// The signature format is a contract with services in other languages.
func TestSignatureVector(t *testing.T) {
	m := MapCarrier{}
	if err := newSigner(t, secretA).Write(m, full()); err != nil {
		t.Fatal(err)
	}
	message := "SEAL-IDENTITY-V1\n1800000000\nhttps://ward.example\nuser-7\nchat\ns-1\nd-1\nios\nadmin member\norg-3\nowner\nchat:read chat:write\njwt\n203.0.113.9"
	mac := hmac.New(sha256.New, secretA)
	mac.Write([]byte(message))
	want := "t=1800000000,v1=" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if got := m[HeaderSignature]; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	m = MapCarrier{}
	if err := newSigner(t, secretA).Write(m, Identity{Subject: "u"}); err != nil {
		t.Fatal(err)
	}
	mac = hmac.New(sha256.New, secretA)
	mac.Write([]byte("SEAL-IDENTITY-V1\n1800000000\n\nu\n\n\n\n\n\n\n\n\n\n"))
	if got := m[HeaderSignature]; got != "t=1800000000,v1="+base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatal(got)
	}
}

func TestSignatureRejections(t *testing.T) {
	signed := func() MapCarrier {
		m := MapCarrier{}
		if err := newSigner(t, secretA).Write(m, full()); err != nil {
			t.Fatal(err)
		}
		return m
	}
	v := newVerifier(t, secretA)
	sig := signed()[HeaderSignature]
	_, mac, _ := strings.Cut(sig, ",v1=")
	for name, change := range map[string]func(MapCarrier){
		"missing":         func(m MapCarrier) { delete(m, HeaderSignature) },
		"tampered":        func(m MapCarrier) { m[HeaderSubject] = "user-8" },
		"removed":         func(m MapCarrier) { delete(m, HeaderClientIP) },
		"list order":      func(m MapCarrier) { m[HeaderRoles] = "member admin" },
		"moved value":     func(m MapCarrier) { m[HeaderRoles] = ""; m[HeaderOrgRoles] = "admin member owner" },
		"other time":      func(m MapCarrier) { m[HeaderSignature] = "t=1800000001,v1=" + mac },
		"no time":         func(m MapCarrier) { m[HeaderSignature] = "v1=" + mac },
		"no mac":          func(m MapCarrier) { m[HeaderSignature] = "t=1800000000" },
		"bad time":        func(m MapCarrier) { m[HeaderSignature] = "t=x,v1=" + mac },
		"negative time":   func(m MapCarrier) { m[HeaderSignature] = "t=-1,v1=" + mac },
		"bad mac":         func(m MapCarrier) { m[HeaderSignature] = "t=1800000000,v1=***" },
		"short mac":       func(m MapCarrier) { m[HeaderSignature] = "t=1800000000,v1=AAAA" },
		"unknown version": func(m MapCarrier) { m[HeaderSignature] = "t=1800000000,v2=" + mac },
		"twice":           func(m MapCarrier) { m[HeaderSignature] = sig + ",t=1800000000" },
		"no equals":       func(m MapCarrier) { m[HeaderSignature] = sig + ",x" },
		"duplicate":       func(m MapCarrier) { m["identity-signature"] = sig },
	} {
		m := signed()
		change(m)
		if _, err := v.Read(m); !errors.Is(err, seal.ErrUnauthenticated) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := signed()
	m[HeaderSignature] = " t=1800000000 , v1=" + mac + " "
	if _, err := v.Read(m); err != nil {
		t.Fatal("spaces around parts:", err)
	}
	if _, err := newVerifier(t, secretB).Read(signed()); !errors.Is(err, seal.ErrUnauthenticated) {
		t.Fatal("accepted another secret's signature")
	}
}

func TestSkewAndRotation(t *testing.T) {
	m := MapCarrier{}
	if err := newSigner(t, secretA).Write(m, full()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		skew   time.Duration
		offset time.Duration
		ok     bool
	}{
		{0, time.Minute, true}, {0, -time.Minute, true}, {0, time.Minute + time.Second, false},
		{0, -time.Minute - time.Second, false}, {5 * time.Minute, 4 * time.Minute, true},
	} {
		v, err := NewVerifier(VerifierConfig{Secrets: [][]byte{secretA}, Skew: tc.skew, Now: func() time.Time { return now.Add(tc.offset) }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Read(m); (err == nil) != tc.ok {
			t.Errorf("skew %v offset %v: %v", tc.skew, tc.offset, err)
		}
	}
	both := newVerifier(t, secretB, secretA)
	for _, secret := range [][]byte{secretA, secretB} {
		m := MapCarrier{}
		if err := newSigner(t, secret).Write(m, full()); err != nil {
			t.Fatal(err)
		}
		if _, err := both.Read(m); err != nil {
			t.Fatal(err)
		}
	}
	v, err := NewVerifier(VerifierConfig{Secrets: [][]byte{secretA}})
	if err != nil {
		t.Fatal(err)
	}
	m = MapCarrier{}
	s, _ := NewSigner(SignerConfig{Secret: secretA})
	if err := s.Write(m, full()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Read(m); err != nil {
		t.Fatal("default clocks:", err)
	}
}

func TestConfig(t *testing.T) {
	if _, err := NewSigner(SignerConfig{Secret: secretA[:31]}); err == nil {
		t.Error("accepted a short secret")
	}
	for _, cfg := range []VerifierConfig{
		{}, {Secrets: [][]byte{secretA, secretA[:31]}}, {Secrets: [][]byte{secretA}, Skew: -1},
	} {
		if _, err := NewVerifier(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	secret := slices.Clone(secretA)
	s := newSigner(t, secret)
	v := newVerifier(t, secret)
	secret[0] ^= 1
	m := MapCarrier{}
	if err := s.Write(m, full()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Read(m); err != nil {
		t.Fatal("the secret was not copied")
	}
}

func TestAuthenticateRequest(t *testing.T) {
	v := newVerifier(t, secretA)
	handler := v.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := FromContext(r.Context())
		claims, _ := seal.FromContext(r.Context())
		if !ok || id.Subject != "user-7" || claims.Subject != "user-7" || claims.Tenant != "org-3" {
			t.Error("identity missing from the context")
		}
		if err := seal.RequireScopes(r.Context(), "chat:write"); err != nil {
			t.Error(err)
		}
		if err := seal.RequireScopes(r.Context(), "admin:all"); !errors.Is(err, seal.ErrForbidden) {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		id     Identity
		sign   bool
		status int
	}{
		{full(), true, http.StatusNoContent},
		{full(), false, http.StatusUnauthorized},
		{Identity{App: "chat"}, true, http.StatusUnauthorized},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		var err error
		if tc.sign {
			err = newSigner(t, secretA).Write(HeaderCarrier(r.Header), tc.id)
		} else {
			err = Write(HeaderCarrier(r.Header), tc.id)
		}
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%+v signed %v: %d", tc.id, tc.sign, w.Code)
		}
	}
	if _, ok := FromContext(t.Context()); ok {
		t.Fatal("identity in an empty context")
	}
}

func TestFromClaims(t *testing.T) {
	raw := func(fields string) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte("{"+fields+"}"), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	c := &seal.Claims{
		Issuer: "https://ward.example", Subject: "user-7", Audience: []string{"chat", "other"}, Tenant: "tenant-1",
		Scopes: []string{"chat:read", "chat:write"},
		Raw:    raw(`"sid":"s-1","device_id":"d-1","platform":"ios","roles":["admin","member"],"org_id":"org-3","org_roles":"owner"`),
	}
	id, err := FromClaims(c)
	want := full()
	want.ClientIP = ""
	if err != nil || !reflect.DeepEqual(id, want) {
		t.Fatalf("%+v %v", id, err)
	}
	// Device falls back to the session, Org to the tenant.
	c = &seal.Claims{Subject: "u", Tenant: "tenant-1", Raw: raw(`"sid":"s-2","device_id":"","org_id":""`)}
	if id, err := FromClaims(c); err != nil || id.Device != "s-2" || id.Org != "tenant-1" || id.App != "" || id.Roles != nil {
		t.Fatalf("%+v %v", id, err)
	}
	for _, fields := range []string{`"sid":1`, `"device_id":null`, `"roles":{}`, `"org_roles":null`, `"roles":[1]`} {
		if _, err := FromClaims(&seal.Claims{Subject: "u", Raw: raw(fields)}); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
	if _, err := FromClaims(nil); err == nil {
		t.Fatal("accepted nil claims")
	}
}

func TestIdentityClaims(t *testing.T) {
	c := full().Claims()
	if c.Subject != "user-7" || c.Issuer != "https://ward.example" || c.Tenant != "org-3" ||
		!slices.Equal(c.Audience, []string{"chat"}) || !slices.Equal(c.Scopes, full().Scopes) {
		t.Fatalf("%+v", c)
	}
	back, err := FromClaims(c)
	want := full()
	want.ClientIP = ""
	if err != nil || !reflect.DeepEqual(back, want) {
		t.Fatalf("%+v %v", back, err)
	}
	if c := (Identity{Subject: "u"}).Claims(); len(c.Raw) != 1 || c.Audience != nil {
		t.Fatalf("%+v", c)
	}
}
