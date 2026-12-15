package seal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t testing.TB) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key}
}

// issue returns a client certificate with the given common name and SANs:
// entries with "://" are URIs, with "@" emails, the others DNS names.
func (ca *testCA) issue(t testing.TB, cn string, sans ...string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xbeef), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour).Truncate(time.Second),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	for _, san := range sans {
		switch {
		case strings.Contains(san, "://"):
			u, _ := url.Parse(san)
			tmpl.URIs = append(tmpl.URIs, u)
		case strings.Contains(san, "@"):
			tmpl.EmailAddresses = append(tmpl.EmailAddresses, san)
		default:
			tmpl.DNSNames = append(tmpl.DNSNames, san)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// state returns the connection state of a server that verified cert.
func state(cert tls.Certificate, ca *testCA) *tls.ConnectionState {
	return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert.Leaf, ca.cert}}}
}

func newMTLS(t testing.TB, cfg MTLSConfig) *MTLS {
	t.Helper()
	m, err := NewMTLS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMTLSIdentify(t *testing.T) {
	ca := newTestCA(t)
	m := newMTLS(t, MTLSConfig{
		Allow: []string{"spiffe://prod.example/ns/*/sa/orders", "dns:*.billing.internal", "cn:legacy", "email:ops@example.com", "uri:https://partners.example/*"},
		Scopes: map[string][]string{
			"spiffe://prod.example/ns/*/sa/orders": {"orders:write", "orders:read"},
			"dns:*.billing.internal":               {"billing:read"},
			"uri:https://partners.example/*":       {"orders:read"},
		},
	})
	for _, tc := range []struct {
		name    string
		cert    tls.Certificate
		subject string
		scopes  string
		err     error
	}{
		{"spiffe", ca.issue(t, "orders", "https://partners.example/acme", "spiffe://prod.example/ns/shop/sa/orders", "orders.internal"), "spiffe://prod.example/ns/shop/sa/orders", "orders:read,orders:write", nil},
		{"unmatched SPIFFE", ca.issue(t, "x", "spiffe://dev.example/untrusted", "api.billing.internal"), "api.billing.internal", "billing:read", nil},
		{"dns", ca.issue(t, "billing", "api.billing.internal"), "api.billing.internal", "billing:read", nil},
		{"cn", ca.issue(t, "legacy"), "legacy", "", nil},
		{"email", ca.issue(t, "", "ops@example.com"), "ops@example.com", "", nil},
		{"uri", ca.issue(t, "", "https://partners.example/acme"), "https://partners.example/acme", "orders:read", nil},
		{"spiffe of another trust domain", ca.issue(t, "orders", "spiffe://dev.example/ns/shop/sa/orders"), "", "", ErrForbidden},
		{"star does not cross slashes", ca.issue(t, "x", "spiffe://prod.example/ns/a/b/sa/orders"), "", "", ErrForbidden},
		{"dns pattern against the cn", ca.issue(t, "api.billing.internal"), "", "", ErrForbidden},
		{"no subject", ca.issue(t, ""), "", "", ErrUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := m.Identify(state(tc.cert, ca))
			if !errors.Is(err, tc.err) {
				t.Fatal(err)
			}
			if err != nil {
				return
			}
			if c.Subject != tc.subject || strings.Join(c.Scopes, ",") != tc.scopes || c.ID != "beef" || !c.ExpiresAt.Equal(tc.cert.Leaf.NotAfter) || c.Issuer != "CN=Test CA" {
				t.Fatalf("%+v", c)
			}
		})
	}
	for _, s := range []*tls.ConnectionState{nil, {}, {VerifiedChains: [][]*x509.Certificate{{}}}} {
		if _, err := m.Identify(s); err != ErrUnauthenticated {
			t.Errorf("%+v: %v", s, err)
		}
	}
}

func TestMTLSOverTLS(t *testing.T) {
	ca := newTestCA(t)
	m := newMTLS(t, MTLSConfig{Allow: []string{"spiffe://prod.example/ns/shop/sa/*"}})
	srv := httptest.NewUnstartedServer(m.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := FromContext(r.Context())
		fmt.Fprint(w, c.Subject)
	})))
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	srv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	srv.StartTLS()
	defer srv.Close()
	get := func(cert *tls.Certificate) (int, string) {
		t.Helper()
		tr := srv.Client().Transport.(*http.Transport).Clone()
		if cert != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	allowed := ca.issue(t, "orders", "spiffe://prod.example/ns/shop/sa/orders")
	if code, body := get(&allowed); code != 200 || body != "spiffe://prod.example/ns/shop/sa/orders" {
		t.Fatal(code, body)
	}
	other := ca.issue(t, "orders", "spiffe://prod.example/ns/dev/sa/orders")
	if code, _ := get(&other); code != 403 {
		t.Fatal(code)
	}
	if code, _ := get(nil); code != 401 {
		t.Fatal(code)
	}
	// AuthenticateTLS attaches no bearer token to forward.
	ctx, err := m.AuthenticateTLS(t.Context(), state(allowed, ca))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Forward(nil).Token(ctx); err != ErrUnauthenticated {
		t.Fatal(err)
	}
}

func TestNewMTLS(t *testing.T) {
	for _, tc := range []struct {
		cfg  MTLSConfig
		want string
	}{
		{MTLSConfig{}, "allow: required"},
		{MTLSConfig{Allow: []string{"orders"}}, `invalid entry "orders"`},
		{MTLSConfig{Allow: []string{"ip:10.0.0.1"}}, "invalid entry"},
		{MTLSConfig{Allow: []string{"dns:"}}, "invalid entry"},
		{MTLSConfig{Allow: []string{"dns:[x"}}, "invalid entry"},
		{MTLSConfig{Allow: []string{"cn:a"}, Scopes: map[string][]string{"cn:b": {"s"}}}, `scopes: entry "cn:b" is not in allow`},
	} {
		if _, err := NewMTLS(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc.cfg, err)
		}
	}
}

func BenchmarkMTLSIdentify(b *testing.B) {
	ca := newTestCA(b)
	m := newMTLS(b, MTLSConfig{Allow: []string{"spiffe://prod.example/ns/*/sa/orders"}})
	s := state(ca.issue(b, "orders", "spiffe://prod.example/ns/shop/sa/orders"), ca)
	for b.Loop() {
		if _, err := m.Identify(s); err != nil {
			b.Fatal(err)
		}
	}
}
