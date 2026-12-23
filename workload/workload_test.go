package workload_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/mint"
	"github.com/luminyra/seal"
	"github.com/luminyra/seal/workload"
)

// platform is a test authority and the files of the services it signed.
type platform struct {
	dir string
	ca  *mint.CA
}

func newPlatform(t *testing.T) *platform {
	t.Helper()
	ca, err := mint.NewCA("test platform")
	if err != nil {
		t.Fatal(err)
	}
	p := &platform{dir: t.TempDir(), ca: ca}
	if err := os.WriteFile(filepath.Join(p.dir, "ca.pem"), ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// config issues a certificate for service whose SPIFFE ID is id.
func (p *platform) config(t *testing.T, service, id string) workload.Config {
	t.Helper()
	pair, err := p.ca.Issue(mint.Leaf{Hosts: []string{service, "127.0.0.1", id}, TTL: 90 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(p.dir, service+".pem"), filepath.Join(p.dir, service+"-key.pem")
	if err := os.WriteFile(cert, pair.Cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pair.Key, 0o600); err != nil {
		t.Fatal(err)
	}
	return workload.Config{Enabled: true, TrustDomain: "test.internal", CertFile: cert, KeyFile: key, CAFile: filepath.Join(p.dir, "ca.pem"), ClientCerts: "require"}
}

func (p *platform) identity(t *testing.T, service string, edit func(*workload.Config)) *workload.Identity {
	t.Helper()
	cfg := p.config(t, service, workload.ID("test.internal", service))
	if edit != nil {
		edit(&cfg)
	}
	id, err := workload.New(cfg, service, nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// serve runs h on TLS with the identity of server.
func serve(t *testing.T, server *workload.Identity, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(server.HTTP(h))
	s.TLS = server.ServerTLS()
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func callerHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := workload.CallerOf(r.Context())
		if !ok {
			io.WriteString(w, "anonymous")
			return
		}
		via := ""
		if c.Certificate {
			via += "+cert"
		}
		if c.Token {
			via += "+token"
		}
		io.WriteString(w, c.Service+via+" "+r.Header.Get(workload.Header))
	})
}

// get calls url as the client and returns the status and body.
func get(t *testing.T, client *http.Client, url string, header string) (int, string, error) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", url, nil)
	if header != "" {
		req.Header.Set(workload.Header, header)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(body)), nil
}

func TestMutualTLS(t *testing.T) {
	p := newPlatform(t)
	ward := p.identity(t, "ward", func(c *workload.Config) { c.Callers = []string{"bell"} })
	bell := p.identity(t, "bell", nil)
	lark := p.identity(t, "lark", nil)
	if ward.ID() != "spiffe://test.internal/ward" || ward.Name() != "ward" {
		t.Fatal(ward.ID())
	}
	s := serve(t, ward, callerHandler())
	url := "https://127.0.0.1:" + s.URL[strings.LastIndex(s.URL, ":")+1:]

	if status, body, err := get(t, bell.HTTPClient("ward"), url, ""); err != nil || status != 200 || body != "bell+cert" {
		t.Fatal(status, body, err)
	}
	// Callers admits bell alone.
	if _, _, err := get(t, lark.HTTPClient("ward"), url, ""); err == nil {
		t.Fatal("lark was admitted")
	}
	// The server must be the service that the client means.
	if _, _, err := get(t, bell.HTTPClient("till"), url, ""); err == nil {
		t.Fatal("ward was taken for till")
	}
	// Without a certificate the handshake fails.
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if _, _, err := get(t, plain, url, ""); err == nil {
		t.Fatal("a caller without a certificate was admitted")
	}

	// With optional certificates, anonymous callers come in too.
	open := p.identity(t, "ward", func(c *workload.Config) { c.ClientCerts = "optional" })
	s2 := serve(t, open, callerHandler())
	if status, body, err := get(t, plain, s2.URL, ""); err != nil || status != 200 || body != "anonymous" {
		t.Fatal(status, body, err)
	}
	// Without a name to verify, an address is refused.
	if _, _, err := get(t, bell.HTTPClient(""), s2.URL, ""); err == nil {
		t.Fatal("a server was trusted without a name")
	}
}

func TestCertificateMustNameService(t *testing.T) {
	p := newPlatform(t)
	cfg := p.config(t, "ward", "spiffe://test.internal/bell")
	if _, err := workload.New(cfg, "ward", nil); err == nil {
		t.Fatal("a certificate of bell was taken for ward")
	}
	cfg = p.config(t, "other", "spiffe://elsewhere/other")
	if _, err := workload.New(cfg, "other", nil); err == nil {
		t.Fatal("a certificate of another trust domain was accepted")
	}
	if _, err := workload.New(p.config(t, "ward", workload.ID("test.internal", "ward")), "Bad Name", nil); err == nil {
		t.Fatal("an invalid service name was accepted")
	}
}

// issuer is a fake ward that issues service tokens.
type issuer struct {
	*httptest.Server
	signer *seal.Signer
	keys   *seal.KeyRing
	asked  chan string
}

func newIssuer(t *testing.T, server *workload.Identity) *issuer {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keys, err := seal.NewKeyRing(seal.SigningKey{Algorithm: "ES256", Signer: key})
	if err != nil {
		t.Fatal(err)
	}
	i := &issuer{keys: keys, asked: make(chan string, 10)}
	mux := http.NewServeMux()
	mux.Handle("GET "+workload.JWKSPath, keys.Handler(time.Minute))
	mux.HandleFunc("POST "+workload.TokenPath, func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		if secret != "s3cret" || r.FormValue("grant_type") != "client_credentials" {
			http.Error(w, `{"error":"invalid_client"}`, 401)
			return
		}
		i.asked <- r.FormValue("audience")
		token, err := i.signer.Sign(r.Context(), seal.Token{Subject: workload.ID("test.internal", id), Audience: []string{r.FormValue("audience")}})
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"`+token+`","token_type":"Bearer","expires_in":300}`)
	})
	s := httptest.NewUnstartedServer(mux)
	s.TLS = server.ServerTLS()
	s.StartTLS()
	t.Cleanup(s.Close)
	i.Server = s
	i.signer, err = seal.NewSigner(seal.SignerConfig{Issuer: "https://ward.test", Keys: keys, Type: seal.AccessTokenType})
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestServiceTokens(t *testing.T) {
	p := newPlatform(t)
	ward := p.identity(t, "ward", func(c *workload.Config) { c.ClientCerts = "optional" })
	fake := newIssuer(t, ward)
	port := fake.URL[strings.LastIndex(fake.URL, ":")+1:]
	tokens := func(secret string) func(*workload.Config) {
		return func(c *workload.Config) {
			c.ClientCerts = "optional"
			c.Tokens = workload.Tokens{
				Issuer: "https://ward.test", ClientSecret: secret, Service: "ward",
				TokenURL: "https://127.0.0.1:" + port + workload.TokenPath,
				JWKSURL:  "https://127.0.0.1:" + port + workload.JWKSPath,
			}
		}
	}
	coffer := p.identity(t, "coffer", tokens(""))
	bell := p.identity(t, "bell", tokens("s3cret"))
	s := serve(t, coffer, callerHandler())

	// A token alone proves the caller.
	anonymous := &http.Client{Transport: bell.Transport(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, "coffer")}
	status, body, err := get(t, anonymous, s.URL, "")
	if err != nil || status != 200 || body != "bell+token" {
		t.Fatal(status, body, err)
	}
	if got := <-fake.asked; got != "coffer" {
		t.Fatal("audience", got)
	}
	// Both proofs together.
	both := bell.HTTPClient("coffer")
	both.Transport = bell.Transport(both.Transport, "coffer")
	if status, body, err := get(t, both, s.URL, ""); err != nil || status != 200 || body != "bell+cert+token" {
		t.Fatal(status, body, err)
	}
	// The token stays at the origin that a redirect chain began at, whether
	// the transport or the caller set it, and each host called directly gets
	// it.
	seen := make(chan string, 1)
	record := func(w http.ResponseWriter, r *http.Request) { seen <- r.Header.Get(workload.Header) }
	second := httptest.NewServer(http.HandlerFunc(record))
	defer second.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/target", record)
	mux.Handle("/local", http.RedirectHandler("/target", http.StatusFound))
	mux.Handle("/remote", http.RedirectHandler(second.URL, http.StatusFound))
	first := httptest.NewServer(mux)
	defer first.Close()
	plain := &http.Client{Transport: bell.Transport(nil, "coffer")}
	for _, tc := range []struct {
		url, explicit string
		sent          bool
	}{
		{first.URL + "/target", "", true},
		{second.URL, "", true},
		{first.URL + "/local", "", true},
		{first.URL + "/remote", "", false},
		{first.URL + "/remote", "Bearer mine", false},
		{first.URL + "/local", "Bearer mine", true},
	} {
		if _, _, err := get(t, plain, tc.url, tc.explicit); err != nil {
			t.Fatal(err)
		}
		if got := <-seen; (got != "") != tc.sent {
			t.Errorf("%s with %q: got %q", tc.url, tc.explicit, got)
		}
	}
	// The scheme is case-insensitive.
	mine, _ := fake.signer.Sign(t.Context(), seal.Token{Subject: bell.ID(), Audience: []string{"coffer"}})
	if status, body, err := get(t, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}, s.URL, "bearer "+mine); err != nil || status != 200 || body != "bell+token" {
		t.Fatal(status, body, err)
	}
	// A token for another audience, or garbage, is refused.
	other, _ := fake.signer.Sign(t.Context(), seal.Token{Subject: bell.ID(), Audience: []string{"lark"}})
	for _, header := range []string{"Bearer " + other, "Bearer junk", "Basic x"} {
		if status, _, err := get(t, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}, s.URL, header); err != nil || status != 401 {
			t.Fatal(header, status, err)
		}
	}
	// A token of another service than the certificate is refused.
	lark, _ := fake.signer.Sign(t.Context(), seal.Token{Subject: workload.ID("test.internal", "lark"), Audience: []string{"coffer"}})
	if status, _, err := get(t, bell.HTTPClient("coffer"), s.URL, "Bearer "+lark); err != nil || status != 401 {
		t.Fatal(status, err)
	}
	// Callers applies to tokens as well.
	strict := p.identity(t, "coffer", func(c *workload.Config) { tokens("")(c); c.Callers = []string{"ward"} })
	s2 := serve(t, strict, callerHandler())
	if status, _, err := get(t, anonymous, s2.URL, ""); err != nil || status != 403 {
		t.Fatal(status, err)
	}
	// A service without a secret sends no tokens.
	if coffer.Tokens("ward") != nil || coffer.Credentials("ward") != nil {
		t.Fatal("coffer has tokens")
	}
	md, err := bell.Credentials("coffer").GetRequestMetadata(t.Context())
	if err != nil || !strings.HasPrefix(md[workload.MetadataKey], "Bearer ") || bell.Credentials("coffer").RequireTransportSecurity() {
		t.Fatal(md, err)
	}
}

func TestRequire(t *testing.T) {
	ctx := context.Background()
	if err := workload.Require(ctx); !errors.Is(err, seal.ErrUnauthenticated) {
		t.Fatal(err)
	}
	ctx = workload.WithCaller(ctx, workload.Caller{Service: "coffer"})
	if err := workload.Require(ctx, "coffer", "atoll"); err != nil {
		t.Fatal(err)
	}
	if err := workload.Require(ctx, "atoll"); !errors.Is(err, seal.ErrForbidden) {
		t.Fatal(err)
	}
}

func TestNil(t *testing.T) {
	id, err := workload.New(workload.Config{}, "ward", nil)
	if err != nil || id != nil {
		t.Fatal(id, err)
	}
	h := http.NotFoundHandler()
	if id.ServerTLS() != nil || id.ClientTLS("x") != nil || id.HTTPClient("x") != http.DefaultClient ||
		id.Tokens("x") != nil || id.Credentials("x") != nil || id.Name() != "" || id.ID() != "" ||
		id.Transport(nil, "x") != http.DefaultTransport {
		t.Fatal("a nil identity did something")
	}
	if got := id.HTTP(h); got == nil {
		t.Fatal("nil handler")
	}
	ctx, err := id.Authenticate(t.Context(), nil, "Bearer x")
	if err != nil || ctx != t.Context() {
		t.Fatal(err)
	}
	done, cancel := context.WithCancel(t.Context())
	cancel()
	if err := id.Run(done); err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	good := workload.Config{Enabled: true, TrustDomain: "a.b", CertFile: "c", KeyFile: "k", CAFile: "ca"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*workload.Config){
		func(c *workload.Config) { c.TrustDomain = "A..b" },
		func(c *workload.Config) { c.CertFile = "" },
		func(c *workload.Config) { c.ClientCerts = "maybe" },
		func(c *workload.Config) { c.ReloadInterval = -1 },
		func(c *workload.Config) { c.Callers = []string{"Bad"} },
		func(c *workload.Config) { c.Tokens.ClientSecret = "x" },
		func(c *workload.Config) { c.Tokens.Issuer = "http://ward" },
		func(c *workload.Config) { c.Tokens.Issuer = "https://ward"; c.Tokens.TokenURL = "ftp://x" },
	} {
		c := good
		edit(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	allowed := good
	allowed.Tokens = workload.Tokens{Issuer: "http://ward:8080", AllowHTTP: true}
	if err := allowed.Validate(); err != nil {
		t.Fatal(err)
	}
	// Without allow_http, plain http is for loopback addresses only, as in seal.
	for issuer, want := range map[string]bool{
		"http://localhost:8081": true, "http://127.0.0.1:8081": true, "http://[::1]:8081": true, "HTTPS://ward": true,
		"http://localhost.example": false, "http://10.0.0.1": false, "https://": false, "https://:443": false, "//ward": false, "ward": false,
	} {
		c := good
		c.Tokens.Issuer = issuer
		if err := c.Validate(); (err == nil) != want {
			t.Errorf("issuer %q: %v", issuer, err)
		}
	}
	if err := (workload.Config{TrustDomain: "!"}).Validate(); err != nil {
		t.Fatal("a disabled section is checked")
	}
}

func TestFailures(t *testing.T) {
	p := newPlatform(t)
	// A certificate without a SPIFFE ID names no service.
	cfg := p.config(t, "plain", "")
	pair, _ := p.ca.Issue(mint.Leaf{Hosts: []string{"plain"}, TTL: 90 * 24 * time.Hour})
	os.WriteFile(cfg.CertFile, pair.Cert, 0o600)
	os.WriteFile(cfg.KeyFile, pair.Key, 0o600)
	if _, err := workload.New(cfg, "plain", nil); err == nil {
		t.Fatal("a certificate without a SPIFFE ID was accepted")
	}
	broken := cfg
	broken.CertFile = filepath.Join(p.dir, "missing.pem")
	if _, err := workload.New(broken, "plain", nil); err == nil {
		t.Fatal("a missing certificate was accepted")
	}
	broken = p.config(t, "ward", workload.ID("test.internal", "ward"))
	broken.CAFile = filepath.Join(p.dir, "missing.pem")
	if _, err := workload.New(broken, "ward", nil); err == nil {
		t.Fatal("missing authorities were accepted")
	}
	invalid := p.config(t, "ward", workload.ID("test.internal", "ward"))
	invalid.ClientCerts = "never"
	if _, err := workload.New(invalid, "ward", nil); err == nil {
		t.Fatal("an invalid section was accepted")
	}
	var field interface {
		Field() string
		Unwrap() error
	}
	if err := invalid.Validate(); !errors.As(err, &field) || field.Field() != "client_certs" || field.Unwrap() == nil {
		t.Fatal(err)
	}

	// A client whose certificate names no service fails the handshake.
	ward := p.identity(t, "ward", nil)
	s := serve(t, ward, callerHandler())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, err := tls.X509KeyPair(pair.Cert, pair.Key)
			return &c, err
		},
	}}}
	if _, _, err := get(t, client, s.URL, ""); err == nil {
		t.Fatal("a certificate without a service was admitted")
	}

	// A wrong secret gets no token, over HTTP or gRPC.
	fake := newIssuer(t, p.identity(t, "ward", func(c *workload.Config) { c.ClientCerts = "optional" }))
	port := fake.URL[strings.LastIndex(fake.URL, ":")+1:]
	bell := p.identity(t, "bell", func(c *workload.Config) {
		c.Tokens = workload.Tokens{Issuer: "https://ward.test", ClientSecret: "wrong", Service: "ward",
			TokenURL: "https://127.0.0.1:" + port + workload.TokenPath}
	})
	if _, err := bell.Credentials("coffer").GetRequestMetadata(t.Context()); err == nil {
		t.Fatal("a token for a wrong secret")
	}
	rt := bell.Transport(nil, "coffer")
	req, _ := http.NewRequestWithContext(t.Context(), "POST", s.URL, strings.NewReader("body"))
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("a request went without its token")
	}
	// A request that has a token keeps it.
	req, _ = http.NewRequestWithContext(t.Context(), "GET", s.URL, nil)
	req.Header.Set(workload.Header, "Bearer mine")
	inner := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get(workload.Header) != "Bearer mine" {
			t.Error("the token was replaced")
		}
		return nil, errors.New("stop")
	})
	if _, err := bell.Transport(inner, "coffer").RoundTrip(req); err == nil || err.Error() != "stop" {
		t.Fatal(err)
	}

	// Run reloads until its context ends.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := ward.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
