package seal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const hmacSecret = "a shared request-signing secret of 32+ bytes"

func hmacKey() HMACKey {
	return HMACKey{ID: "partner-1", Secret: []byte(hmacSecret), Subject: "partner-7", Tenant: "store-7", Scopes: []string{"orders:write"}}
}

func hmacVerifier(t testing.TB, cfg HMACConfig) *HMACVerifier {
	t.Helper()
	if cfg.Keys == nil {
		cfg.Keys = StaticHMACKeys(hmacKey())
	}
	v, err := NewHMACVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The canonical form is part of the wire protocol: other languages must be
// able to build it from the documentation alone.
func TestHMACStringToSign(t *testing.T) {
	clk := newClock()
	signer := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Headers: []string{"Host", "Content-Type", "X-Request-Id"}, Now: clk.Now}
	req := httptest.NewRequest(http.MethodPost, "https://api.example/v1/orders%2Fx/a%20b?z=2&a=b%20c&z=1&e=", strings.NewReader(`{"sku":7}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add("X-Request-Id", " one ")
	req.Header.Add("X-Request-Id", "two")
	if err := signer.Sign(req); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(`{"sku":7}`))
	want := strings.Join([]string{
		"SEAL-HMAC-SHA256",
		"1800000000",
		"partner-1",
		"",
		"POST",
		"/v1/orders%2Fx/a%20b",
		"a=b+c&e=&z=2&z=1",
		"host;content-type;x-request-id",
		"host:api.example",
		"content-type:application/json",
		"x-request-id:one,two",
		hex.EncodeToString(digest[:]),
	}, "\n")
	mac := hmac.New(sha256.New, []byte(hmacSecret))
	mac.Write([]byte(want))
	header := "SEAL-HMAC-SHA256 Credential=partner-1, Timestamp=1800000000, SignedHeaders=host;content-type;x-request-id, Signature=" + hex.EncodeToString(mac.Sum(nil))
	if got := req.Header.Get("Authorization"); got != header {
		t.Fatalf("got  %s\nwant %s", got, header)
	}
	// The body can still be read, also again through GetBody.
	body, _ := io.ReadAll(req.Body)
	again, _ := req.GetBody()
	body2, _ := io.ReadAll(again)
	if string(body) != `{"sku":7}` || string(body2) != string(body) {
		t.Fatal(string(body), string(body2))
	}
}

func TestHMACRoundTripThroughServer(t *testing.T) {
	v := hmacVerifier(t, HMACConfig{Headers: []string{"host", "content-type"}, Nonces: NewNonceCache(0)})
	srv := httptest.NewServer(v.HTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := FromContext(r.Context())
		body, _ := io.ReadAll(r.Body)
		if err := RequireScopes(r.Context(), "orders:write"); err != nil {
			t.Error(err)
		}
		fmt.Fprintf(w, "%s %s %s", c.Subject, c.ID, body)
	})))
	defer srv.Close()
	client := &http.Client{Transport: &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Nonce: true, Base: srv.Client().Transport}}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("sku=7")
		}
		req, _ := http.NewRequestWithContext(t.Context(), method, srv.URL+"/v1/orders?b=2&a=1", body)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := "partner-7 partner-1 "
		if method == http.MethodPost {
			want += "sku=7"
		}
		if resp.StatusCode != 200 || string(got) != want {
			t.Fatal(resp.StatusCode, string(got))
		}
		if req.Header.Get("Authorization") != "" {
			t.Fatal("RoundTrip modified the caller's request")
		}
	}
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != HMACScheme {
		t.Fatal(resp.Status, resp.Header)
	}
}

func signed(t *testing.T, signer *HMACSigner, method, target, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if err := signer.Sign(req); err != nil {
		t.Fatal(err)
	}
	// The server sees a fresh body.
	req.Body = io.NopCloser(strings.NewReader(body))
	return req
}

func TestHMACVerifyRejections(t *testing.T) {
	clk := newClock()
	signer := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Now: clk.Now}
	expiring := hmacKey()
	expiring.ID, expiring.ExpiresAt = "expiring", clk.Now().Add(time.Hour)
	v := hmacVerifier(t, HMACConfig{Now: clk.Now, MaxBody: 16, Headers: []string{"host"}, Keys: StaticHMACKeys(hmacKey(), expiring)})
	check := func(name string, req *http.Request, want error) {
		t.Helper()
		_, err := v.AuthenticateRequest(req)
		if err != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	check("valid", signed(t, signer, "POST", "/orders?x=1", "body"), nil)

	tamper := func(name string, change func(*http.Request)) {
		t.Helper()
		req := signed(t, signer, "POST", "/orders?x=1", "body")
		change(req)
		check(name, req, ErrUnauthenticated)
	}
	tamper("method", func(r *http.Request) { r.Method = "PUT" })
	tamper("path", func(r *http.Request) { r.URL.Path = "/admin" })
	tamper("query", func(r *http.Request) { r.URL.RawQuery = "x=2" })
	tamper("bad query", func(r *http.Request) { r.URL.RawQuery = "x=%zz" })
	tamper("host", func(r *http.Request) { r.Host = "evil.example" })
	tamper("body", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("BODY")) })
	tamper("large body", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", 17))) })
	tamper("unreadable body", func(r *http.Request) { r.Body = io.NopCloser(failingReader{}) })
	tamper("content type", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })
	tamper("header line break", func(r *http.Request) { r.Header["Content-Type"] = []string{"a\nb"} })
	tamper("no header", func(r *http.Request) { r.Header.Del("Authorization") })
	tamper("two headers", func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) })
	tamper("signature", func(r *http.Request) {
		a := r.Header.Get("Authorization")
		r.Header.Set("Authorization", a[:len(a)-1]+map[bool]string{true: "0", false: "1"}[a[len(a)-1] != '0'])
	})
	tamper("unknown key", func(r *http.Request) {
		r.Header.Set("Authorization", strings.Replace(r.Header.Get("Authorization"), "partner-1", "partner-2", 1))
	})

	ahead := func(d time.Duration) *HMACSigner {
		return &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Now: func() time.Time { return clk.Now().Add(d) }}
	}
	check("ahead at the skew limit", signed(t, ahead(5*time.Minute), "GET", "/", ""), nil)
	check("from the future", signed(t, ahead(5*time.Minute+time.Second), "GET", "/", ""), ErrUnauthenticated)
	old := signed(t, signer, "GET", "/", "")
	clk.Add(5 * time.Minute)
	check("at the skew limit", old, nil)
	clk.Add(time.Second)
	check("too old", old, ErrUnauthenticated)
	clk.Add(-5*time.Minute - time.Second)

	noHost := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Headers: []string{"content-type"}, Now: clk.Now}
	check("required header unsigned", signed(t, noHost, "GET", "/", ""), ErrUnauthenticated)

	exp := &HMACSigner{KeyID: "expiring", Secret: []byte(hmacSecret), Now: clk.Now}
	check("before expiry", signed(t, exp, "GET", "/", ""), nil)
	clk.Add(time.Hour)
	check("expired key", signed(t, exp, "GET", "/", ""), ErrUnauthenticated)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

func TestParseHMACAuthorization(t *testing.T) {
	sig := strings.Repeat("ab", 32)
	good := "Credential=k, Timestamp=1800000000, SignedHeaders=host, Signature=" + sig
	if _, _, ok := parseHMACAuthorization(HMACScheme + " " + good); !ok {
		t.Fatal("valid field rejected")
	}
	if req, _, ok := parseHMACAuthorization("seal-hmac-sha256 Nonce=n1," + good); !ok || req.nonce != "n1" {
		t.Fatal("nonce")
	}
	for _, bad := range []string{
		"", HMACScheme, "Bearer " + good, HMACScheme + " " + good + ", Credential=k",
		HMACScheme + " " + good + ", Extra=1", HMACScheme + " " + good + ", junk",
		HMACScheme + " " + strings.Replace(good, "Credential=k", "Credential=a b", 1),
		HMACScheme + " " + strings.Replace(good, "Timestamp=1800000000", "Timestamp=-1", 1),
		HMACScheme + " " + strings.Replace(good, "Timestamp=1800000000", "Timestamp=x", 1),
		HMACScheme + " " + strings.Replace(good, "host", "Host", 1),
		HMACScheme + " " + strings.Replace(good, "host", "a b", 1),
		HMACScheme + " " + strings.Replace(good, sig, "abc", 1),
		HMACScheme + " " + strings.Replace(good, sig, sig[2:], 1),
		HMACScheme + " " + strings.Replace(good, ", Signature="+sig, "", 1),
		HMACScheme + " Nonce=a/b, " + good,
	} {
		if _, _, ok := parseHMACAuthorization(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHMACNonces(t *testing.T) {
	plain := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret)}
	nonced := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Nonce: true}
	v := hmacVerifier(t, HMACConfig{Nonces: NewNonceCache(0)})
	if _, err := v.AuthenticateRequest(signed(t, plain, "GET", "/", "")); err != ErrUnauthenticated {
		t.Fatal("accepted a signature without a nonce:", err)
	}
	req := signed(t, nonced, "GET", "/", "")
	replay := req.Clone(t.Context())
	if _, err := v.AuthenticateRequest(req); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AuthenticateRequest(replay); err != ErrUnauthenticated {
		t.Fatal("accepted a replay:", err)
	}
	// Without a nonce cache, replays within the window pass.
	open := hmacVerifier(t, HMACConfig{})
	for range 2 {
		if _, err := open.AuthenticateRequest(signed(t, plain, "GET", "/", "")); err != nil {
			t.Fatal(err)
		}
	}
	failing := hmacVerifier(t, HMACConfig{Nonces: failingNonces{}})
	if _, err := failing.AuthenticateRequest(signed(t, nonced, "GET", "/", "")); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatal(err)
	}
}

type failingNonces struct{}

func (failingNonces) Use(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("redis down")
}

func TestMemoryNonceCache(t *testing.T) {
	clk := newClock()
	c := NewNonceCache(2).(*memoryNonces)
	c.now = clk.Now
	use := func(nonce string, ttl time.Duration) (bool, error) {
		return c.Use(t.Context(), nonce, clk.Now().Add(ttl))
	}
	for _, step := range []struct {
		nonce string
		ttl   time.Duration
		fresh bool
		fails bool
	}{
		{"a", time.Minute, true, false},
		{"a", time.Minute, false, false},
		{"b", 2 * time.Minute, true, false},
		{"c", time.Minute, false, true}, // full of unexpired nonces
	} {
		fresh, err := use(step.nonce, step.ttl)
		if fresh != step.fresh || (err != nil) != step.fails {
			t.Fatalf("%s: %v %v", step.nonce, fresh, err)
		}
	}
	clk.Add(time.Minute)
	if fresh, err := use("c", time.Minute); !fresh || err != nil {
		t.Fatal("expired nonce not swept:", err)
	}
	if fresh, _ := use("a", time.Minute); fresh {
		t.Fatal("expired slot reused before sweep")
	}
}

// Expired nonces leave in expiry order, without a scan of the whole cache,
// and a nonce reused after it expired keeps its new entry.
func TestMemoryNonceCacheExpiryOrder(t *testing.T) {
	clk := newClock()
	c := NewNonceCache(3).(*memoryNonces)
	c.now = clk.Now
	use := func(nonce string, ttl time.Duration) bool {
		fresh, err := c.Use(t.Context(), nonce, clk.Now().Add(ttl))
		if err != nil {
			t.Fatal(nonce, err)
		}
		return fresh
	}
	use("short", time.Second)
	use("long", time.Hour)
	clk.Add(time.Second)
	if !use("short", time.Minute) {
		t.Fatal("expired nonce rejected")
	}
	use("other", time.Minute)
	if len(c.seen) != 3 || len(c.queue) != 3 {
		t.Fatal(len(c.seen), len(c.queue))
	}
	if use("short", time.Minute) {
		t.Fatal("reused nonce accepted")
	}
	clk.Add(time.Minute)
	use("next", time.Minute)
	if len(c.seen) != 2 || len(c.queue) != 2 {
		t.Fatal(len(c.seen), len(c.queue))
	}
}

func TestHMACKeyStoreLookups(t *testing.T) {
	signer := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret)}
	var calls atomic.Int32
	store := hmacStoreFunc(func(_ context.Context, id string) (*HMACKey, error) {
		calls.Add(1)
		switch id {
		case "partner-1":
			k := hmacKey()
			return &k, nil
		case "broken":
			return &HMACKey{ID: "broken", Secret: []byte("short"), Subject: "s"}, nil
		case "down":
			return nil, errors.New("database down")
		}
		return nil, ErrUnauthenticated
	})
	v := hmacVerifier(t, HMACConfig{Keys: store})
	for range 3 {
		if _, err := v.AuthenticateRequest(signed(t, signer, "GET", "/", "")); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
	for id, want := range map[string]error{"broken": ErrUnauthenticated, "nobody": ErrUnauthenticated, "down": ErrKeysUnavailable} {
		s := &HMACSigner{KeyID: id, Secret: []byte(hmacSecret)}
		if _, err := v.AuthenticateRequest(signed(t, s, "GET", "/", "")); !errors.Is(err, want) {
			t.Errorf("%s: %v", id, err)
		}
	}
	uncached := hmacVerifier(t, HMACConfig{Keys: store, CacheTTL: -1})
	before := calls.Load()
	for range 2 {
		if _, err := uncached.AuthenticateRequest(signed(t, signer, "GET", "/", "")); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != before+2 {
		t.Fatal(calls.Load() - before)
	}
	w := httptest.NewRecorder()
	v.HTTP(http.NotFoundHandler()).ServeHTTP(w, signed(t, &HMACSigner{KeyID: "down", Secret: []byte(hmacSecret)}, "GET", "/", ""))
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}

type hmacStoreFunc func(context.Context, string) (*HMACKey, error)

func (f hmacStoreFunc) HMACKey(ctx context.Context, id string) (*HMACKey, error) { return f(ctx, id) }

func TestHMACSignerErrorsAndRedirects(t *testing.T) {
	req := func() *http.Request { return httptest.NewRequest("GET", "/", nil) }
	for _, s := range []*HMACSigner{
		{KeyID: "", Secret: []byte(hmacSecret)},
		{KeyID: "a b", Secret: []byte(hmacSecret)},
		{KeyID: "k", Secret: []byte("short")},
		{KeyID: "k", Secret: []byte(hmacSecret), Headers: []string{"bad header"}},
	} {
		if err := s.Sign(req()); err == nil {
			t.Errorf("%+v signed", s)
		}
	}
	bad := req()
	bad.URL.RawQuery = "%zz"
	if err := (&HMACSigner{KeyID: "k", Secret: []byte(hmacSecret)}).Sign(bad); err == nil {
		t.Fatal("signed an invalid query")
	}
	broken := httptest.NewRequest("POST", "/", io.NopCloser(failingReader{}))
	if err := (&HMACSigner{KeyID: "k", Secret: []byte(hmacSecret)}).Sign(broken); err == nil {
		t.Fatal("signed an unreadable body")
	}
	noHeader := req()
	noHeader.Header = nil
	if err := (&HMACSigner{KeyID: "k", Secret: []byte(hmacSecret)}).Sign(noHeader); err != nil || noHeader.Header.Get("Authorization") == "" {
		t.Fatal(err)
	}
	failing := &HMACSigner{KeyID: "", Base: transport(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent an unsigned request")
		return nil, nil
	})}
	if _, err := failing.RoundTrip(httptest.NewRequest("POST", "http://a.example/", strings.NewReader("x"))); err == nil {
		t.Fatal("RoundTrip ignored the signing error")
	}

	var signedHosts []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			signedHosts = append(signedHosts, "other")
		}
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			signedHosts = append(signedHosts, "origin")
		}
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer origin.Close()
	client := &http.Client{Transport: &HMACSigner{KeyID: "k", Secret: []byte(hmacSecret)}}
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if strings.Join(signedHosts, ",") != "origin" {
		t.Fatal(signedHosts)
	}
}

func TestNewHMACVerifier(t *testing.T) {
	for _, tc := range []struct {
		cfg  HMACConfig
		want string
	}{
		{HMACConfig{Keys: nil}, "key store is required"},
		{HMACConfig{Keys: StaticHMACKeys(HMACKey{ID: "a b", Secret: []byte(hmacSecret), Subject: "s"})}, "invalid HMAC key ID"},
		{HMACConfig{Keys: StaticHMACKeys(HMACKey{ID: "k", Secret: []byte("short"), Subject: "s"})}, "shorter than 32 bytes"},
		{HMACConfig{Keys: StaticHMACKeys(HMACKey{ID: "k", Secret: []byte(hmacSecret)})}, "has no subject"},
		{HMACConfig{Skew: -1, Keys: StaticHMACKeys()}, "skew: must not be negative"},
	} {
		if _, err := NewHMACVerifier(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc.cfg, err)
		}
	}
}

func BenchmarkHMACVerify(b *testing.B) {
	v := hmacVerifier(b, HMACConfig{})
	signer := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret)}
	req := httptest.NewRequest(http.MethodPost, "/v1/orders?a=1&b=2", strings.NewReader(`{"sku":7}`))
	req.Header.Set("Content-Type", "application/json")
	if err := signer.Sign(req); err != nil {
		b.Fatal(err)
	}
	body := []byte(`{"sku":7}`)
	b.Run("Verify", func(b *testing.B) {
		for b.Loop() {
			req.Body = io.NopCloser(strings.NewReader(string(body)))
			if _, err := v.AuthenticateRequest(req); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Sign", func(b *testing.B) {
		for b.Loop() {
			req.Body = io.NopCloser(strings.NewReader(string(body)))
			if err := signer.Sign(req); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// lateBody runs arrive before its first byte is read, as a client that holds
// the body back does.
type lateBody struct {
	io.Reader
	arrive func()
}

func (b *lateBody) Read(p []byte) (int, error) {
	if b.arrive != nil {
		b.arrive()
		b.arrive = nil
	}
	return b.Reader.Read(p)
}

// nonceFunc is a NonceCache.
type nonceFunc func(nonce string, expires time.Time) (bool, error)

func (f nonceFunc) Use(_ context.Context, nonce string, expires time.Time) (bool, error) {
	return f(nonce, expires)
}

// A replay whose body, or whose way to the nonce cache, outlasts the window
// must not pass because the cache has forgotten the nonce by then.
func TestHMACReplayOutlastsWindow(t *testing.T) {
	const body = `{"sku":7}`
	clk := newClock()
	signer := &HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Nonce: true, Now: clk.Now}
	nonces := NewNonceCache(0).(*memoryNonces)
	nonces.now = clk.Now
	v := hmacVerifier(t, HMACConfig{Nonces: nonces, Now: clk.Now})
	first := httptest.NewRequest("POST", "http://api.example/pay", strings.NewReader(body))
	if err := signer.Sign(first); err != nil {
		t.Fatal(err)
	}
	replay := func(delay time.Duration) error {
		r := httptest.NewRequest("POST", "http://api.example/pay", &lateBody{strings.NewReader(body), func() { clk.Add(delay) }})
		r.Header.Set("Authorization", first.Header.Get("Authorization"))
		_, err := v.AuthenticateRequest(r)
		return err
	}
	if _, err := v.AuthenticateRequest(first); err != nil {
		t.Fatal(err)
	}
	clk.Add(5*time.Minute - time.Second)
	if err := replay(time.Second); err != ErrUnauthenticated {
		t.Fatal("accepted a replay at the last instant of the window:", err)
	}
	clk.Add(-time.Second)
	if err := replay(time.Minute); err != ErrUnauthenticated {
		t.Fatal("accepted a replay whose body came after the window:", err)
	}

	// Without a nonce cache too, the time counts once the body is there.
	plain := hmacVerifier(t, HMACConfig{Now: clk.Now})
	held := httptest.NewRequest("POST", "http://api.example/pay", strings.NewReader(body))
	if err := signer.Sign(held); err != nil {
		t.Fatal(err)
	}
	held.Body = io.NopCloser(&lateBody{strings.NewReader(body), func() { clk.Add(6 * time.Minute) }})
	if _, err := plain.AuthenticateRequest(held); err != ErrUnauthenticated {
		t.Fatal("accepted a body that came after the window:", err)
	}

	// The same while the nonce cache is slow to answer.
	slow := hmacVerifier(t, HMACConfig{Now: clk.Now, Nonces: nonceFunc(func(_ string, expires time.Time) (bool, error) {
		clk.Add(time.Hour)
		return true, nil // forgotten long ago
	})})
	late := httptest.NewRequest("GET", "http://api.example/", nil)
	if err := signer.Sign(late); err != nil {
		t.Fatal(err)
	}
	if _, err := slow.AuthenticateRequest(late); err != ErrUnauthenticated {
		t.Fatal("accepted a request that reached the nonce cache after the window:", err)
	}
}

// A signature stays unusable for as long as it is accepted, and longer.
func TestHMACNonceLifetime(t *testing.T) {
	clk := newClock()
	var kept time.Time
	v := hmacVerifier(t, HMACConfig{Now: clk.Now, Skew: time.Minute, Nonces: nonceFunc(func(_ string, expires time.Time) (bool, error) {
		kept = expires
		return true, nil
	})})
	r := httptest.NewRequest("GET", "http://api.example/", nil)
	if err := (&HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Nonce: true, Now: clk.Now}).Sign(r); err != nil {
		t.Fatal(err)
	}
	accepted := clk.Now().Add(time.Minute)
	if _, err := v.AuthenticateRequest(r); err != nil {
		t.Fatal(err)
	}
	if !kept.After(accepted.Add(time.Second)) {
		t.Fatalf("nonce kept until %s, signature accepted until %s", kept, accepted)
	}
}

// A key that expires while the body arrives no longer counts.
func TestHMACKeyExpiresDuringBody(t *testing.T) {
	clk := newClock()
	key := hmacKey()
	key.ExpiresAt = clk.Now().Add(time.Second)
	v := hmacVerifier(t, HMACConfig{Keys: StaticHMACKeys(key), Now: clk.Now})
	r := httptest.NewRequest("POST", "http://api.example/", &lateBody{strings.NewReader("x"), nil})
	if err := (&HMACSigner{KeyID: "partner-1", Secret: []byte(hmacSecret), Now: clk.Now}).Sign(r); err != nil {
		t.Fatal(err)
	}
	r.Body = io.NopCloser(&lateBody{strings.NewReader("x"), func() { clk.Add(time.Second) }})
	if _, err := v.AuthenticateRequest(r); err != ErrUnauthenticated {
		t.Fatal(err)
	}
}
