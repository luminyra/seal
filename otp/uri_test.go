package otp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestURIFormatAndParse(t *testing.T) {
	secret := []byte("12345678901234567890")
	totp, err := NewTOTP(TOTPConfig{})
	if err != nil {
		t.Fatal(err)
	}

	// Default TOTP omits default algorithm/digits/period and encodes spaces as %20.
	raw, err := totp.URI(secret, "Luminyra Cloud", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(raw, '+') {
		t.Fatalf("URI must encode spaces as %%20, not '+': %s", raw)
	}
	if strings.Contains(raw, "algorithm=") || strings.Contains(raw, "digits=") || strings.Contains(raw, "period=") {
		t.Fatalf("default params should be omitted: %s", raw)
	}
	parsed, err := ParseURI(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Type != TypeTOTP || parsed.Issuer != "Luminyra Cloud" || parsed.Account != "alice@example.com" ||
		!bytes.Equal(parsed.Secret, secret) || parsed.Algorithm != SHA1 || parsed.Digits != 6 || parsed.Period != 30*time.Second {
		t.Fatalf("unexpected parsed URI: %+v", parsed)
	}

	// Non-default TOTP preserves algorithm, digits and period.
	custom, err := NewTOTP(TOTPConfig{Algorithm: SHA256, Digits: 8, Period: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	rawCustom, err := custom.URI(secret, "Luminyra", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	parsedCustom, err := ParseURI(rawCustom)
	if err != nil {
		t.Fatal(err)
	}
	if parsedCustom.Algorithm != SHA256 || parsedCustom.Digits != 8 || parsedCustom.Period != time.Minute {
		t.Fatalf("unexpected custom URI: %+v", parsedCustom)
	}

	// HOTP includes counter (including 0) and round-trips.
	hotp, err := NewHOTP(HOTPConfig{Algorithm: SHA512, Digits: 8})
	if err != nil {
		t.Fatal(err)
	}
	rawHOTP, err := hotp.URI(secret, 42, "Luminyra", "carol@example.com")
	if err != nil {
		t.Fatal(err)
	}
	parsedHOTP, err := ParseURI(rawHOTP)
	if err != nil {
		t.Fatal(err)
	}
	if parsedHOTP.Type != TypeHOTP || parsedHOTP.Counter != 42 || parsedHOTP.Algorithm != SHA512 || parsedHOTP.Digits != 8 {
		t.Fatalf("unexpected HOTP URI: %+v", parsedHOTP)
	}

	// Without issuer.
	rawNoIssuer, err := (URI{Account: "alice@example.com", Secret: secret}).Format()
	if err != nil {
		t.Fatal(err)
	}
	parsedNoIssuer, err := ParseURI(rawNoIssuer)
	if err != nil || parsedNoIssuer.Issuer != "" || parsedNoIssuer.Account != "alice@example.com" {
		t.Fatalf("no issuer: %+v, %v", parsedNoIssuer, err)
	}

	// ParseURI tolerates issuer only in label, issuer only in query, lowercase/hyphenated algorithms, and whitespace after ':'.
	for _, tc := range []struct {
		uri        string
		wantIssuer string
		wantAcc    string
		wantAlg    Algorithm
	}{
		{
			uri:        "otpauth://totp/Example:%20alice@example.com?secret=JBSWY3DPEHPK3PXP&algorithm=sha-256",
			wantIssuer: "Example", wantAcc: "alice@example.com", wantAlg: SHA256,
		},
		{
			uri:        "otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=sha-1",
			wantIssuer: "Example", wantAcc: "alice@example.com", wantAlg: SHA1,
		},
		{
			uri:        "otpauth://TOTP/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA-512&digits=6&period=30",
			wantIssuer: "Example", wantAcc: "alice@example.com", wantAlg: SHA512,
		},
	} {
		u, err := ParseURI(tc.uri)
		if err != nil {
			t.Errorf("%s: %v", tc.uri, err)
			continue
		}
		if u.Issuer != tc.wantIssuer || u.Account != tc.wantAcc || u.Algorithm != tc.wantAlg {
			t.Errorf("%s: got (%q, %q, %q), want (%q, %q, %q)", tc.uri, u.Issuer, u.Account, u.Algorithm, tc.wantIssuer, tc.wantAcc, tc.wantAlg)
		}
	}
}

func TestURIFormatErrors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for name, u := range map[string]URI{
		"bad type":         {Type: "steam", Account: "a", Secret: secret},
		"empty secret":     {Account: "a"},
		"empty account":    {Secret: secret},
		"space account":    {Account: " a ", Secret: secret},
		"ctrl account":     {Account: "a\nb", Secret: secret},
		"colon issuer":     {Issuer: "a:b", Account: "c", Secret: secret},
		"space issuer":     {Issuer: " a ", Account: "c", Secret: secret},
		"ctrl issuer":      {Issuer: "a\x7f", Account: "c", Secret: secret},
		"colon no issuer":  {Account: "a:b", Secret: secret},
		"bad algorithm":    {Account: "a", Secret: secret, Algorithm: "MD5"},
		"bad digits":       {Account: "a", Secret: secret, Digits: 7},
		"subsecond period": {Account: "a", Secret: secret, Period: 500 * time.Millisecond},
		"negative period":  {Account: "a", Secret: secret, Period: -time.Second},
	} {
		if _, err := u.Format(); !errors.Is(err, ErrInvalidURI) {
			t.Errorf("%s: got %v, want ErrInvalidURI", name, err)
		}
	}
}

func TestParseURIErrors(t *testing.T) {
	for name, raw := range map[string]string{
		"bad url":         "://bad",
		"wrong scheme":    "https://totp/Example:alice?secret=JBSWY3DPEHPK3PXP",
		"userinfo":        "otpauth://user@totp/Example:alice?secret=JBSWY3DPEHPK3PXP",
		"fragment":        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP#frag",
		"wrong type":      "otpauth://other/Example:alice?secret=JBSWY3DPEHPK3PXP",
		"empty label":     "otpauth://totp/?secret=JBSWY3DPEHPK3PXP",
		"ctrl label":      "otpauth://totp/a%0Ab?secret=JBSWY3DPEHPK3PXP",
		"bad query":       "otpauth://totp/alice?secret=%ZZ",
		"empty account":   "otpauth://totp/Issuer:?secret=JBSWY3DPEHPK3PXP",
		"colon query iss": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=a:b",
		"issuer mismatch": "otpauth://totp/A:alice?secret=JBSWY3DPEHPK3PXP&issuer=B",
		"missing secret":  "otpauth://totp/alice",
		"invalid secret":  "otpauth://totp/alice?secret=!!!",
		"bad algorithm":   "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
		"nonint digits":   "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=six",
		"bad digits":      "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=7",
		"nonint period":   "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=abc",
		"zero period":     "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=0",
		"overflow period": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=99999999999999",
		"missing counter": "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP",
		"invalid counter": "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=-1",
	} {
		if _, err := ParseURI(raw); !errors.Is(err, ErrInvalidURI) {
			t.Errorf("%s (%q): got %v, want ErrInvalidURI", name, raw, err)
		}
	}
}

func FuzzParseURI(f *testing.F) {
	f.Add("otpauth://totp/Luminyra:alice@example.com?issuer=Luminyra&secret=JBSWY3DPEHPK3PXP")
	f.Add("otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0")
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseURI(s)
		if err != nil {
			return
		}
		if len(u.Secret) == 0 || u.Account == "" {
			t.Fatalf("incomplete parsed URI: %+v", u)
		}
	})
}
