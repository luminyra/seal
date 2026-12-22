package otp

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// RFC 4226 Appendix D test values (HMAC-SHA-1, 6 digits).
func TestHOTPRFC4226Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	want := []string{
		"755224",
		"287082",
		"359152",
		"969429",
		"338314",
		"254676",
		"287922",
		"162583",
		"399871",
		"520489",
	}
	h, err := NewHOTP(HOTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if h.Algorithm() != SHA1 || h.Digits() != DefaultDigits {
		t.Fatalf("got (%v, %d), want (%v, %d)", h.Algorithm(), h.Digits(), SHA1, DefaultDigits)
	}
	for c, expected := range want {
		got, err := h.Code(secret, uint64(c))
		if err != nil {
			t.Fatalf("counter %d: %v", c, err)
		}
		if got != expected {
			t.Errorf("counter %d: got %q, want %q", c, got, expected)
		}
		if err := h.Verify(secret, expected, uint64(c)); err != nil {
			t.Errorf("verify counter %d: %v", c, err)
		}
	}
}

// RFC 6238 Appendix B test values (8 digits, 30s period, T0 = 0).
func TestTOTPRFC6238Vectors(t *testing.T) {
	secrets := map[Algorithm][]byte{
		SHA1:   []byte("12345678901234567890"),
		SHA256: []byte("12345678901234567890123456789012"),
		SHA512: []byte("1234567890123456789012345678901234567890123456789012345678901234"),
	}
	cases := []struct {
		unix   int64
		alg    Algorithm
		expect string
	}{
		{59, SHA1, "94287082"},
		{59, SHA256, "46119246"},
		{59, SHA512, "90693936"},
		{1111111109, SHA1, "07081804"},
		{1111111109, SHA256, "68084774"},
		{1111111109, SHA512, "25091201"},
		{1111111111, SHA1, "14050471"},
		{1111111111, SHA256, "67062674"},
		{1111111111, SHA512, "99943326"},
		{1234567890, SHA1, "89005924"},
		{1234567890, SHA256, "91819424"},
		{1234567890, SHA512, "93441116"},
		{2000000000, SHA1, "69279037"},
		{2000000000, SHA256, "90698825"},
		{2000000000, SHA512, "38618901"},
		{20000000000, SHA1, "65353130"},
		{20000000000, SHA256, "77737706"},
		{20000000000, SHA512, "47863826"},
	}
	for _, tc := range cases {
		totp, err := NewTOTP(TOTPConfig{Algorithm: tc.alg, Digits: 8})
		if err != nil {
			t.Fatal(err)
		}
		at := time.Unix(tc.unix, 0).UTC()
		got, err := totp.Code(secrets[tc.alg], at)
		if err != nil {
			t.Fatalf("%s@%d: %v", tc.alg, tc.unix, err)
		}
		if got != tc.expect {
			t.Errorf("%s@%d: got %q, want %q", tc.alg, tc.unix, got, tc.expect)
		}
		step, err := totp.Verify(secrets[tc.alg], tc.expect, at)
		if err != nil {
			t.Errorf("verify %s@%d: %v", tc.alg, tc.unix, err)
		}
		if step != tc.unix/30 {
			t.Errorf("step %s@%d: got %d, want %d", tc.alg, tc.unix, step, tc.unix/30)
		}
	}
}

func TestAlgorithmSecretSize(t *testing.T) {
	if got := Algorithm("").SecretSize(); got != 20 {
		t.Errorf("default: got %d, want 20", got)
	}
	if got := SHA1.SecretSize(); got != 20 {
		t.Errorf("SHA1: got %d, want 20", got)
	}
	if got := SHA256.SecretSize(); got != 32 {
		t.Errorf("SHA256: got %d, want 32", got)
	}
	if got := SHA512.SecretSize(); got != 64 {
		t.Errorf("SHA512: got %d, want 64", got)
	}
	if got := Algorithm("MD5").SecretSize(); got != 0 {
		t.Errorf("unknown: got %d, want 0", got)
	}
}

func TestSecrets(t *testing.T) {
	def, err := GenerateSecret(0)
	if err != nil || len(def) != DefaultSecretSize {
		t.Fatalf("default secret: len=%d err=%v", len(def), err)
	}
	def2, err := GenerateSecret(0)
	if err != nil || bytes.Equal(def, def2) {
		t.Fatal("generated secrets collided")
	}
	s32, err := GenerateSecret(SHA256.SecretSize())
	if err != nil || len(s32) != 32 {
		t.Fatalf("32-byte secret: len=%d err=%v", len(s32), err)
	}
	for _, bad := range []int{-1, 1, 15} {
		if _, err := GenerateSecret(bad); !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("size %d: got %v, want ErrInvalidSecret", bad, err)
		}
	}

	encoded := EncodeSecret(def)
	if strings.ContainsRune(encoded, '=') || encoded != strings.ToUpper(encoded) {
		t.Fatalf("unexpected encoded secret %q", encoded)
	}
	decoded, err := DecodeSecret(encoded)
	if err != nil || !bytes.Equal(decoded, def) {
		t.Fatalf("round-trip failed: %v", err)
	}

	// Tolerate lowercase, whitespace and optional padding.
	for _, input := range []string{
		"JBSWY3DPEHPK3PXP",
		"jbsw y3dp ehpk 3pxp",
		"  jbsw\ty3dp\nehpk\r\n3pxp ",
		"MZXW6===",
		"mzxw6===",
		"mzxw6",
	} {
		raw, err := DecodeSecret(input)
		if err != nil || len(raw) == 0 {
			t.Errorf("DecodeSecret(%q): %v", input, err)
		}
	}
	rawFoo, err := DecodeSecret("mzxw 6===")
	if err != nil || string(rawFoo) != "foo" {
		t.Fatalf("got %q, %v; want foo", rawFoo, err)
	}

	for _, bad := range []string{"", "   ", "=====", "MZXW6=", "not!base32", "JBSW-Y3DP"} {
		if _, err := DecodeSecret(bad); !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("DecodeSecret(%q): got %v, want ErrInvalidSecret", bad, err)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := NewHOTP(HOTPConfig{Algorithm: "MD5"}); err == nil {
		t.Error("accepted unknown algorithm")
	}
	for _, d := range []int{-1, 5, 7, 9} {
		if _, err := NewHOTP(HOTPConfig{Digits: d}); err == nil {
			t.Errorf("accepted digits %d", d)
		}
	}
	if _, err := NewTOTP(TOTPConfig{Algorithm: "MD5"}); err == nil {
		t.Error("accepted unknown TOTP algorithm")
	}
	for _, p := range []time.Duration{-time.Second, 500 * time.Millisecond, 1500 * time.Millisecond} {
		if _, err := NewTOTP(TOTPConfig{Period: p}); err == nil {
			t.Errorf("accepted period %v", p)
		}
	}
	if _, err := NewTOTP(TOTPConfig{Skew: -1}); err == nil {
		t.Error("accepted negative skew")
	}
	totp, err := NewTOTP(TOTPConfig{Algorithm: SHA256, Digits: 8, Period: time.Minute, Skew: 2})
	if err != nil {
		t.Fatal(err)
	}
	if totp.Algorithm() != SHA256 || totp.Digits() != 8 || totp.Period() != time.Minute || totp.Skew() != 2 {
		t.Fatalf("unexpected getters: %v %d %v %d", totp.Algorithm(), totp.Digits(), totp.Period(), totp.Skew())
	}
}

func TestHOTPWindowAndErrors(t *testing.T) {
	h, err := NewHOTP(HOTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("12345678901234567890")
	if _, err := h.Code(nil, 0); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty secret Code: %v", err)
	}
	if err := h.Verify(nil, "755224", 0); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty secret Verify: %v", err)
	}
	if err := h.Verify(secret, "000000", 0); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if err := h.Verify(secret, "75522", 0); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("short code: %v", err)
	}

	// Counter 3 is within [1, 1+5].
	c3, _ := h.Code(secret, 3)
	matched, err := h.VerifyWindow(secret, c3, 1, 5)
	if err != nil || matched != 3 {
		t.Fatalf("VerifyWindow: got (%d, %v), want (3, nil)", matched, err)
	}
	// Counter 7 is outside [1, 1+5].
	c7, _ := h.Code(secret, 7)
	if _, err := h.VerifyWindow(secret, c7, 1, 5); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("outside window: %v", err)
	}
	// Overflow-safe upper bound at MaxUint64.
	maxCode, _ := h.Code(secret, math.MaxUint64)
	matched, err = h.VerifyWindow(secret, maxCode, math.MaxUint64-1, 10)
	if err != nil || matched != math.MaxUint64 {
		t.Fatalf("MaxUint64 window: got (%d, %v)", matched, err)
	}
}

func TestTOTPStepSkewAndReplay(t *testing.T) {
	totp, err := NewTOTP(TOTPConfig{Skew: DefaultSkew})
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("12345678901234567890")

	// Step math around epoch and negative timestamps.
	for _, tc := range []struct {
		unix int64
		want int64
	}{
		{0, 0},
		{29, 0},
		{30, 1},
		{-1, -1},
		{-30, -1},
		{-31, -2},
		{math.MinInt64, (math.MinInt64+1)/30 - 1},
	} {
		if got := totp.Step(time.Unix(tc.unix, 0)); got != tc.want {
			t.Errorf("Step(%d) = %d, want %d", tc.unix, got, tc.want)
		}
	}

	// Empty secret & pre-epoch timestamps.
	now := time.Unix(1_700_000_000, 0).UTC()
	if _, err := totp.Code(nil, now); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty secret Code: %v", err)
	}
	if _, err := totp.Verify(nil, "000000", now); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty secret Verify: %v", err)
	}
	if _, err := totp.Code(secret, time.Unix(-1, 0)); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("negative time Code: %v", err)
	}
	if _, err := totp.Verify(secret, "000000", time.Unix(-1, 0)); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("negative time Verify: %v", err)
	}

	// Skew window: prev (-1), current (0), next (+1) all verify; -2 and +2 do not.
	prevCode, _ := totp.Code(secret, now.Add(-30*time.Second))
	currCode, _ := totp.Code(secret, now)
	nextCode, _ := totp.Code(secret, now.Add(30*time.Second))
	oldCode, _ := totp.Code(secret, now.Add(-60*time.Second))
	farCode, _ := totp.Code(secret, now.Add(60*time.Second))

	currStep := totp.Step(now)
	if step, err := totp.Verify(secret, prevCode, now); err != nil || step != currStep-1 {
		t.Fatalf("prev: got (%d, %v), want %d", step, err, currStep-1)
	}
	if step, err := totp.Verify(secret, currCode, now); err != nil || step != currStep {
		t.Fatalf("curr: got (%d, %v), want %d", step, err, currStep)
	}
	if step, err := totp.Verify(secret, nextCode, now); err != nil || step != currStep+1 {
		t.Fatalf("next: got (%d, %v), want %d", step, err, currStep+1)
	}
	for _, code := range []string{oldCode, farCode, "000000", "12345", "abcdef"} {
		if _, err := totp.Verify(secret, code, now); !errors.Is(err, ErrInvalidCode) {
			t.Errorf("code %q: got %v, want ErrInvalidCode", code, err)
		}
	}

	// Replay protection with VerifyAfter.
	lastStep, err := totp.VerifyAfter(secret, currCode, now, 0)
	if err != nil || lastStep != currStep {
		t.Fatalf("first verify: got (%d, %v), want %d", lastStep, err, currStep)
	}
	// Replaying the same code fails with ErrReplayed (which also matches ErrInvalidCode).
	if _, err := totp.VerifyAfter(secret, currCode, now, lastStep); !errors.Is(err, ErrReplayed) || !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("replay same step: got %v, want ErrReplayed", err)
	}
	// Earlier step is also rejected as replayed.
	if _, err := totp.VerifyAfter(secret, prevCode, now, lastStep); !errors.Is(err, ErrReplayed) {
		t.Fatalf("replay earlier step: got %v, want ErrReplayed", err)
	}
	// Next step succeeds and advances lastStep.
	nextStep, err := totp.VerifyAfter(secret, nextCode, now, lastStep)
	if err != nil || nextStep != currStep+1 {
		t.Fatalf("next step: got (%d, %v), want %d", nextStep, err, currStep+1)
	}

	// Epoch boundary (step 0): lo clamps cleanly at 0.
	epoch := time.Unix(0, 0).UTC()
	epochCode, _ := totp.Code(secret, epoch)
	if step, err := totp.Verify(secret, epochCode, epoch); err != nil || step != 0 {
		t.Fatalf("epoch verify: got (%d, %v), want (0, nil)", step, err)
	}
	// With lastUsedStep == 0, step 0 is rejected as replayed.
	if _, err := totp.VerifyAfter(secret, epochCode, epoch, 0); !errors.Is(err, ErrReplayed) {
		t.Fatalf("epoch replay: got %v, want ErrReplayed", err)
	}
}

func FuzzDecodeSecret(f *testing.F) {
	f.Add("JBSWY3DPEHPK3PXP")
	f.Add("mzxw 6===")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		raw, err := DecodeSecret(s)
		if err != nil {
			return
		}
		if len(raw) == 0 {
			t.Fatal("empty secret without error")
		}
		roundTrip, err := DecodeSecret(EncodeSecret(raw))
		if err != nil || !bytes.Equal(raw, roundTrip) {
			t.Fatalf("round-trip failed for %q", s)
		}
	})
}
