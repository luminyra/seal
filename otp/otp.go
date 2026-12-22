// Package otp generates and verifies HMAC-based (RFC 4226) and time-based
// (RFC 6238) one-time passwords, provisioning otpauth:// URIs for authenticator
// apps, and single-use human-readable recovery codes.
//
// HOTP and TOTP instances are immutable and safe for concurrent use across
// users: construct one once with NewHOTP or NewTOTP and pass each user's
// secret on every call. TOTP.VerifyAfter accepts a caller-stored last-used
// time step and returns the newly matched step so callers can reject replayed
// codes.
//
// Recovery codes use Crockford Base32 (16 characters in four groups of four,
// carrying 80 bits of entropy) to avoid ambiguous characters like I, L, O and
// U. NormalizeRecoveryCode resolves case, spacing, hyphens and common
// transcription mistakes (I/L to 1, O to 0). Store only digests from
// HashRecoveryCode or HashRecoveryCodeKeyed, never plaintext codes.
package otp

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // RFC 4226 and RFC 6238 specify HMAC-SHA-1 as the default.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"strings"
	"time"
)

// Algorithm names the HMAC hash function used by HOTP and TOTP.
type Algorithm string

const (
	// SHA1 is HMAC-SHA-1, the default of RFC 4226 and RFC 6238 and the
	// algorithm every authenticator app supports.
	SHA1 Algorithm = "SHA1"
	// SHA256 is HMAC-SHA-256 (RFC 6238).
	SHA256 Algorithm = "SHA256"
	// SHA512 is HMAC-SHA-512 (RFC 6238).
	SHA512 Algorithm = "SHA512"
)

// Defaults and limits for OTP generation and verification.
const (
	// DefaultDigits is the default number of digits in an OTP code.
	DefaultDigits = 6
	// DefaultPeriod is the default duration of one TOTP time step (RFC 6238).
	DefaultPeriod = 30 * time.Second
	// DefaultSkew is the recommended number of steps before and after the
	// current step to accept for clock drift and typing time.
	DefaultSkew = 1
	// DefaultSecretSize is the default size in bytes of a generated shared
	// secret (160 bits), matching SHA-1's output as RFC 4226 recommends.
	DefaultSecretSize = 20
	// MinSecretSize is the smallest secret size GenerateSecret allows (128 bits,
	// the minimum RFC 4226 recommends).
	MinSecretSize = 16
)

// Errors returned by the package.
var (
	// ErrInvalidCode reports a one-time password that does not match or has
	// already been used.
	ErrInvalidCode = errors.New("otp: invalid code")
	// ErrReplayed reports a TOTP code whose matched time step is at or before
	// the last accepted step. It matches ErrInvalidCode under errors.Is.
	ErrReplayed = fmt.Errorf("%w: code already used", ErrInvalidCode)
	// ErrInvalidSecret reports a secret that is empty, too short or not valid
	// Base32.
	ErrInvalidSecret = errors.New("otp: invalid secret")
	// ErrInvalidTime reports a timestamp before the Unix epoch.
	ErrInvalidTime = errors.New("otp: timestamp before Unix epoch")
	// ErrInvalidURI reports a malformed or incomplete otpauth URI.
	ErrInvalidURI = errors.New("otp: invalid otpauth URI")
	// ErrInvalidRecoveryCode reports a recovery code that is malformed or does
	// not match any stored digest.
	ErrInvalidRecoveryCode = errors.New("otp: invalid recovery code")
)

var base32Raw = base32.StdEncoding.WithPadding(base32.NoPadding)

// SecretSize returns the recommended secret size in bytes for a: 20 for SHA1,
// 32 for SHA256 and 64 for SHA512, matching each hash's output length
// (RFC 6238). Empty selects SHA1; an unknown algorithm returns 0.
func (a Algorithm) SecretSize() int {
	switch cmp.Or(a, SHA1) {
	case SHA1:
		return sha1.Size
	case SHA256:
		return sha256.Size
	case SHA512:
		return sha512.Size
	default:
		return 0
	}
}

func resolveAlgorithm(a Algorithm) (Algorithm, func() hash.Hash, error) {
	switch cmp.Or(a, SHA1) {
	case SHA1:
		return SHA1, sha1.New, nil
	case SHA256:
		return SHA256, sha256.New, nil
	case SHA512:
		return SHA512, sha512.New, nil
	default:
		return "", nil, fmt.Errorf("otp: unsupported algorithm %q", a)
	}
}

func resolveDigits(digits int) (int, uint32, error) {
	switch cmp.Or(digits, DefaultDigits) {
	case 6:
		return 6, 1_000_000, nil
	case 8:
		return 8, 100_000_000, nil
	default:
		return 0, 0, fmt.Errorf("otp: unsupported digits %d (must be 6 or 8)", digits)
	}
}

// GenerateSecret returns size cryptographically random bytes for a shared OTP
// secret. Zero selects DefaultSecretSize (20 bytes, 160 bits). Sizes smaller
// than MinSecretSize (16 bytes) are rejected with ErrInvalidSecret.
func GenerateSecret(size int) ([]byte, error) {
	if size == 0 {
		size = DefaultSecretSize
	}
	if size < MinSecretSize {
		return nil, fmt.Errorf("%w: secret size %d is less than %d bytes", ErrInvalidSecret, size, MinSecretSize)
	}
	secret := make([]byte, size)
	_, _ = rand.Read(secret) // crypto/rand.Read never fails
	return secret, nil
}

// EncodeSecret encodes raw secret bytes as uppercase unpadded Base32, the form
// expected by authenticator apps and otpauth:// URIs.
func EncodeSecret(secret []byte) string {
	return base32Raw.EncodeToString(secret)
}

// DecodeSecret decodes a Base32-encoded OTP secret, ignoring ASCII whitespace,
// letter case and optional '=' padding. An empty or malformed input returns
// ErrInvalidSecret.
func DecodeSecret(s string) ([]byte, error) {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		switch c := s[i]; c {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			b.WriteByte(c)
		}
	}
	clean := b.String()
	if clean == "" {
		return nil, ErrInvalidSecret
	}
	enc := base32Raw
	if strings.ContainsRune(clean, '=') {
		enc = base32.StdEncoding
	}
	raw, err := enc.DecodeString(clean)
	if err != nil || len(raw) == 0 {
		return nil, ErrInvalidSecret
	}
	return raw, nil
}

// HOTPConfig configures an HOTP generator and verifier (RFC 4226).
type HOTPConfig struct {
	// Algorithm is the HMAC hash function. Empty selects SHA1.
	Algorithm Algorithm
	// Digits is the code length, 6 or 8. Zero selects DefaultDigits (6).
	Digits int
}

// HOTP generates and verifies counter-based one-time passwords (RFC 4226).
// It is safe for concurrent use.
type HOTP struct {
	alg    Algorithm
	hash   func() hash.Hash
	digits int
	mod    uint32
}

// NewHOTP validates cfg and returns an HOTP.
func NewHOTP(cfg HOTPConfig) (*HOTP, error) {
	alg, hashFn, err := resolveAlgorithm(cfg.Algorithm)
	if err != nil {
		return nil, err
	}
	digits, mod, err := resolveDigits(cfg.Digits)
	if err != nil {
		return nil, err
	}
	return &HOTP{alg: alg, hash: hashFn, digits: digits, mod: mod}, nil
}

// Algorithm returns the configured HMAC hash algorithm.
func (h *HOTP) Algorithm() Algorithm { return h.alg }

// Digits returns the configured code length (6 or 8).
func (h *HOTP) Digits() int { return h.digits }

// Code computes the HOTP code for secret at counter.
func (h *HOTP) Code(secret []byte, counter uint64) (string, error) {
	if len(secret) == 0 {
		return "", ErrInvalidSecret
	}
	return h.code(secret, counter), nil
}

func (h *HOTP) code(secret []byte, counter uint64) string {
	mac := hmac.New(h.hash, secret)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binaryCode := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	otp := binaryCode % h.mod
	var out [8]byte
	for i := h.digits - 1; i >= 0; i-- {
		out[i] = byte('0' + otp%10)
		otp /= 10
	}
	return string(out[:h.digits])
}

// Verify checks code against secret at the exact counter using constant-time
// comparison. It returns nil on match, ErrInvalidSecret if secret is empty, or
// ErrInvalidCode otherwise.
func (h *HOTP) Verify(secret []byte, code string, counter uint64) error {
	_, err := h.VerifyWindow(secret, code, counter, 0)
	return err
}

// VerifyWindow checks code against secret across counters [counter, counter+lookAhead]
// without early exit, returning the earliest matching counter. Store matched+1
// as the next expected counter to prevent replays (RFC 4226 §7.4).
func (h *HOTP) VerifyWindow(secret []byte, code string, counter, lookAhead uint64) (uint64, error) {
	if len(secret) == 0 {
		return 0, ErrInvalidSecret
	}
	hi := counter + lookAhead
	if lookAhead > math.MaxUint64-counter {
		hi = math.MaxUint64
	}
	codeBytes := []byte(code)
	var (
		matched        bool
		matchedCounter uint64
	)
	for c := counter; ; c++ {
		if subtle.ConstantTimeCompare([]byte(h.code(secret, c)), codeBytes) == 1 && !matched {
			matched = true
			matchedCounter = c
		}
		if c == hi {
			break
		}
	}
	if !matched {
		return 0, ErrInvalidCode
	}
	return matchedCounter, nil
}

// TOTPConfig configures a TOTP generator and verifier (RFC 6238).
type TOTPConfig struct {
	// Algorithm is the HMAC hash function. Empty selects SHA1.
	Algorithm Algorithm
	// Digits is the code length, 6 or 8. Zero selects DefaultDigits (6).
	Digits int
	// Period is the duration of one time step, a positive whole number of
	// seconds. Zero selects DefaultPeriod (30s).
	Period time.Duration
	// Skew is how many steps before and after the current step Verify and
	// VerifyAfter accept. Zero accepts only the current step; DefaultSkew (1)
	// is recommended for authenticator apps. Must not be negative.
	Skew int
}

// TOTP generates and verifies time-based one-time passwords (RFC 6238).
// It is safe for concurrent use.
type TOTP struct {
	hotp      *HOTP
	period    time.Duration
	periodSec int64
	skew      int
}

// NewTOTP validates cfg and returns a TOTP.
func NewTOTP(cfg TOTPConfig) (*TOTP, error) {
	h, err := NewHOTP(HOTPConfig{Algorithm: cfg.Algorithm, Digits: cfg.Digits})
	if err != nil {
		return nil, err
	}
	period := cmp.Or(cfg.Period, DefaultPeriod)
	if period < time.Second || period%time.Second != 0 {
		return nil, fmt.Errorf("otp: period %v must be a positive whole number of seconds", period)
	}
	if cfg.Skew < 0 {
		return nil, errors.New("otp: skew must not be negative")
	}
	return &TOTP{
		hotp:      h,
		period:    period,
		periodSec: int64(period / time.Second),
		skew:      cfg.Skew,
	}, nil
}

// Algorithm returns the configured HMAC hash algorithm.
func (t *TOTP) Algorithm() Algorithm { return t.hotp.alg }

// Digits returns the configured code length (6 or 8).
func (t *TOTP) Digits() int { return t.hotp.digits }

// Period returns the configured time-step duration.
func (t *TOTP) Period() time.Duration { return t.period }

// Skew returns the configured skew window in time steps.
func (t *TOTP) Skew() int { return t.skew }

// Step returns the time step containing at (floor(at.Unix() / periodSeconds)).
// Timestamps before the Unix epoch yield negative steps.
func (t *TOTP) Step(at time.Time) int64 {
	unix := at.Unix()
	if unix < 0 {
		return (unix+1)/t.periodSec - 1
	}
	return unix / t.periodSec
}

// Code computes the TOTP code for secret at time at.
func (t *TOTP) Code(secret []byte, at time.Time) (string, error) {
	if len(secret) == 0 {
		return "", ErrInvalidSecret
	}
	step := t.Step(at)
	if step < 0 {
		return "", ErrInvalidTime
	}
	return t.hotp.code(secret, uint64(step)), nil
}

// Verify checks code against secret at time at within ±Skew steps using
// constant-time comparison, and returns the matched time step. Use VerifyAfter
// when storing the last accepted step to prevent replays.
func (t *TOTP) Verify(secret []byte, code string, at time.Time) (int64, error) {
	return t.VerifyAfter(secret, code, at, -1)
}

// VerifyAfter checks code against secret at time at within ±Skew steps,
// accepting only a step strictly greater than lastUsedStep. Persist the
// returned step as the new lastUsedStep to reject replays.
//
// Pass 0 for a newly enrolled secret at any modern time (or -1 to allow step 0
// at the Unix epoch). If code matches a step at or before lastUsedStep,
// VerifyAfter returns ErrReplayed, which also matches ErrInvalidCode under
// errors.Is.
func (t *TOTP) VerifyAfter(secret []byte, code string, at time.Time, lastUsedStep int64) (int64, error) {
	if len(secret) == 0 {
		return 0, ErrInvalidSecret
	}
	current := t.Step(at)
	if current < 0 {
		return 0, ErrInvalidTime
	}
	skew := int64(t.skew)
	lo := int64(0)
	if current > skew {
		lo = current - skew
	}
	hi := int64(math.MaxInt64)
	if skew <= math.MaxInt64-current {
		hi = current + skew
	}
	codeBytes := []byte(code)
	var (
		matchedAny   bool
		matchedFresh bool
		matchedStep  int64
	)
	for s := lo; ; s++ {
		if subtle.ConstantTimeCompare([]byte(t.hotp.code(secret, uint64(s))), codeBytes) == 1 {
			matchedAny = true
			if s > lastUsedStep && !matchedFresh {
				matchedFresh = true
				matchedStep = s
			}
		}
		if s == hi {
			break
		}
	}
	if matchedFresh {
		return matchedStep, nil
	}
	if matchedAny {
		return 0, ErrReplayed
	}
	return 0, ErrInvalidCode
}
