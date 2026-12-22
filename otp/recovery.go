package otp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
)

// Recovery code defaults.
const (
	// DefaultRecoveryCount is the default number of recovery codes generated
	// in a batch.
	DefaultRecoveryCount = 10
	// RecoveryCodeLength is the number of Crockford Base32 characters in a
	// generated recovery code, excluding hyphens (80 bits of entropy).
	RecoveryCodeLength = 16
	// recoveryBytes is the random byte length behind RecoveryCodeLength
	// (10 bytes = 80 bits = 16 exact 5-bit Base32 symbols).
	recoveryBytes = 10
)

// crockfordAlphabet is Crockford's Base32 alphabet: 32 symbols omitting the
// ambiguous letters I, L, O and U.
const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var crockford = base32.NewEncoding(crockfordAlphabet).WithPadding(base32.NoPadding)

// RecoveryDigest is the 32-byte SHA-256 or HMAC-SHA-256 digest of a normalized
// recovery code, stored in place of the plaintext code.
type RecoveryDigest [sha256.Size]byte

// Equal reports whether d and other match using constant-time comparison.
func (d RecoveryDigest) Equal(other RecoveryDigest) bool {
	return subtle.ConstantTimeCompare(d[:], other[:]) == 1
}

// GenerateRecoveryCode returns one cryptographically random recovery code of
// 16 Crockford Base32 characters (80 bits of entropy) grouped with hyphens,
// such as "7G4K-9M2P-Q8VX-3WNR".
func GenerateRecoveryCode() string {
	var raw [recoveryBytes]byte
	_, _ = rand.Read(raw[:]) // crypto/rand.Read never fails
	s := crockford.EncodeToString(raw[:])
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
}

// GenerateRecoveryCodes returns count cryptographically random recovery codes.
// Zero selects DefaultRecoveryCount (10). Show the codes to the user once and
// store only their digests from HashRecoveryCode or HashRecoveryCodeKeyed.
func GenerateRecoveryCodes(count int) ([]string, error) {
	if count < 0 {
		return nil, errors.New("otp: recovery code count must not be negative")
	}
	if count == 0 {
		count = DefaultRecoveryCount
	}
	codes := make([]string, count)
	for i := range count {
		codes[i] = GenerateRecoveryCode()
	}
	return codes, nil
}

// NormalizeRecoveryCode parses a human-entered recovery code into its
// canonical uppercase ungrouped Crockford Base32 form. It strips ASCII
// whitespace and hyphens, ignores case, and maps I/L to 1 and O to 0.
// Empty inputs or inputs containing invalid characters return
// ErrInvalidRecoveryCode.
func NormalizeRecoveryCode(code string) (string, error) {
	var b strings.Builder
	b.Grow(len(code))
	for i := range len(code) {
		c := code[i]
		switch c {
		case '-', ' ', '\t', '\r', '\n':
			continue
		}
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'I', 'L':
			c = '1'
		case 'O':
			c = '0'
		}
		if strings.IndexByte(crockfordAlphabet, c) < 0 {
			return "", ErrInvalidRecoveryCode
		}
		b.WriteByte(c)
	}
	if b.Len() == 0 {
		return "", ErrInvalidRecoveryCode
	}
	return b.String(), nil
}

// HashRecoveryCode normalizes code and returns its SHA-256 digest. Generated
// codes carry 80 bits of entropy, so an unkeyed SHA-256 digest resists offline
// brute force; use HashRecoveryCodeKeyed to bind digests to a server key.
func HashRecoveryCode(code string) (RecoveryDigest, error) {
	canonical, err := NormalizeRecoveryCode(code)
	if err != nil {
		return RecoveryDigest{}, err
	}
	return sha256.Sum256([]byte(canonical)), nil
}

// HashRecoveryCodeKeyed normalizes code and returns its HMAC-SHA-256 digest
// keyed with key. Key must not be empty; at least 32 random bytes are
// recommended.
func HashRecoveryCodeKeyed(code string, key []byte) (RecoveryDigest, error) {
	if len(key) == 0 {
		return RecoveryDigest{}, ErrInvalidSecret
	}
	canonical, err := NormalizeRecoveryCode(code)
	if err != nil {
		return RecoveryDigest{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(canonical))
	var d RecoveryDigest
	copy(d[:], mac.Sum(nil))
	return d, nil
}

// VerifyRecoveryCode checks code against stored SHA-256 digests in constant
// time without early exit, returning the index of the matched digest so the
// caller can remove it. Returns -1 and ErrInvalidRecoveryCode if code is
// malformed or matches no digest.
func VerifyRecoveryCode(code string, stored []RecoveryDigest) (int, error) {
	target, err := HashRecoveryCode(code)
	if err != nil {
		return -1, err
	}
	return matchDigest(target, stored)
}

// VerifyRecoveryCodeKeyed checks code against stored HMAC-SHA-256 digests
// keyed with key in constant time without early exit, returning the index of
// the matched digest so the caller can remove it.
func VerifyRecoveryCodeKeyed(code string, key []byte, stored []RecoveryDigest) (int, error) {
	target, err := HashRecoveryCodeKeyed(code, key)
	if err != nil {
		return -1, err
	}
	return matchDigest(target, stored)
}

func matchDigest(target RecoveryDigest, stored []RecoveryDigest) (int, error) {
	matched := -1
	found := 0
	for i := range stored {
		eq := subtle.ConstantTimeCompare(target[:], stored[i][:])
		take := eq & (1 - found)
		matched = subtle.ConstantTimeSelect(take, i, matched)
		found |= eq
	}
	if found == 0 {
		return -1, ErrInvalidRecoveryCode
	}
	return matched, nil
}
