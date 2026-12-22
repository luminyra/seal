package otp

import (
	"cmp"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Type names the kind of one-time password in an otpauth:// URI.
type Type string

const (
	// TypeTOTP is a time-based one-time password ("totp").
	TypeTOTP Type = "totp"
	// TypeHOTP is a counter-based one-time password ("hotp").
	TypeHOTP Type = "hotp"
)

// URI holds the fields of an otpauth:// provisioning URI for authenticator apps.
type URI struct {
	// Type is TypeTOTP or TypeHOTP. Empty selects TypeTOTP when formatting.
	Type Type
	// Issuer names the service or organization (e.g. "Luminyra"). Must not
	// contain ':' or control characters.
	Issuer string
	// Account names the user's account (e.g. "alice@example.com"). Required.
	// Must not contain control characters, and must not contain ':' when Issuer
	// is empty.
	Account string
	// Secret is the raw shared secret bytes. Required.
	Secret []byte
	// Algorithm is the HMAC hash function. Empty selects SHA1.
	Algorithm Algorithm
	// Digits is the code length, 6 or 8. Zero selects DefaultDigits (6).
	Digits int
	// Period is the TOTP time step (whole seconds). Zero selects DefaultPeriod
	// (30s) for TypeTOTP; ignored for TypeHOTP.
	Period time.Duration
	// Counter is the initial HOTP counter value. Used only for TypeHOTP.
	Counter uint64
}

// URI builds an otpauth://totp/ provisioning URI for secret, issuer and account
// using t's configured algorithm, digits and period.
func (t *TOTP) URI(secret []byte, issuer, account string) (string, error) {
	return (URI{
		Type:      TypeTOTP,
		Issuer:    issuer,
		Account:   account,
		Secret:    secret,
		Algorithm: t.hotp.alg,
		Digits:    t.hotp.digits,
		Period:    t.period,
	}).Format()
}

// URI builds an otpauth://hotp/ provisioning URI for secret, counter, issuer and
// account using h's configured algorithm and digits.
func (h *HOTP) URI(secret []byte, counter uint64, issuer, account string) (string, error) {
	return (URI{
		Type:      TypeHOTP,
		Issuer:    issuer,
		Account:   account,
		Secret:    secret,
		Algorithm: h.alg,
		Digits:    h.digits,
		Counter:   counter,
	}).Format()
}

// Format encodes u as an otpauth:// URI suitable for QR codes and authenticator
// apps. Default parameters (SHA1, 6 digits, 30s period) are omitted for shorter
// QR codes; HOTP always includes counter. Spaces in query values are encoded as
// %20 rather than '+' because authenticator apps treat '+' literally.
func (u URI) Format() (string, error) {
	typ := cmp.Or(u.Type, TypeTOTP)
	if typ != TypeTOTP && typ != TypeHOTP {
		return "", fmt.Errorf("%w: unsupported type %q", ErrInvalidURI, typ)
	}
	if len(u.Secret) == 0 {
		return "", fmt.Errorf("%w: %w", ErrInvalidURI, ErrInvalidSecret)
	}
	if u.Account == "" || hasControl(u.Account) || strings.TrimSpace(u.Account) != u.Account {
		return "", fmt.Errorf("%w: invalid account", ErrInvalidURI)
	}
	if hasControl(u.Issuer) || strings.ContainsRune(u.Issuer, ':') || strings.TrimSpace(u.Issuer) != u.Issuer {
		return "", fmt.Errorf("%w: invalid issuer", ErrInvalidURI)
	}
	if u.Issuer == "" && strings.ContainsRune(u.Account, ':') {
		return "", fmt.Errorf("%w: account cannot contain ':' without an issuer", ErrInvalidURI)
	}
	alg, _, err := resolveAlgorithm(u.Algorithm)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	digits, _, err := resolveDigits(u.Digits)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	query := url.Values{"secret": {EncodeSecret(u.Secret)}}
	if u.Issuer != "" {
		query.Set("issuer", u.Issuer)
	}
	if alg != SHA1 {
		query.Set("algorithm", string(alg))
	}
	if digits != DefaultDigits {
		query.Set("digits", strconv.Itoa(digits))
	}
	switch typ {
	case TypeTOTP:
		period := cmp.Or(u.Period, DefaultPeriod)
		if period < time.Second || period%time.Second != 0 {
			return "", fmt.Errorf("%w: period %v must be a positive whole number of seconds", ErrInvalidURI, period)
		}
		if period != DefaultPeriod {
			query.Set("period", strconv.FormatInt(int64(period/time.Second), 10))
		}
	case TypeHOTP:
		query.Set("counter", strconv.FormatUint(u.Counter, 10))
	}
	label := u.Account
	if u.Issuer != "" {
		label = u.Issuer + ":" + u.Account
	}
	parsed := url.URL{
		Scheme:   "otpauth",
		Host:     string(typ),
		Path:     "/" + label,
		RawQuery: strings.ReplaceAll(query.Encode(), "+", "%20"),
	}
	return parsed.String(), nil
}

// ParseURI parses an otpauth:// provisioning URI and fills in standard defaults
// (SHA1, 6 digits, and 30s period for TOTP). It returns ErrInvalidURI on any
// malformed, missing or conflicting field.
func ParseURI(raw string) (URI, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return URI{}, fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	if parsed.Scheme != "otpauth" {
		return URI{}, fmt.Errorf("%w: scheme must be otpauth", ErrInvalidURI)
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return URI{}, fmt.Errorf("%w: unexpected userinfo or fragment", ErrInvalidURI)
	}
	var typ Type
	switch strings.ToLower(parsed.Host) {
	case string(TypeTOTP):
		typ = TypeTOTP
	case string(TypeHOTP):
		typ = TypeHOTP
	default:
		return URI{}, fmt.Errorf("%w: unsupported type %q", ErrInvalidURI, parsed.Host)
	}
	label := strings.TrimPrefix(parsed.Path, "/")
	if label == "" || hasControl(label) {
		return URI{}, fmt.Errorf("%w: missing or invalid label", ErrInvalidURI)
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return URI{}, fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	var labelIssuer, account string
	if before, after, ok := strings.Cut(label, ":"); ok {
		labelIssuer = before
		account = strings.TrimSpace(after)
	} else {
		account = strings.TrimSpace(label)
	}
	if account == "" {
		return URI{}, fmt.Errorf("%w: empty account", ErrInvalidURI)
	}
	queryIssuer := query.Get("issuer")
	if hasControl(queryIssuer) || strings.ContainsRune(queryIssuer, ':') {
		return URI{}, fmt.Errorf("%w: invalid issuer", ErrInvalidURI)
	}
	if labelIssuer != "" && queryIssuer != "" && labelIssuer != queryIssuer {
		return URI{}, fmt.Errorf("%w: issuer mismatch between label and query", ErrInvalidURI)
	}
	issuer := cmp.Or(queryIssuer, labelIssuer)

	secretParam := query.Get("secret")
	secret, err := DecodeSecret(secretParam)
	if err != nil {
		return URI{}, fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	alg, err := parseURIAlgorithm(query.Get("algorithm"))
	if err != nil {
		return URI{}, fmt.Errorf("%w: %w", ErrInvalidURI, err)
	}
	digits := DefaultDigits
	if d := query.Get("digits"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil {
			return URI{}, fmt.Errorf("%w: invalid digits %q", ErrInvalidURI, d)
		}
		if digits, _, err = resolveDigits(n); err != nil {
			return URI{}, fmt.Errorf("%w: %w", ErrInvalidURI, err)
		}
	}

	out := URI{
		Type:      typ,
		Issuer:    issuer,
		Account:   account,
		Secret:    secret,
		Algorithm: alg,
		Digits:    digits,
	}
	switch typ {
	case TypeTOTP:
		out.Period = DefaultPeriod
		if p := query.Get("period"); p != "" {
			sec, err := strconv.ParseInt(p, 10, 64)
			if err != nil || sec <= 0 || sec > int64((1<<63-1)/time.Second) {
				return URI{}, fmt.Errorf("%w: invalid period %q", ErrInvalidURI, p)
			}
			out.Period = time.Duration(sec) * time.Second
		}
	case TypeHOTP:
		c := query.Get("counter")
		if c == "" {
			return URI{}, fmt.Errorf("%w: missing counter", ErrInvalidURI)
		}
		n, err := strconv.ParseUint(c, 10, 64)
		if err != nil {
			return URI{}, fmt.Errorf("%w: invalid counter %q", ErrInvalidURI, c)
		}
		out.Counter = n
	}
	return out, nil
}

func parseURIAlgorithm(s string) (Algorithm, error) {
	if s == "" {
		return SHA1, nil
	}
	switch strings.ToUpper(strings.ReplaceAll(s, "-", "")) {
	case "SHA1":
		return SHA1, nil
	case "SHA256":
		return SHA256, nil
	case "SHA512":
		return SHA512, nil
	default:
		return "", fmt.Errorf("unsupported algorithm %q", s)
	}
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r < ' ' || r == 0x7f
	})
}
