package pass

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luminyra/seal"
)

// MinSecretSize is the least number of bytes in a signing secret.
const MinSecretSize = 32

// signatureLabel starts the signed message and names its version.
const signatureLabel = "SEAL-IDENTITY-V1"

// SignerConfig configures a Signer.
type SignerConfig struct {
	// Secret is the key shared with the services, at least MinSecretSize
	// random bytes. Required.
	Secret []byte
	// Now supplies the signing time. Nil uses time.Now.
	Now func() time.Time
}

// Signer writes signed identity headers. It is safe for concurrent use.
type Signer struct {
	secret []byte
	now    func() time.Time
}

// NewSigner validates cfg and returns a Signer.
func NewSigner(cfg SignerConfig) (*Signer, error) {
	if len(cfg.Secret) < MinSecretSize {
		return nil, fmt.Errorf("pass: the signing secret must have at least %d bytes", MinSecretSize)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Signer{secret: slices.Clone(cfg.Secret), now: cfg.Now}, nil
}

// Write strips c, writes the headers of id and signs them in
// HeaderSignature. The signature is the unpadded base64url HMAC-SHA256,
// keyed with the secret, of these lines joined by line feeds: the label
// SEAL-IDENTITY-V1, the Unix time in seconds, then the value of each identity
// header in the order of the Header constants, from HeaderIssuer to
// HeaderClientIP, with an empty line for an absent one. On ErrInvalid, c is
// stripped and nothing is written.
func (s *Signer) Write(c Carrier, id Identity) error {
	values, err := write(c, id)
	if err != nil {
		return err
	}
	t := s.now().Unix()
	c.Set(HeaderSignature, "t="+strconv.FormatInt(t, 10)+",v1="+base64.RawURLEncoding.EncodeToString(sign(s.secret, t, values)))
	return nil
}

func sign(secret []byte, t int64, values []string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signatureLabel + "\n" + strconv.FormatInt(t, 10)))
	for _, v := range values {
		mac.Write([]byte("\n" + v))
	}
	return mac.Sum(nil)
}

// VerifierConfig configures a Verifier.
type VerifierConfig struct {
	// Secrets are the keys the gateways sign with, each at least
	// MinSecretSize bytes. A signature made with any of them is accepted,
	// so to rotate, add the new secret here, then sign with it, then remove
	// the old one. Required.
	Secrets [][]byte
	// Skew is how far a signature's time may be from the current time,
	// either way. Zero selects one minute.
	Skew time.Duration
	// Now supplies the verification time. Nil uses time.Now.
	Now func() time.Time
}

// Verifier reads identity headers that a Signer wrote. It is safe for
// concurrent use.
type Verifier struct {
	secrets [][]byte
	skew    time.Duration
	now     func() time.Time
}

// NewVerifier validates cfg and returns a Verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if len(cfg.Secrets) == 0 {
		return nil, errors.New("pass: at least one secret is required")
	}
	v := &Verifier{skew: cfg.Skew, now: cfg.Now}
	for _, secret := range cfg.Secrets {
		if len(secret) < MinSecretSize {
			return nil, fmt.Errorf("pass: each secret must have at least %d bytes", MinSecretSize)
		}
		v.secrets = append(v.secrets, slices.Clone(secret))
	}
	if v.skew < 0 {
		return nil, errors.New("pass: the skew must not be negative")
	}
	if v.skew == 0 {
		v.skew = time.Minute
	}
	if v.now == nil {
		v.now = time.Now
	}
	return v, nil
}

// Read returns the identity in the headers of c after checking their
// signature in constant time against each secret, and its time against
// Skew. A missing, malformed, wrong or expired signature returns an error
// matching seal.ErrUnauthenticated, and so does a header value that Write
// could not have written. A signature is valid for any request within Skew:
// keep the gateway's traffic to the services on a private network.
func (v *Verifier) Read(c Carrier) (Identity, error) {
	id, values, err := decode(c)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", seal.ErrUnauthenticated, err)
	}
	t, sig, ok := parseSignature(c.Get(HeaderSignature))
	if !ok {
		return Identity{}, fmt.Errorf("%w: missing or malformed identity signature", seal.ErrUnauthenticated)
	}
	if d := v.now().Sub(time.Unix(t, 0)); d > v.skew || d < -v.skew {
		return Identity{}, fmt.Errorf("%w: identity signature outside the allowed clock skew", seal.ErrUnauthenticated)
	}
	valid := false
	for _, secret := range v.secrets {
		// Check every secret, so that timing does not tell which one matched.
		valid = hmac.Equal(sign(secret, t, values), sig) || valid
	}
	if !valid {
		return Identity{}, fmt.Errorf("%w: invalid identity signature", seal.ErrUnauthenticated)
	}
	return id, nil
}

// parseSignature reads "t=<seconds>,v1=<base64url>".
func parseSignature(header string) (int64, []byte, bool) {
	var t int64
	var sig []byte
	var seenT, seenSig bool
	for part := range strings.SplitSeq(header, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		switch {
		case !ok:
			return 0, nil, false
		case key == "t" && !seenT:
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				return 0, nil, false
			}
			t, seenT = n, true
		case key == "v1" && !seenSig:
			b, err := base64.RawURLEncoding.Strict().DecodeString(value)
			if err != nil || len(b) != sha256.Size {
				return 0, nil, false
			}
			sig, seenSig = b, true
		default:
			return 0, nil, false
		}
	}
	return t, sig, seenT && seenSig
}

// AuthenticateRequest reads the signed identity in r's headers, which must
// name a subject, and returns a context carrying it for FromContext, and
// its Claims for seal.FromContext and seal.RequireScopes. It implements
// seal.RequestAuthenticator.
func (v *Verifier) AuthenticateRequest(r *http.Request) (context.Context, error) {
	id, err := v.Read(HeaderCarrier(r.Header))
	if err != nil {
		return r.Context(), err
	}
	if id.Subject == "" {
		return r.Context(), fmt.Errorf("%w: identity without a subject", seal.ErrUnauthenticated)
	}
	return WithIdentity(seal.WithClaims(r.Context(), id.Claims()), id), nil
}

// HTTP passes requests with a valid signed identity to next, and answers
// others 401.
func (v *Verifier) HTTP(next http.Handler) http.Handler {
	return seal.Authenticated(v, "", next)
}
