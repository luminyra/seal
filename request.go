package seal

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// RequestAuthenticator authenticates an incoming HTTP request and returns a
// context carrying the verified Claims, which FromContext and RequireScopes
// read. Verifier, APIKeyVerifier, HMACVerifier, Introspector and MTLS
// implement it, so a gateway can treat every credential type alike.
//
// Errors follow Verify: one matching ErrUnauthenticated for missing or
// invalid credentials, ErrForbidden for a known caller that is not allowed,
// and ErrKeysUnavailable when the credentials could not be checked.
type RequestAuthenticator interface {
	AuthenticateRequest(r *http.Request) (context.Context, error)
}

// Authenticated requires a request that a authenticates and passes it to next
// with the verified context. It responds 503 to an error matching
// ErrKeysUnavailable, 403 to one matching ErrForbidden and 401 to any other,
// with a WWW-Authenticate header naming challenge unless it is empty. The
// HTTP methods of the authenticators in seal call it with their own scheme.
func Authenticated(a RequestAuthenticator, challenge string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := a.AuthenticateRequest(r)
		if err == nil {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		writeAuthError(w, err, challenge)
	})
}

func writeAuthError(w http.ResponseWriter, err error, challenge string) {
	switch {
	case errors.Is(err, ErrKeysUnavailable):
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	case errors.Is(err, ErrForbidden):
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
	default:
		if challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
	}
}

// withIdentity returns ctx carrying claims and, when it is not empty, the
// bearer token that Forward passes on.
func withIdentity(ctx context.Context, claims *Claims, token string) context.Context {
	return context.WithValue(ctx, claimsKey{}, &identity{claims: claims, token: token})
}

// unavailable wraps err, the failure of a key store or authorization server,
// so that it matches ErrKeysUnavailable and the cause.
func unavailable(err error) error {
	if errors.Is(err, ErrKeysUnavailable) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
}
