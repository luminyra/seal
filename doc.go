// Package seal issues and verifies signed JWTs. A Signer issues tokens with
// the active key in a KeyRing. The ring publishes public keys as JWKS and
// supports rotation while old tokens remain valid.
//
// A Verifier checks tokens for a trusted issuer and audience using a KeyRing,
// static keys, or a remote JWKS endpoint. Authenticate and HTTP attach
// verified Claims to the context.
//
// Forward supplies the bearer token from an authenticated request. For
// background calls, use a ClientCredentials source as its fallback.
package seal
