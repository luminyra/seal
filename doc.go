// Package seal issues and verifies signed JWTs. A Signer issues tokens with
// the active key in a KeyRing. The ring publishes public keys as JWKS and
// supports rotation while old tokens remain valid.
//
// A Verifier checks tokens for a trusted issuer and audience using a KeyRing,
// static keys, a remote JWKS endpoint, or the key set an OpenID Provider
// names in its discovery document (OIDC). Authenticate and HTTP attach
// verified Claims to the context.
//
// Other credentials yield the same Claims: API keys (APIKeyVerifier, with
// keys made by GenerateAPIKey and stored as hashes), HMAC-signed requests
// (HMACSigner and HMACVerifier), opaque tokens checked by RFC 7662
// introspection (Introspector) and mutual TLS client certificates (MTLS).
// Each implements RequestAuthenticator, so a gateway can treat them alike.
//
// Forward supplies the bearer token from an authenticated request. For
// background calls, use a ClientCredentials source as its fallback.
//
// Package github.com/luminyra/seal/pass carries a verified identity from a
// gateway to the services behind it in signed headers, package
// github.com/luminyra/seal/safe seals secrets at rest with a rotating
// AES-256-GCM keyring, package github.com/luminyra/seal/box seals messages to
// an X25519 public key, and package github.com/luminyra/seal/otp provides
// HOTP/TOTP one-time passwords, otpauth:// URIs and single-use recovery codes.
package seal
