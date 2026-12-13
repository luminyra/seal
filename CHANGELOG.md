# Changelog

## [Unreleased]

### Planned for v0.2.0

- Added `Token.Tenant` and `Claims.Tenant` for the optional `tid` claim. Move any existing `tid` value from `Token.Extra` to `Token.Tenant`.
- Retain the verified bearer token privately for `Forward`. This lets downstream calls reuse the request identity.
- Added `TokenSource`, cached OAuth 2.0 `ClientCredentials`, and an HTTP `Transport` for outbound bearer authentication. A client credentials token is reused for at most a day, however long `expires_in` says it lasts.
- `ErrForbidden` has a `Forbidden() bool` method, so a transport that does not import seal can answer 403 or `PermissionDenied`. `errors.Is` and its `SEAL_FORBIDDEN` code are unchanged.
- Added `LogAttrs` for the verified subject and tenant.
- `VerifierConfig`, `JWKSConfig` and `ClientConfig` have tags for conf and YAML, with `ClientSecret` secret and `Keys`, `Client` and `Now` excluded, and a `Validate` method that names each invalid setting by its key. `NewVerifier`, `JWKS` and `ClientCredentials` apply the same checks, so their error messages changed. **Breaking:** `NewVerifier` rejects a `JWKS` key source with a negative `TTL` or `MinRefresh`, which used to mean the default.
- Added `ParseKeyRing`, which loads a `KeyRing` from PEM-encoded PKCS #8 private keys, choosing each key's algorithm from its type. The first key signs and the rest are published for verification, for rotation.

## [0.1.0] - 2026-12-09

### Added

- Compact JWT verification with trusted static keys and a rotating JWKS cache.
- Bearer authentication for HTTP and gRPC middleware, verified claims in context and scope checks.
- Compact JWT signing with `Signer` for RS256, ES256, EdDSA and HS256.
- Concurrent signing-key management and rotation with `KeyRing`.
- Public JWKS publication with conditional HTTP requests through `KeyRing.Handler`.
- Signing key generation and automatic key IDs with `GenerateKey`.
