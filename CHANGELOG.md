# Changelog

## [Unreleased]

Planned version: v0.1.0.

### Changed

- Use `coll` and `fp` internally. The public API and behavior are unchanged.

### Added

- Compact JWT verification with trusted static keys and a rotating JWKS cache.
- Bearer authentication for HTTP and gRPC middleware, verified claims in context and scope checks.
- Compact JWT signing with `Signer` for RS256, ES256, EdDSA and HS256.
- Concurrent signing-key management and rotation with `KeyRing`.
- Public JWKS publication with conditional HTTP requests through `KeyRing.Handler`.
- Signing key generation and automatic key IDs with `GenerateKey`.
