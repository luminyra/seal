# Changelog

## [Unreleased]

## [0.11.1] - 2026-12-29

Released as `v0.11.1`.

### Dependencies

- [`seal`](https://github.com/luminyra/seal/compare/v0.11.0...v0.11.1) updates its Go module dependencies, including `mint v0.2.1`.

## [0.11.0] - 2026-12-27

Released as `v0.11.0`.

### Added

- `safe.Config`: the keys of a keyring as a section of a service's configuration, `key` or `key_file`, `key_id` and the `previous` keys by ID, whose `Keyring` method returns the keyring and names the setting at fault in its errors.

## [0.10.0] - 2026-12-23

Released as `v0.10.0`.

### Added

- Package `otp`: standard-library-only HOTP (RFC 4226) and TOTP (RFC 6238) one-time passwords (`NewHOTP`, `NewTOTP`, `SHA1`/`SHA256`/`SHA512`, 6 or 8 digits, configurable period and skew, constant-time verification and `VerifyAfter` replay protection returning the matched time step), secret generation and tolerant Base32 encoding (`GenerateSecret`, `EncodeSecret`, `DecodeSecret`), `otpauth://` URI building and parsing (`URI.Format`, `ParseURI`, `TOTP.URI`, `HOTP.URI`), and single-use Crockford Base32 recovery codes with normalization, SHA-256 or HMAC-SHA-256 hashing, and constant-time verification (`GenerateRecoveryCodes`, `NormalizeRecoveryCode`, `HashRecoveryCode`, `HashRecoveryCodeKeyed`, `VerifyRecoveryCode`, `VerifyRecoveryCodeKeyed`).

### Changed

- `JWKS` and `OIDC`: once the key set has expired, a token whose key is in it, within `MaxStale`, waits for a refresh for at most one second from the start of the refresh. After that the previous key is used and the refresh goes on in the background. An issuer that accepted connections and did not answer held up every request for up to ten seconds, and failed those with a shorter deadline. A refresh that takes less than a second still decides, so a withdrawn key is accepted no longer than before then; with a slower one it is accepted until the refresh ends. Key IDs that are not in the set wait for the refresh as before.
- `workload`: the token and key URLs follow the rule of the rest of seal: plain `http` is accepted for `localhost` and loopback addresses without `allow_http`. A URL without a host name, such as `https://:443`, is rejected.

## [0.9.2] - 2026-12-22

Released as `v0.9.2`.

### Security

- `HMACVerifier` checks a signature's timestamp, and its key's expiry, again once the body has arrived and once the `NonceCache` has answered, and keeps nonces longer than any signature is accepted. A captured request whose replay held its body back past the end of the window was accepted a second time, because the nonce had been forgotten by then. A request whose body takes longer than the window to arrive is now rejected.
- `workload`: `Identity.Transport` no longer sends the service token, nor one that the caller set, with a request that a redirect sent to another origin. Direct requests to several hosts through one transport each still carry it.
- `pass`: `HeaderCarrier.Del`, and so `Strip` and `Signer.Write`, removes a header whatever the case of its key. Keys written to the header map without canonicalization used to survive.

## [0.9.1] - 2026-12-20

Released as `v0.9.1`.

### Fixed

- `APIKeyVerifier`, `HMACVerifier` and `Introspector` report a request whose context ends while the key store or introspection endpoint is still answering as an error matching `ErrKeysUnavailable` and `context.Cause(ctx)`, so their `HTTP` handlers respond 503 instead of 401 with a challenge, like `Verifier`. Clients no longer discard valid credentials after a server-side timeout.
- A JWKS that publishes several usable keys under one `kid` (or several without one) no longer fails as a whole: only that identifier is ignored, with a warning, and tokens signed with the other keys keep verifying.
- `JWKS` and `OIDC` key lookups cancelled while a refresh runs return `context.Cause(ctx)` rather than `ctx.Err()`.
- The in-memory `NewNonceCache` forgets expired nonces in expiry order instead of scanning the whole cache under its lock once full.
- `workload`: `Identity.Authenticate` accepts the `Bearer` scheme in any case, as `seal` does (RFC 9110).

### Changed

- P-256 keys are checked for completeness through `PublicKey.Bytes` instead of the deprecated `X`/`Y` fields; JWT claim parsing no longer allocates a map per token; `workload` uses `cmp.Or`.

## [0.9.0] - 2026-12-18

Released as `v0.9.0`.

### Added

- Package `box`: seal a message to an X25519 public key so that only the holder of the private key opens it (ephemeral X25519, HKDF-SHA256 with the salt `eph.public ‖ recipient`, AES-256-GCM with associated data; `eph.public ‖ nonce ‖ ciphertext ‖ tag`), for services that relay secrets they may not read. `Seal`, `Open`, `SealString`, `OpenString`, `GenerateKey`, `ParsePublicKey`, `ParsePrivateKey` and `DecodeBase64`; the format is CryptoKit's, and a test pins a vector.

## [0.8.0] - 2026-12-16

Released as `v0.8.0`.

### Added

- Package `workload`: one identity per service, `spiffe://<trust domain>/<service>`, proven by a certificate for mutual TLS (with hot reload through mint) or by a ward service token in `Service-Authorization`. `Identity` gives server and client TLS configurations, HTTP clients that verify the service called, service tokens for HTTP and gRPC, and `Authenticate`/`HTTP`/`CallerOf`/`Require` to learn and check the calling service.
- `ClientConfig.Audience` sends the `audience` parameter of the client credentials grant.

## [0.7.0] - 2026-12-16

Released as `v0.7.0`.

### Changed

- Configuration structs carry `toml` tags instead of `yaml` tags, so services load them from TOML files with `github.com/luminyra/codec/toml` and `conf`. YAML configuration files no longer fill them. The README examples use TOML.

## [0.6.0] - 2026-12-15

Released as `v0.6.0`.

- Added safe.Keyring.ResealStringStrict for authenticated, restartable text key rotation.

## [0.5.0] - 2026-12-15

Released as `v0.5.0`.

- mTLS now uses the first allowed identity as the subject in SPIFFE, URI, DNS, email and common name order. Review subject-based policies before upgrading. MaxConcurrentLoads defaults to 32 per credential verifier.

- Bound credential loads, isolate negative entries, select an allowed mTLS identity, use uncompressed ES256 points and add strict authenticated strings.

## [0.4.0] - 2026-12-15

Released as `v0.4.0`.

### Added

- `VerifierConfig.Types` lists the accepted JOSE `typ` headers. When set, a token without `typ` or with another value is rejected, so an ID token from the same issuer is not taken for an access token (RFC 8725, section 3.11). Values compare case-insensitively and ignore an `application/` prefix. It applies to every key source, including `OIDC`, and reads `AUTH_TYPES` through conf. Without it any `typ` is accepted, as before.
- `AccessTokenType` (`at+jwt`), the typ of RFC 9068 access tokens, for `SignerConfig.Type` and `VerifierConfig.Types`.
- Package `pass`: a gateway-to-service identity contract. `Identity` (issuer, subject, app, session, device, platform, roles, org, org roles, scopes, auth method, client IP) travels in `Identity-*` headers. `Strip`, `Write` and `Read` handle them unsigned; `Signer.Write` adds an HMAC-SHA256 `Identity-Signature` with a timestamp, and `Verifier.Read` checks it in constant time against several secrets for rotation, within a clock skew. `Verifier` implements `seal.RequestAuthenticator` and has `HTTP`, putting the identity and matching `seal.Claims` in the context. `FromClaims` builds an identity from verified JWT claims (`sid`, `device_id`, `platform`, `roles`, `org_id`, `org_roles`), and `HeaderCarrier` and `MapCarrier` adapt `http.Header` and message headers.
- Package `safe`: an AES-256-GCM `Keyring` for secrets at rest, sealing with its first key and opening with any, with associated data, `Stale` checks, a binary form (`Seal`, `Open`) compatible with ward's secretbox and a text form (`SealString`, `OpenString`) compatible with weir's `internal/secret` through `WithScheme("wenc1")`. `ParseKeyring`, `ParseKey` and `GenerateKey` read and make keys.

## [0.3.0] - 2026-12-14

Released as `v0.3.0`.

### Added

- Opaque tokens of your own: `GenerateOpaqueToken` returns 256 random bits as 43 URL-safe base64 characters with their SHA-256 hash, and `HashOpaqueToken` hashes a presented token for lookup, for refresh tokens and emailed links. They share `HashAPIKey`'s hashing.
- `TimingFloor(d)` returns a wait that makes work take at least `d`, so that response times do not reveal whether an account exists.
- `RequestAuthenticator`, implemented by every authenticator in seal, and `Authenticated(a, challenge, next)`, which answers 401, 403 or 503 by the error. `Verifier` gained `AuthenticateRequest`, and `Verifier.HTTP` is now built on `Authenticated`, with unchanged responses.
- API keys: `GenerateAPIKey` makes prefixed base62 keys with a CRC-32 checksum, `HashAPIKey` hashes them with SHA-256 for storage, and `APIKeyVerifier` checks them against an `APIKeyStore` (or `StaticAPIKeys`) with a constant-time hash comparison, expiry, a bounded per-ID cache and header, query or Bearer extraction.
- HMAC request signing: `HMACSigner` signs a request, or every request as an `http.RoundTripper`, over the method, path, query, chosen headers, body digest, timestamp, key ID and optional nonce; `HMACVerifier` checks it within a clock skew window against an `HMACKeyStore` (or `StaticHMACKeys`), with optional replay protection through a `NonceCache` (`NewNonceCache` is in memory).
- OpenID Connect discovery: `OIDC` is a key source that finds the JWKS through the provider's discovery document and refreshes it like a key set, and `Discover` returns the `ProviderMetadata`.
- RFC 7662 token introspection: `Introspector` verifies opaque bearer tokens with HTTP Basic or Bearer client authentication, issuer and audience checks, a timeout, and a cache of active results bounded by `exp` and of inactive ones.
- Mutual TLS: `MTLS` reads the identity of a verified client certificate, preferring its SPIFFE ID, and checks it against `uri:`, `dns:`, `email:` and `cn:` patterns, granting scopes per pattern. `AuthenticateTLS` takes a `tls.ConnectionState`, such as gRPC's.
- `APIKeyConfig`, `HMACConfig`, `IntrospectionConfig` and `MTLSConfig` carry conf and YAML tags and a `Validate` method, like the other configurations.

### Changed

- `ErrKeysUnavailable` also reports a failing API key store, HMAC key store, nonce cache or introspection endpoint, not only a failing key source.
- JWKS redirect errors no longer name JWKS, as the same client policy now serves OpenID Provider discovery.

## [0.2.0] - 2026-12-14

Released as `v0.2.0`.

### Changed

- Added `Token.Tenant` and `Claims.Tenant` for the optional `tid` claim. Move any existing `tid` value from `Token.Extra` to `Token.Tenant`.
- Retain the verified bearer token privately for `Forward`. This lets downstream calls reuse the request identity.
- Added `TokenSource`, cached OAuth 2.0 `ClientCredentials`, and an HTTP `Transport` for outbound bearer authentication. A client credentials token is reused for at most a day, however long `expires_in` says it lasts.
- `ErrForbidden` has a `Forbidden() bool` method, so a transport that does not import seal can answer 403 or `PermissionDenied`. `errors.Is` and its `SEAL_FORBIDDEN` code are unchanged.
- Added `LogAttrs` for the verified subject and tenant.
- A JWKS key set that has expired is refreshed without waiting for `MinRefresh`, which now limits only refreshes for unknown key IDs and the request that refreshes it no longer ends with the caller's context. A failed refresh is retried after five seconds, and the previous keys stay in use meanwhile for up to the new `JWKSConfig.MaxStale` (default one hour). Freshness from `Cache-Control` is at least `MinRefresh` unless `TTL` is shorter. Before, `no-cache`, a short `max-age`, a cancelled request or one network error could reject every token for a minute.
- Added `JWKSConfig.Now` for tests.
- `Transport` no longer adds its token to a request that a redirect sent to another scheme, host or port.
- **Breaking:** `Verify` rejects a token without a `sub` claim, or with an empty one, so `Claims.Subject` always identifies the caller. Set the new `VerifierConfig.AllowEmptySubject` to accept such tokens. `Signer` already required a subject.
- **Breaking:** when the key source fails rather than lacks the key, for example because the JWKS endpoint is down or times out, `Verify` returns an error matching the new `ErrKeysUnavailable` and the cause instead of `ErrUnauthenticated`, and logs it at warning level unless the context is done. `Verifier.HTTP` answers 503 without a Bearer challenge for it. A custom `KeySource` must return an error matching `ErrUnauthenticated` for an unknown key; any other error now counts as unavailable. While a JWKS fetch keeps failing, lookups the cached key set cannot answer report that failure too.
- `ErrUnauthenticated`, `ErrForbidden` and `ErrKeysUnavailable` have an `HTTPStatus() int` method returning 401, 403 and 503, so `trans.Public` maps them without importing seal. They and `ErrInvalidToken` are created with `errs.Sentinel`, which needs the next errs release.
- **Breaking:** `NewVerifier` rejects a `JWKS` URL that is not absolute or does not use HTTPS, unless its host is a loopback address or the new `JWKSConfig.AllowHTTP` is set. JWKS redirects must meet the same rule, and the client's own redirect policy still applies. Symmetric (`oct`) keys in a fetched key set are ignored, so HS256 verifies only with secrets given to `StaticKeys`. JWKS fetch errors keep their cause.
- **Breaking:** `NewVerifier` rejects a `StaticKeys` value of an unsupported type or size, such as a string, an `rsa.PublicKey` value or an RSA key shorter than 2048 bits, which could never verify a token.
- Within the refresh window before a client credentials token expires, `Token` returns the cached token at once and refreshes it in the background, retrying a failed refresh at most every five seconds. Before, every call waited for the token endpoint, up to ten seconds each when it hung.
- `LogAttrs` omits `user.id` when the subject is empty.
- **Breaking:** `RequireScopes` returns an error matching `ErrUnauthenticated` instead of `ErrForbidden` when ctx has no verified claims, so an anonymous caller gets 401 or `Unauthenticated` rather than 403 or `PermissionDenied`. Claims that lack a scope still give `ErrForbidden`.
- The `scp` and `scope` claims are each accepted as a space-separated string or an array of strings, like `aud`. Before, a string `scp`, as Entra ID writes it, or an array `scope` rejected the whole token. Any other JSON value still does.
- `VerifierConfig`, `JWKSConfig` and `ClientConfig` have tags for conf and YAML, with `ClientSecret` secret and `Keys`, `Client` and `Now` excluded, and a `Validate` method that names each invalid setting by its key. `NewVerifier`, `JWKS` and `ClientCredentials` apply the same checks, so their error messages changed. **Breaking:** `NewVerifier` rejects a `JWKS` key source with a negative `TTL` or `MinRefresh`, which used to mean the default.
- While a key source keeps failing, `Verify` logs a warning for the first failure and every tenth after it, the others at debug level, and one info record when the source works again.
- Added `ParseKeyRing`, which loads a `KeyRing` from PEM-encoded PKCS #8 private keys, choosing each key's algorithm from its type. The first key signs and the rest are published for verification, for rotation.

## [0.1.0] - 2026-12-09

### Added

- Compact JWT verification with trusted static keys and a rotating JWKS cache.
- Bearer authentication for HTTP and gRPC middleware, verified claims in context and scope checks.
- Compact JWT signing with `Signer` for RS256, ES256, EdDSA and HS256.
- Concurrent signing-key management and rotation with `KeyRing`.
- Public JWKS publication with conditional HTTP requests through `KeyRing.Handler`.
- Signing key generation and automatic key IDs with `GenerateKey`.
