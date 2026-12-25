<img align="right" src="https://images.luminyra.dev/luminyra/github/seal/logo-v5.webp" alt="A coral wax seal on a cream credential slip." width="96" height="96">

# seal

Issue and verify compact signed JWTs in Go 1.27 services, and authenticate
API keys, signed requests, opaque tokens and client certificates the same way.
Pass a gateway's verified identity to the services behind it, and seal
secrets at rest.

<p align="center">
  <img src="https://images.luminyra.dev/luminyra/github/seal/cover-v4.webp" alt="A checkmark in a wax seal marks a signed letter." width="640">
</p>

A verifier checks the signature, issuer, audience, expiration and any issued-at or not-before dates.
RS256, ES256 and EdDSA are enabled by default. To accept HS256, explicitly
list it in Algorithms and configure a symmetric secret of at least 32 bytes.

```go
v, err := seal.NewVerifier(seal.VerifierConfig{
    Issuer: "https://issuer.example", Audience: []string{"orders"},
    Keys: seal.JWKS("https://issuer.example/keys", seal.JWKSConfig{}),
})
if err != nil {
    return err
}
mux.Handle("/orders", v.HTTP(orders))
```

Pass `v.Authenticate` to `mw.Authenticate` on the gRPC endpoint. An
authenticated handler can retrieve the verified identity with `seal.FromContext`
and require all its permissions with `seal.RequireScopes(ctx, "orders:write")`,
which reports `seal.ErrUnauthenticated` when ctx has no verified claims and
`seal.ErrForbidden` when they lack a scope. The `scp` and `scope` claims may
each be a space-separated string or an array of strings.
Clients receive generic authentication errors. HTTP responds with status 401
and a Bearer challenge. Authorization failures match `seal.ErrForbidden`.
Tokens must have a non-empty `sub` claim unless `AllowEmptySubject` is set.
When the key source fails, for example because the JWKS endpoint is down,
`Verify` logs a warning, for the first failure and every tenth after it, and
an info record when the source recovers, and returns an error matching
`seal.ErrKeysUnavailable`
and the cause instead of `seal.ErrUnauthenticated`, and HTTP responds with
status 503, so clients retry rather than discard a valid token. The three
errors have an `HTTPStatus` method returning 401, 403 and 503.

JWKS caches each trusted issuer's keys for the smaller of the configured TTL
(default one hour) and HTTP max-age, but at least MinRefresh (default one
minute) unless TTL is shorter, so `no-cache` does not mean a request per token.
An unknown key ID prompts a refresh at most once per MinRefresh. If a refresh
fails, the previous keys stay in use for up to `MaxStale` (default one hour)
after they expire, and the fetch is retried every five seconds. A refresh that
has run for a second goes on in the background, and tokens signed with a
previous key no longer wait for it, so an issuer that hangs holds up a request
for a second at most instead of ten. One that answers within the second decides
at once: a key it has withdrawn is refused. Tokens with a key ID not seen before
wait until the refresh ends. The JWKS URL
must use HTTPS, unless its host is a loopback address or `AllowHTTP` is set,
and redirects must too. Symmetric (`oct`) keys in a fetched set are ignored.
`StaticKeys` accepts locally managed public keys; `NewVerifier` rejects a
value of an unsupported type or size.

An issuer that signs several kinds of JWT with the same keys, such as access
tokens and OpenID Connect ID tokens, tells them apart by the JOSE `typ`
header. Set `Types` to accept only the kinds you expect; RFC 8725 asks
verifiers to do so. `seal.AccessTokenType` is `at+jwt`, the type of RFC 9068
access tokens, which ward issues:

```go
v, err := seal.NewVerifier(seal.VerifierConfig{
    Issuer: "https://ward.example", Audience: []string{"chat"},
    Keys:  seal.OIDC("https://ward.example", seal.JWKSConfig{}),
    Types: []string{seal.AccessTokenType},
})
```

With `Types` set, a token without `typ` or with another value is rejected
(`ErrUnauthenticated`), so an ID token is never taken for an access token.
Values compare case-insensitively, and an `application/` prefix is ignored,
so `at+jwt` also matches `application/at+jwt`. Without `Types`, as before,
any `typ` is accepted. It works with every key source, `StaticKeys`, `JWKS`,
`OIDC` and a `KeyRing`, and reads `AUTH_TYPES` through conf. Issue such
tokens with `SignerConfig{Type: seal.AccessTokenType}`.

`VerifierConfig`, `JWKSConfig`, `ClientConfig`, `APIKeyConfig`, `HMACConfig`,
`IntrospectionConfig` and `MTLSConfig` carry tags for
[conf](https://github.com/luminyra/conf) and TOML, with `ClientSecret` marked
secret, and check their settings with `Validate`, so a service can load them
from its configuration. Set key sources, stores, `Client` and `Now` in code.

Credential caches limit simultaneous backend loads to 32 per verifier by default. Configure MaxConcurrentLoads (max_concurrent_loads) for API key, HMAC and introspection verifiers. Zero selects the default. Negative entries have a separate capacity of one eighth of the positive cache, with at least one slot when caching is enabled.

## Sign tokens

<p align="center">
  <a href="https://images.luminyra.dev/luminyra/github/seal/demo-v4.webp"><img src="https://images.luminyra.dev/luminyra/github/seal/demo-v4.webp" alt="A valid JWT passes signature verification. Editing its payload without signing it again breaks verification." width="760"></a>
</p>

Generate a key with `GenerateKey` or supply a `SigningKey` backed by a
`crypto.Signer` from your KMS or HSM. The key ring probes each key on
registration. Pass the ring and issuer to `NewSigner`.

```go
key, err := seal.GenerateKey("EdDSA")
if err != nil {
    return err
}
ring, err := seal.NewKeyRing(key)
if err != nil {
    return err
}
signer, err := seal.NewSigner(seal.SignerConfig{
    Issuer: "https://issuer.example", Keys: ring,
})
if err != nil {
    return err
}
raw, err := signer.Sign(ctx, seal.Token{
    Subject: "customer-7", Audience: []string{"orders"},
    Scopes: []string{"orders:read"},
})
if err != nil {
    return err
}
```

Keys kept in configuration load with `ParseKeyRing`, which reads PEM-encoded
PKCS #8 private keys, as `openssl genpkey` writes them, and picks each key's
algorithm from its type: P-256 for ES256, Ed25519 for EdDSA and RSA of at least
2048 bits for RS256. The first key signs; the others are published for
verification only, so rotation is putting a new key first and dropping the old
one once its tokens have expired.

```go
ring, err := seal.ParseKeyRing([]byte(cfg.SigningKeys))
```

Tokens default to a 15-minute lifetime with a maximum of 24 hours. A verifier
in the issuing service can use the same ring as its key source. See
[the signing and verification example](example_test.go).

## Call other services

Set `Token.Tenant` when issuing a token to include the optional `tid` claim.
The verifier makes it available as `Claims.Tenant`. Each service verifies
the access token it receives and uses those verified claims for identity.

Use `Forward` to carry a request's verified bearer token to another service.
For scheduled jobs and consumers, configure an OAuth 2.0 client credentials
source as the fallback. Keep the client secret in your application's secret
store.

```go
tokens, err := seal.ClientCredentials(seal.ClientConfig{
    TokenURL: "https://ward.internal/oauth2/token", ClientID: id, ClientSecret: secret,
})
if err != nil {
    return err
}
source := seal.Forward(tokens)
unary, stream := mw.ClientChain(mw.Bearer(source))
conn, err := rpc.Dial("disc:///orders", rpc.ClientOptions{
    Discoverer: directory, TLS: tlsConfig,
    UnaryInterceptors: unary, StreamInterceptors: stream,
})
if err != nil {
    return err
}
defer conn.Close()

httpClient := &http.Client{Transport: &seal.Transport{Source: source}}
```

Pass the request context to downstream calls. `mw.Bearer` replaces outgoing
authorization metadata. `Transport` preserves an explicit Authorization header,
and adds its token after a redirect only when the scheme and host, port
included, match the original request.
Use TLS or an encrypted service mesh for the gRPC connection. The token endpoint
uses HTTPS by default, with loopback HTTP and an explicit `AllowHTTP` option.
The source refreshes a token in the background shortly before it expires,
keeps handing out the cached token meanwhile, and retries a failed refresh
every five seconds until the token expires. Callers wait only when no valid
token is cached, and then share one request.

Pass `seal.LogAttrs` to `obs.NewHandler` to include `user.id` and, when present,
`tenant.id` in log records.

## Identify services

Package `workload` gives each service of a platform one identity, the
SPIFFE ID `spiffe://<trust domain>/<service>`, and two ways to prove it:

- a certificate from the platform's authority, with that ID as URI and the
  service name as DNS name, for mutual TLS;
- a ward service token, an access token that ward issues the service by the
  client credentials grant, with that ID as subject and the service called
  as audience. It travels in `Service-Authorization` (gRPC metadata
  `service-authorization`), so the `Authorization` of the user a call acts
  for passes beside it, and it proves the caller where TLS ends before the
  service, such as at a proxy.

Each service reads an `[identity]` section:

```toml
[identity]
enabled = true
trust_domain = "luminyra.internal"
cert_file = "/certs/bell.pem"
key_file = "/certs/bell-key.pem"
ca_file = "/certs/ca.pem"
client_certs = "require"   # or "optional" for a listener that browsers reach too
callers = []               # services that may call this one; empty for all

[identity.tokens]
issuer = "https://auth.example"
service = "ward"           # reach ward itself with mutual TLS
token_url = "https://ward:8080/oauth2/token"
jwks_url = "https://ward:8080/.well-known/jwks.json"
client_secret = "..."      # the service's secret in ward; omit to accept tokens only
```

```go
id, err := workload.New(cfg.Identity, "bell", logger) // nil when disabled
server.TLSConfig = id.ServerTLS()                     // or credentials.NewTLS for gRPC
handler = id.HTTP(handler)                            // learns the caller

client := id.HTTPClient("ward") // verifies that the server is ward
client.Transport = id.Transport(client.Transport, "ward")
```

A server finds the caller with `id.HTTP` or `id.Authenticate`, which take
the verified client certificate and the service token alike, and reads it
with `workload.CallerOf`. `workload.Require(ctx, "coffer", "atoll")` admits
those services only. A certificate and a token that name different services,
or a token that fails verification, are refused; `callers` applies to both.
For gRPC, pass `id.Credentials(audience)` to `grpc.WithPerRPCCredentials` and
`id.ClientTLS(service)` to `credentials.NewTLS`; `mw.Workload` in trans/rpc
authenticates on the server. One transport may call several hosts, but a
request that a redirect sent to another origin carries no service token. Run `id.Run` to pick up renewed certificates.
Every method of a nil `*workload.Identity` serves and calls in plain text, so
a disabled section needs no branches.

## Publish keys and rotate

Mount `ring.Handler(0)` at your JWKS URL to serve public keys with a five-minute
cache lifetime and an ETag. Use RS256, ES256 or EdDSA for verifiers that fetch
keys over HTTP. Provision HS256 secrets directly over a trusted channel.

| Step | Operation | Wait at least |
| --- | --- | --- |
| 1 | `Add(next)` publishes the new public key. | Until all verifiers' JWKS caches expire. The handler's default max-age is five minutes. |
| 2 | `Activate(next.ID)` starts signing with the new key. | Until all tokens signed by the previous key expire. Allow the signer's `MaxTTL` plus the verifier's `Leeway`. |
| 3 | `Remove(old.ID)` stops publishing the previous public key. | — |

An unknown key ID can trigger an early refresh. `JWKSConfig.MinRefresh` limits
that refresh to once per minute by default. Requests using a new key can fail
during that interval if a verifier still caches the previous key set.

## Other credentials

Besides JWTs, seal authenticates API keys, HMAC-signed requests, opaque
tokens and mutual TLS client certificates. It also issues opaque tokens
for your own sessions and links, and hides how long sensitive work took. Each authenticator puts the same
`*seal.Claims` in the context, so `FromContext`, `RequireScopes` and
`LogAttrs` work unchanged, and each implements `RequestAuthenticator`:

```go
type RequestAuthenticator interface {
    AuthenticateRequest(r *http.Request) (context.Context, error)
}
```

`Verifier`, `APIKeyVerifier`, `HMACVerifier`, `Introspector` and `MTLS` all
have it, and an `HTTP(next)` method built on `seal.Authenticated(a,
challenge, next)`, which answers 401 for `ErrUnauthenticated`, 403 for
`ErrForbidden` and 503 for `ErrKeysUnavailable`. A gateway can pick an
authenticator per route and treat them alike. `ErrKeysUnavailable` now also
covers a failing API key store, HMAC key store, nonce cache or introspection
endpoint: the credentials could not be checked, so clients should retry.

### API keys

`GenerateAPIKey` makes a key like `ordk_3fQ9xKp2LmZa_<32 characters><6
characters>`: a prefix you choose, a 12-character public ID, a 32-character
secret with 190 bits of entropy, and a CRC-32 checksum, all base62, as GitHub
tokens are built. Show the key once and store only its `APIKey` record,
which holds the SHA-256 hash, never the key.

```go
key, record, err := seal.GenerateAPIKey("ordk")
if err != nil {
    return err
}
record.Subject, record.Scopes = partnerID, []string{"orders:read"}
err = store.Save(ctx, record) // your database; the key goes to the partner

keys, err := seal.NewAPIKeyVerifier(seal.APIKeyConfig{Prefix: "ordk", Store: store})
if err != nil {
    return err
}
mux.Handle("/orders", keys.HTTP(orders))
```

The verifier reads the key from `X-API-Key` (set `Header` to change it),
from a query parameter when `Query` names one, and from a Bearer
Authorization header with the key's prefix when `Bearer` is set; exactly one
must be present. It rejects a key with another prefix or a wrong checksum
without asking the store, looks the record up by ID through your
`APIKeyStore`, compares hashes in constant time and checks `ExpiresAt`.
Records, and unknown IDs, are cached for `CacheTTL` (default one minute, the
longest a revoked key keeps working) in up to `CacheSize` entries, and
concurrent misses share one lookup. `StaticAPIKeys` is an in-memory store.
Claims carry the record's subject, tenant, scopes and expiry, with `ID` set to
the key ID. `Authenticate` accepts a Bearer key for `mw.Authenticate`.
`Forward` does not pass API keys on.

### Opaque tokens of your own

Refresh tokens, links in emails (sign-in, password reset, address
confirmation) and invitation codes are random secrets that your own service
issues and later looks up. `GenerateOpaqueToken` returns 256 random bits as 43
URL-safe characters, and their SHA-256 hash; store only the hash, and find the
token again by `HashOpaqueToken` of what is presented:

```go
token, hash := seal.GenerateOpaqueToken()
err := sessions.Create(ctx, userID, hash, time.Now().Add(30*24*time.Hour))
// send token to the client, or put it in the link

session, err := sessions.ByHash(ctx, seal.HashOpaqueToken(presented))
```

A token of 256 random bits needs neither a salt nor a slow hash, and since the
lookup is by hash in your database, there is no secret comparison in Go to
time. Use an API key instead when people handle the credential and it lives
long: its prefix lets secret scanners find a leaked one, its checksum catches
a mistyped one before the store is asked, and its public ID names it in logs
and dashboards. An opaque token is handled by software, is short-lived or
single-use, and carries none of that. For opaque tokens that another server
issued, use `NewIntrospector`, below.

### Hide how long work took

Code that answers faster when an account does not exist, because it skips the
password hash or the email, tells an attacker which addresses are signed up.
`TimingFloor(d)` starts counting at once and returns a wait for the rest of
`d`, so every answer takes at least that long:

```go
wait := seal.TimingFloor(500 * time.Millisecond)
err := resetPassword(ctx, email) // does nothing for an unknown address
if waitErr := wait(ctx); waitErr != nil {
    return waitErr
}
return err
```

The wait returns at once once `d` has passed, and the cause of the context if
it ends first. Pick `d` above the usual duration of the slowest path; work
that takes longer than `d` still shows, so keep slow side effects such as
sending email off the request path where you can.

### Signed requests

`HMACSigner` signs an outgoing request with a shared secret; use it as an
`http.Client` transport, or call `Sign`. `HMACVerifier` checks the signature,
looks up the secret through an `HMACKeyStore` (or `StaticHMACKeys`), cached
like API keys, and passes the key's claims on.

```go
client := &http.Client{Transport: &seal.HMACSigner{
    KeyID: "partner-1", Secret: secret, Nonce: true,
}}

verifier, err := seal.NewHMACVerifier(seal.HMACConfig{
    Keys: keys, Nonces: seal.NewNonceCache(0),
})
if err != nil {
    return err
}
mux.Handle("/orders", verifier.HTTP(orders))
```

The signature is the hexadecimal HMAC-SHA256 of these lines, joined by line
feeds: `SEAL-HMAC-SHA256`, the Unix timestamp, the key ID, the nonce or an
empty line, the upper-case method, the escaped path, the query as
`url.Values.Encode` writes it (sorted keys, values in order), the signed
header names joined by `;`, one `name:value` line per signed header with
values trimmed and joined by `,` (`host` is the request host), and the
hexadecimal SHA-256 of the body. It travels as `Authorization:
SEAL-HMAC-SHA256 Credential=<key ID>, Timestamp=<seconds>, Nonce=<nonce>,
SignedHeaders=host;content-type, Signature=<hex>`. The `HMACSigner` doc
comment is the exact reference, and a test pins it.

The signer covers `host` and `content-type` by default; the verifier requires
`host` unless `Headers` says otherwise. Signatures more than `Skew` (default
five minutes) from the current time are rejected, judged once the body has
arrived, so a client must send its body within the window too. With a
`NonceCache`, every signature needs a nonce, and one seen within the window is
a replay; `NewNonceCache` keeps them in memory, so implement the interface
over a shared store when several instances verify, and never forget a nonce
before the `expires` it was stored with. The verifier reads up to
`MaxBody` (default 10 MiB) of the body to check its digest and hands the
handler an in-memory copy. Like `Transport`, the signer leaves a request that
a redirect sent to another origin unsigned.

### OpenID Connect discovery

`seal.OIDC(issuer, cfg)` is a key source that fetches
`<issuer>/.well-known/openid-configuration`, checks that its `issuer` equals
the configured one exactly and that `jwks_uri` uses HTTPS, and serves keys
from a JWKS source for that URI with the same configuration.

```go
v, err := seal.NewVerifier(seal.VerifierConfig{
    Issuer: "https://login.example", Audience: []string{"orders"},
    Keys: seal.OIDC("https://login.example", seal.JWKSConfig{}),
})
```

The discovery document is cached and refreshed like a key set: for TTL or its
max-age, at least MinRefresh, retried every five seconds while it fails, and
used stale while it is refetched. A changed `jwks_uri` replaces the key
source. `seal.Discover` returns the document, including the token and
introspection endpoints, for other uses.

### Opaque tokens

`NewIntrospector` asks an RFC 7662 introspection endpoint about bearer tokens
that are not JWTs.

```go
in, err := seal.NewIntrospector(seal.IntrospectionConfig{
    URL: meta.IntrospectionEndpoint, ClientID: id, ClientSecret: secret,
    Issuer: "https://login.example", Audience: []string{"orders"},
})
if err != nil {
    return err
}
mux.Handle("/orders", in.HTTP(orders))
```

The resource server authenticates with HTTP Basic, or with a Bearer token from
`Tokens`, such as a `ClientCredentials` source. An active token becomes claims
like a JWT's: `sub`, `tid`, `iss`, `aud`, `exp`, `iat`, `nbf`, `jti` and
`scope`, with the whole response in `Raw`. When `Issuer` or `Audience` is set
it must match, and the subject must not be empty unless `AllowEmptySubject`.
Active results are cached for `CacheTTL` (default one minute) but never past
`exp`, inactive ones for `NegativeTTL` (default ten seconds), and concurrent
misses share one request, bounded by `Timeout` (default five seconds). An
endpoint failure is `ErrKeysUnavailable`. `Forward` passes the opaque token
on like a JWT.

### Client certificates

`NewMTLS` reads the identity of a client certificate that the TLS server
verified, so set `ClientAuth: tls.RequireAndVerifyClientCert` and `ClientCAs`
in its `tls.Config`.

```go
m, err := seal.NewMTLS(seal.MTLSConfig{
    Allow: []string{"spiffe://prod.example/ns/*/sa/orders", "dns:*.billing.internal"},
    Scopes: map[string][]string{"spiffe://prod.example/ns/*/sa/orders": {"orders:write"}},
})
if err != nil {
    return err
}
mux.Handle("/orders", m.HTTP(orders))
```

`Allow` entries are `uri:`, `dns:`, `email:` or `cn:` followed by a
`path.Match` pattern, or a `spiffe://` pattern for a URI SAN; `*` does not
match `/`. The subject is the first allowed identity in SPIFFE, URI, DNS, email and common name order. `Scopes` grants scopes per entry.
A request without a verified certificate gets 401, and one whose certificate
matches no entry 403. For gRPC, pass the `tls.ConnectionState` from
`credentials.TLSInfo` to `AuthenticateTLS`.

## Trust the gateway

A gateway that has authenticated a caller tells the services behind it who
the caller is, so they need not verify the token again. Package
[`seal/pass`](pass) defines that contract: an `Identity`, the headers that
carry it, and an HMAC-SHA256 signature with a secret the gateway shares with
the services, so a service trusts the headers only from the gateway.

```go
type Identity struct {
    Issuer, Subject, App, Session, Device, Platform string
    Roles                                           []string
    Org                                             string
    OrgRoles, Scopes                                []string
    AuthMethod, ClientIP                            string
}
```

| Field | Header | From a JWT (`FromClaims`) |
| --- | --- | --- |
| `Issuer` | `Identity-Issuer` | `iss` |
| `Subject` | `Identity-Subject` | `sub` |
| `App` | `Identity-App` | the first `aud` |
| `Session` | `Identity-Session` | `sid` |
| `Device` | `Identity-Device` | `device_id`, else `sid` |
| `Platform` | `Identity-Platform` | `platform` |
| `Roles` | `Identity-Roles` | `roles` |
| `Org` | `Identity-Org` | `org_id`, else `tid` |
| `OrgRoles` | `Identity-Org-Roles` | `org_roles` |
| `Scopes` | `Identity-Scopes` | `scope` and `scp` |
| `AuthMethod` | `Identity-Auth-Method` | `jwt` |
| `ClientIP` | `Identity-Client-Ip` | set by the gateway |
| | `Identity-Signature` | `t=<Unix seconds>,v1=<signature>` |

Lists travel as items separated by one space, and an empty field is not
sent. `roles` and `org_roles` may each be an array of strings or a
space-separated string. The gateway writes them; `Signer.Write` first deletes
every inbound header that starts with `Identity-`, known or not and in any
case, so a caller
cannot pose as anyone:

```go
signer, err := pass.NewSigner(pass.SignerConfig{Secret: secret}) // 32 bytes or more
// for each request, after a seal authenticator succeeded:
claims, _ := seal.FromContext(ctx)
id, err := pass.FromClaims(claims)
if err != nil {
    return err
}
id.ClientIP = clientIP
err = signer.Write(pass.HeaderCarrier(outbound.Header), id)
```

Call `pass.Strip` on requests that a gateway forwards without an identity.
`Write` fails with `pass.ErrInvalid`, writing nothing, when a value has a
control character or surrounding whitespace, or a list item is empty or has
a space.

The service checks them with a `Verifier`. Its `HTTP` middleware answers 401
to a request without a valid signature, and passes on a context holding the
`Identity`, for `pass.FromContext`, and its `seal.Claims`, so
`seal.FromContext`, `seal.RequireScopes` and `seal.LogAttrs` work as behind a
JWT verifier:

```go
v, err := pass.NewVerifier(pass.VerifierConfig{Secrets: [][]byte{secret}})
if err != nil {
    return err
}
mux.Handle("/rooms", v.HTTP(rooms))
```

The same headers travel in messages: `pass.MapCarrier(msg.Headers)` adapts a
`map[string]string` such as `dove.Message.Headers`, with names compared
case-insensitively, and `v.Read(carrier)` returns the identity.

The signature is the unpadded base64url HMAC-SHA256 of these lines joined by
line feeds: `SEAL-IDENTITY-V1`, the Unix time in seconds, then the value of
each identity header in the order of the table, an empty line for an absent
one. `Read` compares it in constant time with the signature under each of
`Secrets`, so rotating is adding the new secret to the services, then
signing with it at the gateway, then removing the old one. It rejects a
signature more than `Skew` (default one minute) from its clock and a header
sent twice. A signature is not bound to one request, so a copy works for
`Skew`: keep gateway-to-service traffic on a private network. Where that
network already admits nothing but the gateway, `pass.Write` and `pass.Read`
carry the headers unsigned.

## Seal secrets at rest

Package [`seal/safe`](safe) encrypts secrets that a service must read back,
such as authenticator app seeds or upstream API keys, so that a copy of the
database alone does not give them away. A `Keyring` seals with AES-256-GCM
under its first key and opens with any of its keys, and associated data
binds each value to its owner:

```go
keys, err := safe.ParseKeyring(cfg.EncryptionKeys) // "2:<base64> 1:<base64>"
if err != nil {
    return err
}
sealed := keys.SealString(apiKey, providerID)
apiKey, err = keys.OpenString(sealed, providerID) // safe.ErrOpen for another owner
if keys.StaleString(sealed) {
    // sealed under an older key or not at all: seal it again
}
```

Keys are 32 random bytes in base64, as `safe.GenerateKey` or `openssl rand
-base64 32` makes them, separated by whitespace, each optionally named
`id:`. Rotate by putting a new key first, sealing stale values again, then
dropping the old key. `NewKeyring(keys ...safe.Key)` takes them in code.

`safe.Config` is the same as a section of a service's configuration: `key` or
`key_file`, `key_id`, and `previous` keys by ID. Its `Keyring` method returns
the keyring, and names the setting at fault in its errors; add `WithScheme` for
a label of the service's own.

`SealStringStrict` and `OpenStringStrict` authenticate even empty plaintext. The strict reader rejects an empty ciphertext.
For a rotation batch, call `ResealStringStrict(sealed, ad)`. On success, write the returned ciphertext only when changed and the stored value still matches the old ciphertext. A retry authenticates even a current-key value.

`SealString` writes `seal1:<key ID>:<base64url of nonce, ciphertext and
tag>`, for a text column; the empty string seals to the empty string. `Seal`
writes bytes, for a binary column: the first four bytes of the key's SHA-256,
the 12-byte nonce, the ciphertext and the 16-byte tag. An unnamed key's ID in
the text form is those four bytes in hexadecimal. Both forms take a random
nonce per value, and `Stale` and `StaleString` tell which values the first
key did not seal.

The formats are those of ward's `secretbox` and weir's `internal/secret`, so
both can switch without migrating their data. ward's value is the binary
form, and its key list parses unchanged with `ParseKeyring`. weir's
`wenc1:<id>:...` is the text form under another label:
`keys.WithScheme("wenc1")` writes it and opens both labels.

## Seal to a public key

Package [`seal/box`](box) seals a message to the holder of an X25519
private key, for a service that relays or stores secrets it must not read,
such as an end-to-end encrypted vault: a client seals to the recipient's
public key, the service keeps the bytes, and only the recipient opens them.

```go
sealed, err := box.SealString(recipientPublicKey, secret, "my-app vault v1", "item:"+ownerID+":"+itemID)
plain, err := box.OpenString(privateKey, sealed, "my-app vault v1", "item:"+ownerID+":"+itemID) // box.ErrOpen otherwise
```

Each message takes a new ephemeral X25519 key; HKDF-SHA256 derives an
AES-256-GCM key from the shared secret, with the salt `eph.public ‖
recipient` and the info string; the output is `eph.public (32) ‖ nonce (12)
‖ ciphertext ‖ tag (16)`, in standard base64 for the string forms. The
associated data binds a message to what it is about. This is what CryptoKit's
`Curve25519.KeyAgreement`, `hkdfDerivedSymmetricKey` and `AES.GCM` produce,
so an iOS app opens what a Go service seals and the other way round. A sealed
message does not authenticate its sender.

## One-time passwords and recovery codes

Package [`seal/otp`](otp) implements HMAC-based (RFC 4226) and time-based
(RFC 6238) one-time passwords, `otpauth://` provisioning URIs for authenticator
apps, and single-use recovery codes with zero dependencies outside the standard
library.

```go
totp, err := otp.NewTOTP(otp.TOTPConfig{Skew: otp.DefaultSkew}) // SHA-1, 6 digits, 30s, ±1 step
if err != nil {
    return err
}
secret, err := otp.GenerateSecret(0) // 20 random bytes (160 bits)
if err != nil {
    return err
}
uri, err := totp.URI(secret, "Luminyra", "alice@example.com")

// Verify in constant time and persist lastStep to reject replays:
lastStep, err := totp.VerifyAfter(secret, code, time.Now(), storedLastStep)
```

`NewHOTP` and `NewTOTP` support `SHA1` (default), `SHA256` and `SHA512`, 6 or 8
digits, custom whole-second TOTP periods, and look-ahead / skew windows. All
comparisons run in constant time without early exit, and `TOTP.VerifyAfter`
rejects codes at or before `lastUsedStep` with `otp.ErrReplayed` (which also
matches `otp.ErrInvalidCode`). `EncodeSecret`, `DecodeSecret`, `URI.Format` and
`ParseURI` handle Base32 secrets and `otpauth://` URIs.

`GenerateRecoveryCodes` produces 16-character Crockford Base32 codes (80 bits
of entropy, grouped as `XXXX-XXXX-XXXX-XXXX`), omitting ambiguous `I`, `L`, `O`
and `U`. `NormalizeRecoveryCode` tolerates case, whitespace, hyphens and `I`/`L`
or `O` typos. Store only digests from `HashRecoveryCode` (SHA-256) or
`HashRecoveryCodeKeyed` (HMAC-SHA-256), and check presented codes in constant
time with `VerifyRecoveryCode` or `VerifyRecoveryCodeKeyed`, which return the
matched index so the caller can mark that code used.

## Performance

Apple M4, Go 1.27, `make bench`. Times are per operation.

| Benchmark | Time | Allocations |
| --- | --- | --- |
| `Verifier.Verify`, EdDSA | 28.8 µs | 28 |
| `Verifier.Verify`, HS256 | 2.5 µs | 34 |
| `APIKeyVerifier.Verify`, cached record | 254 ns | 0 |
| `APIKeyVerifier.AuthenticateRequest`, cached record | 267 ns | 1 |
| `APIKeyVerifier.Verify`, wrong checksum | 32 ns | 0 |
| `HMACVerifier.AuthenticateRequest`, 9-byte body | 1.0 µs | 18 |
| `HMACSigner.Sign`, 9-byte body | 1.0 µs | 29 |
| `Introspector.Verify`, cached token | 48 ns | 0 |
| `MTLS.Identify` | 422 ns | 12 |

Run `make check` for unit tests and runnable examples. To verify a token from
your provider, set `ORDERS_ISSUER`, `ORDERS_JWKS_URL`, and `ORDERS_TOKEN`, then
run `go run ./examples/verify`.
