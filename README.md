<img align="right" src="https://images.luminyra.dev/luminyra/github/seal/logo.webp?v=1" alt="A brass seal stamp and a coral wax mark, each with a checkmark." width="96" height="96">

# seal

Issue and verify compact signed JWTs in Go 1.27 services.

<p align="center">
  <img src="https://images.luminyra.dev/luminyra/github/seal/cover.webp?v=1" alt="A teal-handled brass stamp beside a wax-sealed card on a walnut stand." width="640">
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
after they expire, and the fetch is retried every five seconds. The JWKS URL
must use HTTPS, unless its host is a loopback address or `AllowHTTP` is set,
and redirects must too. Symmetric (`oct`) keys in a fetched set are ignored.
`StaticKeys` accepts locally managed public keys; `NewVerifier` rejects a
value of an unsupported type or size.

`VerifierConfig`, `JWKSConfig` and `ClientConfig` carry tags for
[conf](https://github.com/luminyra/conf) and YAML, with `ClientSecret` marked
secret, and check their settings with `Validate`, so a service can load them
from its configuration. Set `Keys`, `Client` and `Now` in code.

## Sign tokens

<p align="center">
  <a href="https://images.luminyra.dev/luminyra/github/seal/demo.webp?v=1"><img src="https://images.luminyra.dev/luminyra/github/seal/demo.webp?v=1" alt="The signer issues a signed JWT and the verifier checks its signature." width="760"></a>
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

Run `make check` for unit tests and runnable examples. To verify a token from
your provider, set `ORDERS_ISSUER`, `ORDERS_JWKS_URL`, and `ORDERS_TOKEN`, then
run `go run ./examples/verify`.
