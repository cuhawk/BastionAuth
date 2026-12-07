# BastionAuth

[![Architecture & Case Study](https://img.shields.io/badge/Case%20Study-sourald.com-0ea5e9?style=flat-square)](https://sourald.com/writing/oauth21-postgres-force-rls/) [![Interactive Demos](https://img.shields.io/badge/Live%20Demos-sourald.com%2Fdemos-6366f1?style=flat-square)](https://sourald.com/demos/)

![BastionAuth verified terminal benchmark](assets/demo-terminal.svg)


BastionAuth is a Go authorization service with S256 PKCE, MCP Client ID Metadata Documents, JWT-secured and pushed authorization requests, rich authorization requests, private-key JWT client authentication, delegated token exchange, and DPoP sender-constrained access tokens. Each deployment selects a tenant from server configuration. PostgreSQL policies enforce that tenant on every application transaction.

```mermaid
flowchart LR
    Browser -->|consent and revocation| Auth[BastionAuth]
    Client -->|code or refresh token and DPoP| Auth
    Delegate -->|subject token, actor token and DPoP| Auth
    Auth -->|verify issuer keys by kid| JWKS[Trusted JWKS endpoints]
    Auth -->|tenant-scoped transactions| DB[(PostgreSQL 16)]
    Auth -->|audience-bound DPoP token| Client
    Auth -->|delegated DPoP token| Delegate
    Client -->|token and fresh proof with ath| Resource[Resource server]
    Delegate -->|token and fresh proof with ath| Resource
```

## Protocols

| Endpoint | Input and behavior |
| --- | --- |
| `GET /oauth/authorize` | Renders consent for an authenticated session. Accepts a PAR reference, a signed Request Object by value or registered HTTPS reference, or a direct request with `response_type=code`, an exact `redirect_uri`, `state`, S256 PKCE, and `scope`, `authorization_details`, or both. Accepts optional `dpop_jkt` for code binding. |
| `POST /oauth/authorize` | Processes the rendered consent form. Checks the HTTPS origin and session-bound form integrity, then redirects with the original `state` and a single-use code or denial. Clients verify `state` against their initiating session. |
| `POST /oauth/par` | Validates form-encoded authorization parameters or a signed Request Object and returns HTTP 201 with a single-use `request_uri` and `expires_in`. |
| `POST /oauth/token` | Accepts form-encoded authorization-code, rotating refresh-token, and RFC 8693 requests with a fresh `DPoP` header. Public clients send `client_id`. Confidential clients use `client_secret_basic` or `private_key_jwt`. |
| `POST /oauth/grant/revoke` | Accepts form-encoded `client_id` from the user’s session and same origin. Revokes all codes, refresh tokens, and tracked access tokens for that client grant. |
| `POST /oauth/revoke` | RFC 7009. A confidential client submits an access or refresh token in the form field `token`. Revokes the owning grant and returns HTTP 200 with an empty body for successful, unknown, and foreign-token requests. |
| `POST /oauth/introspect` | RFC 7662. An authenticated resource server submits an access token in `token`. Returns active claims for its authorized audiences, or `{"active":false}` for unknown, expired, revoked, or out-of-audience tokens. |
| `GET /.well-known/oauth-authorization-server` | RFC 8414. Advertises authorization, token, PAR, revocation, introspection, and JWKS endpoints, plus supported authentication and DPoP algorithms. |
| `GET /.well-known/oauth-protected-resource` | RFC 9728. Advertises the protected resource identifier, its authorization server, and its DPoP requirement. |
| `GET /.well-known/jwks.json` | Serves the active public Ed25519 signing key. |
| `GET /metrics` | Exposes Prometheus histograms and OAuth outcome counters. |

RFC 8693 requests use `urn:ietf:params:oauth:grant-type:token-exchange`, two access-token type identifiers (`urn:ietf:params:oauth:token-type:access_token`), and a configured `audience`. The confidential client authenticates and presents an actor token naming that same client. The subject token must authorize that actor via `may_act`. Each requested scope must appear on both tokens and in the target policy. Unrecognized target, actor, or delegation fails with `access_denied`. Scope escalation fails with `invalid_scope`. An omitted `scope` defaults to the intersection of the subject scopes, actor scopes, and target policy. See the design RFC for the database and verification invariants. [RFC 001](rfcs/001-token-exchange-and-rls.md)

### Revocation, introspection, and discovery

The revocation and introspection endpoints accept `client_secret_basic` and `private_key_jwt`. Configure `ResourceServers` with each confidential resource server's client ID and the access token audiences it may introspect. Active responses contain `scope`, `sub`, `client_id`, `exp`, and `cnf.jkt`. Resource servers still verify possession of the DPoP key. Revocation also reaches authorization codes and refresh tokens from the same grant generation, including refresh tokens rotated before revocation. A subsequent consent opens a new generation without reviving earlier credentials.

Discovery identifies the protected resource through `Resource`, which defaults to `Audience` when it is an HTTPS URL. Set `Resource` explicitly for an opaque audience identifier. Serve the resource metadata route on the resource's origin, forwarding it to BastionAuth if the origins differ. For issuer and resource identifiers with paths, use the corresponding path-qualified well-known URLs. Callback URLs reject fragments, malformed queries, and reserved OAuth parameters in their configured query strings.

### MCP client metadata

Set `CIMDScopes` to enable HTTPS metadata-document URLs as public client IDs and list the scopes those clients may request. Omit the setting to disable URL resolution. The document must declare the exact URL as its `client_id` and an exact redirect URI for the authorization request. Supported callbacks use HTTPS or HTTP on an IP literal in the loopback range. The server displays the client name and metadata URL during consent, and the full URL identifies the stored grant. The metadata fetch uses public IPs, verified HTTPS, a 64 KiB body limit, and a bounded cache with ETag revalidation and a TTL of up to five minutes.

### Pushed and rich authorization requests

Submit the authorization parameters to `POST /oauth/par` using the same public identification or confidential client authentication as the token endpoint. Pass only `client_id` and the returned `request_uri` to `GET /oauth/authorize`. The reference expires after at most 60 seconds and is consumed atomically when an authenticated user opens it. The consent form and token redemption use the original request’s PKCE challenge.

`authorization_details` is a JSON array of objects with a `type` and any common or type-specific constraints. For example, `[{"type":"inventory","identifier":"warehouse-1","actions":["read"]}]` requests read access to one inventory. BastionAuth shows the approved details at consent and carries them into access tokens and refresh rotations. Resource servers enforce the details alongside the audience and scope.

During token exchange, an omitted `authorization_details` inherits the subject token’s details if permitted by the actor token. Each requested object must fit within one complete subject grant and, when the actor token has details, one complete actor grant. An exchange can drop entire objects or narrow the `actions`, `locations`, `datatypes`, and `privileges` lists. It must retain the object’s type, identifier, and type-specific values. Widening fails with `invalid_authorization_details`.

### Signed Request Objects and client assertions

Register public signing JWKs in a static client’s `JWTKeys`. BastionAuth accepts `PS256` (RSA keys of at least 2048 bits), `ES256`, and `EdDSA` (Ed25519). Configure `RequireJAR: true` to require RFC 9101 Request Objects for that client. Sign the authorization parameters together with `iss` and `client_id` set to the registered client ID, `aud` set to the authorization server issuer, and `exp`, `nbf`, and a fresh `jti`. The server accepts expiration up to five minutes ahead. Encode `authorization_details` as a JSON array within the JWT.

Send `client_id` and either `request` or `request_uri` to `GET /oauth/authorize`. For an HTTPS reference, register its exact URL in the client’s `RequestURIs`. The server fetches the object over verified HTTPS using only public IPs, with a five-second timeout, a 64 KiB body limit, and redirects disabled. At `POST /oauth/par`, send the object as `request` alongside the client authentication fields and use the returned PAR reference at the authorization endpoint. Replay protection is scoped to the tenant, client, and JWT purpose and is shared across service instances using PostgreSQL. Consent for a signed request uses a single-use nonce bound to the session and the approved authorization parameters.

Configure `PrivateKeyJWT: true` to use RFC 7523 authentication at `/oauth/token`, `/oauth/par`, `/oauth/revoke`, and `/oauth/introspect`. Set `client_assertion_type` to `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and `client_assertion` to the signed JWT. Set both `iss` and `sub` to the client ID, and set `aud` to the server issuer or the exact endpoint URL. Supply a fresh `jti` and an `exp` up to five minutes ahead. If present, `nbf` must have elapsed. Use the registered public key’s unpadded base64url RFC 7638 SHA-256 thumbprint as the assertion’s `kid`. The server computes this thumbprint from the registered key before verifying the signature. This authentication method replaces the shared secret for that client.

### Step-up authentication

[RFC 9470](https://www.rfc-editor.org/rfc/rfc9470.html) lets a resource request stronger or more recent user authentication. Wrap a protected route with `stepup.RequireStepUp` and pass a request verifier that checks token validity, audience, revocation, and any required proof of possession. Configure `MinACR`, an optional custom `ACRRank`, `MaxAge` in seconds, and any required `Scope`. BastionAuth resource servers can use `dpop.Verifier.VerifyAccess` in the verifier and set `DPoP: true` on the policy.

A valid token with inadequate authentication receives HTTP 401 with `insufficient_user_authentication` and the applicable `acr_values` and `max_age`. A sufficiently authenticated token that lacks the required scope receives HTTP 403 with `insufficient_scope`. The client can send the advertised requirements with its next authorization request.

Enable authorization-server support with `"ACRValuesSupported": ["aal1", "aal2", "aal3"]` in `config.json`. The upstream identity service supplies the achieved `acr` and integer Unix `auth_time` in its signed session. Direct, pushed, and signed authorization requests accept `acr_values` and `max_age`. BastionAuth checks them before consent and again on approval, then carries the original claims through code redemption, refresh, and active introspection. If the session cannot satisfy the request, the registered callback receives `unmet_authentication_requirements` with the original `state`. A request with `max_age=0` also gets this error because the session cookie cannot prove that the current request triggered an active login prompt.

Run `go test -race -v ./internal/stepup ./internal/oauth -run 'Test(Evaluate|ChallengeSyntax|RequireStepUp|StepUp)'` to verify policy, challenge syntax, and the DPoP authorization and refresh flow.

### Metrics

Scrape `GET /metrics` from the service listener and restrict its exposure at the ingress. The OpenTelemetry Prometheus exporter publishes `http_request_duration_seconds` for requests handled by the OAuth mux, with HTTP method, status code, and matched route labels. It also publishes `oauth_requests_total`, `oauth_exchange_requests_total`, and `oauth_par_requests_total` with bounded outcome labels. Token exchange and PAR are included in the aggregate OAuth counter.

## Run

Use Go 1.25+, a C compiler for the PostgreSQL parser and race detector, and PostgreSQL 16. Apply migrations as a schema owner with `psql` in autocommit mode. The timeout settings and DDL in each file must run on the same connection. For a dedicated database:

```sh
psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -f migrations/001_core.sql -f migrations/002_expiration_indexes.sql \
  -f migrations/003_pushed_requests.sql -f migrations/004_access_tokens.sql \
  -f migrations/005_step_up_claims.sql
openssl genpkey -algorithm ED25519 -out signing-key.pem
go run ./cmd/bastionauth config.json
```

Give the service’s `DATABASE_URL` role schema usage and table CRUD privileges. Use a separate, non-owner role with `NOSUPERUSER NOBYPASSRLS` and restrict its connection to the service. For a transaction-mode PgBouncer connection, use the service’s default pgx execution mode, which avoids named prepared statements. Set `Issuer` to the external HTTPS authorization origin for metadata discovery. Terminate HTTPS at a trusted proxy and restrict access to the service listener. Configure ingress rate limits and keep service clocks synchronized.

Example `config.json`:

```json
{
  "Tenant": "north",
  "Origin": "https://auth.example.com",
  "Audience": "https://api.example.com",
  "Issuer": "https://auth.example.com",
  "KeyID": "signing-2026-01",
  "SigningKeyFile": "signing-key.pem",
  "Listen": "127.0.0.1:8080",
  "Clients": {
    "web": {
      "Redirects": ["https://web.example.com/callback"],
      "Scopes": ["inventory:read"]
    },
    "inventory-api": {
      "SecretDigest": "REPLACE_WITH_BASE64URL_SHA256_OF_THE_RESOURCE_SERVER_SECRET"
    },
    "delegate": {
      "SecretDigest": "REPLACE_WITH_BASE64URL_SHA256_OF_A_HIGH_ENTROPY_CLIENT_SECRET"
    }
  },
  "ResourceServers": {
    "inventory-api": ["https://api.example.com"]
  },
  "CIMDScopes": ["inventory:read"],
  "Targets": {
    "https://inventory.example.com": ["inventory:read"]
  },
  "Sessions": {
    "Issuer": "https://login.example.com",
    "Audience": "bastion-consent",
    "JWKSURL": "https://login.example.com/jwks"
  },
  "Exchange": {
    "Issuer": "https://trust.example.com",
    "Audience": "bastion-exchange",
    "JWKSURL": "https://trust.example.com/jwks"
  }
}
```

An upstream identity service supplies the `__Host-bastion_session` cookie on the authorization origin with `Secure`, `HttpOnly`, `Path=/`, and a suitable SameSite policy. The cookie contains a signed `at+jwt` with the configured issuer, sole session audience, tenant, subject, and expiration. The exchange trust configuration accepts `at+jwt` assertions from its configured issuer and audience. Store signing keys and client secrets in a secret manager, use high-entropy confidential-client secrets, and give their unpadded base64url SHA-256 digests to BastionAuth. Schedule expired credential and access token cleanup in tenant-scoped transactions using the `(tenant_id, expires_at)` index.

## Threat model and scope

- A leaked authorization code requires its verifier and exact registered redirect URI. A leaked DPoP-bound token requires the corresponding signing key and a fresh proof. Resource servers verify token claims, `cnf.jkt`, and `ath` using the public JWKS and a shared replay store. They enforce the resource’s audience and application scopes.
- Revocation and token rotation serialize on the same grant. Codes or refresh tokens from earlier generations fail with `invalid_grant` after revocation, including after re-consent. Tracked access-token JTIs are denylisted until expiration. Resource servers can enforce revocation through introspection or the shared store in `dpop.Verifier.VerifyAccess`. Access tokens issued before migration have no tracking records and expire on their original TTL.
- Missing tenant settings fail closed under RLS. The control assumes the service controls the tenant setting and database role. A compromised application database credential can set tenant context, so the role and connection must remain private.
- Invalid proofs, replay, wrong issuer or audience, JWKS refresh failures, and unavailable state storage cause request failure. A valid cached JWKS remains usable until its cache TTL. Configure an upstream identity provider for interactive login and a resource server for application authorization. Dynamic registration, password grants, login UI, and DPoP nonces are outside the service’s scope.

## Verify and benchmark

Set `DATABASE_URL` to a disposable PostgreSQL 16 instance with an integration-test role allowed to create schemas and roles. The integration test creates a temporary schema and authenticates queries as a restricted role. Without this variable, the protocol tests run against the in-memory store.

```sh
go test -race -v ./...
go run ./cmd/migrationlint ./migrations
go run ./benchmarks/run_bench.go -requests 4000 -workers 16
```

The benchmark uses a loopback HTTP server, real token signatures, a served JWKS, unique DPoP proofs, and the in-memory replay store. Throughput and latency come from the concurrent HTTP run. Allocations per operation come from Go’s `testing.Benchmark` and include both HTTP peers. [Measured results](benchmarks/RESULTS.md)

The Wave 6 loopback run completed 4,000 requests with 16 workers and zero failures. It measured 4,365.89 requests/s, with p50 at 3.041158ms, p95 at 7.327932ms, p99 at 9.386723ms, and 802 allocations per operation.

The v1.1.0 race suite passed 23 tests and 123 subtests against PostgreSQL 16.16, with zero skips and no data race reports.
