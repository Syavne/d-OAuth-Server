# Conformance: what the server claims, and against which spec version

## Purpose

This guide is the single answer to "do we support X, and against which draft of
X". It holds the specification baseline, the feature matrices (OAuth 2.1 core,
optional extensions, MCP authorization requirements), and the register of
drafts we are watching but have not adopted. It does not hold open work: a gap
found here is filed as a `TODO-nn` in [TODO.md](TODO.md), and a gap is never
recorded only here.

Use it three ways. An integrator reads the matrices to know what is enforced
and what is behind a switch. An auditor reads the status vocabulary to know what
"enforced" is backed by. A maintainer uses the baseline and the routing rule to
turn a new draft revision into work that has one destination.

The behavior itself remains authoritative in the guide that owns it —
[OAUTH.md](OAUTH.md) for flows and error codes, [SECURITY.md](SECURITY.md) for
invariants. This file claims support; those files define the behavior. A row
that contradicts them is a defect in this file.

## How to read the matrix

Every row has the same shape:

```
X-12  Client ID Metadata Documents        spec: CIMD §6, §10.7
status: gated       gate: cimd_enabled=false      off: URL client_id behaves as an unknown client
evidence: src/protocol/cimd.rs::resolve_client, cimd::CimdSettings
tests:  cimd, e2e_cimd                            open: —
```

Row id prefixes:

| Prefix | Class |
| --- | --- |
| `C-nn` | OAuth 2.1 core specification |
| `X-nn` | Optional extension or adjacent RFC |
| `M-nn` | MCP authorization requirement, carried by `C-`/`X-` rows |
| `W-nn` | Draft we watch and do not implement |

Ids are permanent. A row is never renumbered or reused; a row that stops being
true keeps its id and changes status. That is what lets a `TODO-nn` cite a row
and survive a spec revision.

Status vocabulary — exactly five, and every row has one:

| Status | Meaning | What the row must name |
| --- | --- | --- |
| `enforced` | Always on; no configuration relaxes it | the enforcing module and at least one test |
| `gated` | Enforced only under a configuration key | the key **and its default**, plus the behavior when off |
| `deviation` | Intentionally different from the specification | the deviation paragraph in [OAUTH.md](OAUTH.md) or [SECURITY.md](SECURITY.md), a test pinning the behavior, and the `TODO-nn` if it is open work |
| `absent` | Out of scope by design | the sentence that says so, and confirmation that nothing in `src/` implements it |
| `partial` | Part of the requirement holds, part does not | which part, and what closes the rest |

Evidence is written as `path::symbol`, never `path:line`. Line numbers rot the
moment a file is edited — the backlog already carries citations that drifted from
their audit date — while a symbol name survives refactors and is greppable. Do
not add line numbers to a row.

The `tests:` column names nextest-visible suites or targets in the form
[TEST-COVERAGE.md](TEST-COVERAGE.md) uses, for example `cimd`, `e2e_cimd`,
`jose/dpop/tests.rs`. A row whose status is `enforced` and whose `tests:` cell is
empty is not evidence; it is a TODO.

## Baseline

Checked 2026-12-29. Re-verify before implementing anything in this file, and
update the checked date in the same commit as any pin change.

| Spec | Pinned here | Upstream at check date | State | Action trigger |
| --- | --- | --- | --- | --- |
| OAuth 2.1 | `draft-ietf-oauth-v2-1-18` | `-18`, 2026-12-11 | WG document, no last call; WG milestone "submit to IESG" is Dec 2026 | Adoption of a new revision, or the first RFC release candidate |
| JWT client auth | RFC 7523 | **RFC 10070**, Nov 2026, updates 7521/7522/7523/9126 | Published Standards Track; implementation enforces the RFC 10070 `aud` (issuer as sole value) and `typ` (`JWT`, `client-authentication+jwt`, or absent) rules | Any RFC 10070 successor revision; `-18` §1.3 and §2.4 cite RFC 10070 normatively |
| OAuth 2.0 for browser-based apps | RFC 10017 (folded into `-18` §9) | RFC 10017; its requirements are in OAuth 2.1 `-18` §9 | Published | The `-18` §9 text is in-spec, not advisory; enforced at config load |
| CIMD | `draft-…client-id-metadata-document-03` | `-03`, 2026-11-02 | WG document | Adoption of a new revision |
| MCP authorization | `2026-07-28` | `2026-07-28` | Current (latest; dynamic client registration is deprecated in this revision) | Any new MCP version; MCP cites an earlier OAuth 2.1 draft and CIMD revision while this server targets `-18` and CIMD `-03` |
| Protected Resource Metadata | RFC 9728 | `draft-mcguinness-oauth-rfc9728bis-02` | Individual draft | Adoption of the bis; see `W-08` |

`-18` changed no endpoint, no wire format, and no grant. Its behavior-relevant
deltas are the `token68` access-token syntax (`C-36`), the authorization-endpoint
`invalid_client` error code (`C-25`), the no-`http` protocol-URL rule (`C-37`),
the PKCE `code_verifier` rule (`C-09`), the refresh-token issuance MUST (`C-38`),
and the normative reference to RFC 10070 (`C-16`, `C-17`). The rest is
clarification, editorial alignment, or informative (RFC 10027 in consent
phishing, the extension list). The RFC 10070 client-authentication deltas are
enforced (`C-16`, `C-17`); CIMD `-03` remains a gated option.

## Core OAuth 2.1

| ID | Feature | Spec | Status | Gate (key=default) | Evidence | Tests | Open |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C-01 | Authorization-code grant | -18 §4.1 | enforced | per-client grant registration | `token/dispatch/grants.rs::dispatch_grant`, `authorize.rs` | `e2e_flow`, `e2e_grants`, `authorization_code` | — |
| C-02 | Client-credentials grant | -18 §4.2 | enforced | confidential clients only; issues no refresh token; operator CLI `client create` may provision the grant while DCR/CIMD cannot | `token/grants/client_credentials.rs`, `dispatch/grants.rs`, `src/cli/client.rs::create` | `client_credentials`, `e2e_mtls_grant` | — |
| C-03 | Refresh-token grant | -18 §4.3, §3.2.3 | enforced | per-client grant registration | `token/grants/refresh_token.rs::refresh`, `token/grants/authorization_code.rs::redeem_code` | `refresh_token`, `e2e_grants` | — |
| C-04 | Extension grant: device code | -18 §4.4, RFC 8628 | enforced | per-client grant registration | `device.rs`, `token/grants/device_code.rs` | `e2e_device`, `device_code` | — |
| C-05 | Extension grant: token exchange | -18 §4.4, RFC 8693 | gated | `allow_token_exchange=false` → `invalid_grant` | `token/grants/token_exchange.rs`, `token_exchange_allowlist` | `e2e_token_exchange`, `token_exchange` | — |
| C-06 | Implicit grant | -18 §10.1 | absent | — | no handler in `src/`; `authorize.rs::validate` accepts `code` only | `authorize/tests.rs` (rejection) | — |
| C-07 | Resource-owner-password grant | -18 §1.8 | absent | — | no `grant_type=password` path; `dispatch_grant` default is `unsupported_grant_type` | `dispatch/tests.rs` | — |
| C-08 | `response_type` is `code` only | -18 §4.1.1 | enforced | — | `authorize.rs::validate`, `par.rs`, `dcr.rs::validate_metadata` | `par/tests/*`, `dcr/tests.rs` | — |
| C-09 | PKCE mandatory, `S256` only, no downgrade; `code_verifier` present iff `code_challenge` was sent | -18 §4.1.1, §4.1.3, §7.5.2, RFC 9700 §4.11 | enforced | — | `crypto/pkce.rs::verify_method`, `verify`, `authorize.rs::check_challenge_shape`, `token/grants/authorization_code.rs::redeem_code` | `pkce`, `proptest_pkce`, `authorization_code` | — |
| C-10 | Redirect URI: exact match, RFC 3986 §6.2.1, loopback port exception | -18 §2.3.1, RFC 8252 §7.3 | enforced | `allow_localhost_redirect=false`; when off `localhost` is rejected (`127.0.0.1`/`[::1]` stay loopback) | `redirect_repo.rs::match_redirect_uri`, `is_loopback_host` | `redirect_repo/tests.rs`, `proptest_redirect` | — |
| C-11 | Registered redirect URI may carry a query | -18 §2.3, §2.3.1 | enforced | — | `redirect_repo.rs::match_redirect_uri`, `redirect_repo.rs::validate_registered_redirect_uri` | `redirect_repo/tests.rs`, `e2e_flow`, `e2e_conformance` | — |
| C-12 | Private-use reverse-DNS scheme rule | -18 §2.3.1 | enforced | — | `redirect_repo.rs::is_valid_redirect_scheme` | `redirect_repo/tests.rs` | — |
| C-13 | Bearer credentials in the header, never the query | -18 §1.4.2, §5.1 | enforced | — | `client_auth.rs::ClientAuthRequest` is header+body; `dcr.rs::bearer_token`; no query-token parser exists | `e2e_abuse` | — |
| C-14 | Client authentication: `none`, `basic` (RFC 7617), `post`, `private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth` | -18 §2.4, §3.2.1, RFC 7617 | enforced | per-client method enrollment | `client_auth.rs::authenticate_client`, `db/client_repo/types.rs::TokenEndpointAuthMethod`; a `private_key_jwt` principal is authentication only and never becomes a sender binding — sender constraint comes from `X-03` or `X-04` | `client_auth`, `mtls` | — |
| C-15 | `client_secret_jwt` | -18 §2.4.2, RFC 10070 §8.2 | absent | — | `TokenEndpointAuthMethod::try_from` rejects it; no symmetric-key assertion path | `cimd/tests.rs` (rejection) | — |
| C-16 | `private_key_jwt` audience is the issuer, as its sole value | -18 §2.4; RFC 7523 §3 as updated by RFC 10070 §4; RFC 9126 as updated by §5 | enforced | — | `client_auth/assertion.rs::validate_assertion`, `client_auth/assertion.rs::Aud::is_sole_issuer` | `client_auth`, `e2e_conformance` | — |
| C-17 | `private_key_jwt` accepts `typ: client-authentication+jwt` and an absent `typ` | -18 §2.4; RFC 7523 §3 as updated by RFC 10070 §3.2; RFC 9126 as updated by §5 | enforced | — | `client_auth/assertion.rs::typ_accepted`, `client_auth/assertion.rs::validate_assertion` | `client_auth`, `e2e_conformance` | — |
| C-18 | Refresh rotation, reuse detection, family revocation | -18 §4.3.1, RFC 9700 §4.14.2 | enforced | — | `store/tokens.rs::rotate` CAS, `refresh_token.rs::unknown_or_tombstoned`, `store/grants.rs::revoke_by_token_hash` | `proptest_rotation`, `e2e_abuse` | — |
| C-19 | Refresh may narrow scope, never widen; a narrowed response carries `scope` | -18 §4.3.1, §3.2.3 | enforced | — | `scope.rs::refresh_scopes`, `narrow_on_refresh`; `token/dispatch.rs::TokenResponseBody.scope` is not optional | `refresh_token/tests/scope.rs` | — |
| C-20 | Scope: unknown value rejected, omitted scope intersects the catalog | -18 §1.4.1, §3.2.2 | enforced | — | `scope.rs::effective_scope`, `ScopeSet::parse`, `config/scope.rs` | `scope_engine`, `proptest_scope`, `e2e_stale_catalog` | — |
| C-21 | `iss` on every authorization response and error redirect | -18 §7.15.1, RFC 9207 | enforced | — | `code.rs`, `authorize.rs`; `metadata.rs` advertises `authorization_response_iss_parameter_supported` | `e2e_conformance` | — |
| C-22 | Authorization server metadata at the root well-known path | RFC 8414 | enforced | — | `metadata.rs::metadata`, `routes.rs` mount | `metadata`, snapshot `metadata_document.snap` | — |
| C-23 | Metadata advertises only what the deployment accepts | RFC 8414 §3 | enforced | `allow_token_exchange=false` omits the token-exchange URN from `grant_types_supported` | `metadata.rs::AuthorizationServerMetadata::for_issuer` | `metadata`, `e2e_conformance` | — |
| C-24 | Path-inserted metadata URL for an issuer with a path | RFC 8414 §3, MCP discovery | enforced | issuer must be a bare `https` origin; a path is rejected at load (`IssuerHasPath`) | `config/build.rs::parse_issuer`, `routes.rs` | `config` | — |
| C-25 | OAuth error model, including `invalid_target` and authorization-endpoint `invalid_client` | -18 §3.2.4, §4.1.2.1, §5.3.2, RFC 8707 | enforced | — | `error.rs::OAuthErrorCode`, `status_for`; `protocol/authorize.rs::error_page` | `error`, `authorize/tests.rs`, `params/tests.rs` | — |
| C-26 | `WWW-Authenticate: Bearer` challenge on a missing or bad token | -18 §5.3.1 (auth-param values are now optional) | enforced | — | `error.rs` status map: Basic → 401 with `WWW-Authenticate: Basic`, Bearer → 401 with `Bearer` | `e2e_abuse`, `dcr` | — |
| C-27 | Transport security: `https` issuer, TLS listener, `sslmode=verify-full` | -18 §1.5, §7.14 | enforced | `database.require_verify_full=true` by default | `config/build.rs`, `tls.rs`, `mtls/verifier.rs` | `e2e_transport` | — |
| C-28 | Browser-based application profile | -18 §9, RFC 10017 §5-§6 | enforced | CORS is opt-in: `cors_allowed_origins=[]` installs no CORS layer at all; when origins are configured, load requires `ttl.refresh_secs <= ttl.session_secs` (`RefreshExceedsSession`) | `middleware/security_headers.rs::cors_layer`, `config/build.rs::Config::build`; no token ever appears in an authorization response; refresh tokens rotate | `e2e_transport`, `e2e_abuse`, `config` | — |
| C-29 | Native-application rules: claimed `https`, loopback, private-use scheme | -18 §8.4 | enforced | — | `redirect_repo.rs::is_valid_redirect_scheme`, `is_loopback_host` | `redirect_repo/tests.rs` | — |
| C-30 | Value sizes and request-size rejection | -18 §1.7.1 | enforced | — | caps exist for `state` (`params.rs::MAX_STATE_BYTES`), `code` (`params.rs::MAX_CODE_BYTES`), form pairs (`params.rs::MAX_FORM_PAIRS`), `resource` values (`MAX_RESOURCE_VALUES`), and scope count/length (`scope.rs::MAX_SCOPE_COUNT`, `MAX_SCOPE_TOTAL_LEN`, `MAX_SCOPE_NAME_LEN`) | `params/tests.rs`, `authorize/tests.rs`, `par/tests.rs`, `authorization_code` | — |
| C-31 | Consent content: client name, who registered it, and the scopes | -18 §7.9 | enforced | — | `ui/consent.rs::ConsentView` and `ConsentTemplate` render the client name, scopes, redirect URI, and distinct hostname, plus a loopback warning | `consent` | — |
| C-32 | `307` preservation on consent POST | -18 §7.5.4 | enforced | — | `ui/consent.rs` | `consent` | — |
| C-33 | Unregistered clients | -18 §2.5 | enforced | CIMD `cimd_enabled=false`, open registration `allow_open_registration=false` | `client_auth.rs`, `dcr.rs::authorize_caller` | `e2e_dcr`, `e2e_cimd` | — |
| C-34 | Authorization codes are single-use, consumed atomically, and short-lived | -18 §4.1.2, §7.5.3 | enforced | `ttl.code_secs` defaults to 60 | `store/codes.rs::issue`, `consume`, `consume_bound` | `code/tests.rs`, `e2e_abuse` | — |
| C-35 | Response cache posture: token responses and errors `no-store`, metadata and JWKS cacheable | -18 §5.1, RFC 9700 §2.11 | enforced | — | `middleware/security_headers.rs::NO_STORE_VALUE`, `METADATA_CACHE_VALUE`, `JWKS_CACHE_VALUE` | `e2e_transport` | — |
| C-36 | Access token values conform to `token68` | -18 §1.4, §3.2.3, Appendix A.12 | enforced | — | `crypto/tokens.rs::mint_token`, `jose/jwt_access.rs::JwtAccessSigner` | `crypto_mint_token_is_43_char_base64url`, `jwt_access` | — |
| C-37 | OAuth protocol URLs are `https`; only native loopback redirects may use `http` | -18 §1.5, §8.4.2 | enforced | issuer must be an `https` origin; `http` allowed only for loopback redirects (`localhost` needs `allow_localhost_redirect=true`) | `config/build.rs::parse_issuer`, `protocol/params.rs::validate_resources`, `protocol/redirect_repo.rs::match_redirect_uri`, `protocol/dcr.rs::is_open_redirect_uri` | `config`, `params/tests.rs`, `redirect_repo/tests.rs`, `dcr/tests.rs`, `e2e_transport` | — |
| C-38 | Refresh-token issuance is an explicit AS decision | -18 §3.2.3 | enforced | per-client `refresh_token` grant registration; the refresh half is revoked when the client lacks the grant | `token/grants/authorization_code.rs::redeem_code` | `test_grant_code_no_refresh_when_grant_disallowed`, `refresh_token` | — |

## Optionals and extensions

| ID | Extension | Spec | Status | Gate (key=default) | Evidence | Tests | Open |
| --- | --- | --- | --- | --- | --- | --- | --- |
| X-01 | Pushed Authorization Requests | RFC 9126 | enforced | no switch; `require_pushed_authorization_requests` is not implemented, so PAR is optional for clients | `par.rs::push_authorization_request`, TTL `ttl.par` | `par/tests/*`, `e2e_conformance`, `proptest_inputs` | — |
| X-02 | JWT Secured Authorization Requests | RFC 9101 | enforced | no switch; `alg:none` and non-allowlisted algorithms rejected | `jose/jar/verify.rs`, `jose/jar.rs` | `jar`, `jar_request_uri`, `jose/jar/*` | — |
| X-03 | DPoP sender-constrained tokens | RFC 9449 | enforced | per-client `dpop_bound_access_tokens`; no global switch; `jti` replay marker with `SET NX`, `iat` window enforced | `jose/dpop.rs::verify_dpop` (constant-time `ath` compare, `jkt` thumbprint), `store/dcr.rs::claim_dpop_jti`, `token/types.rs::resolve_cnf` propagating `cnf.jkt` | `jose/dpop/tests.rs`, `e2e_flow`, `dpop_proof` | TODO-15 |
| X-04 | Mutual-TLS client auth and certificate binding | RFC 8705 | enforced | per-client enrollment (`tls_client_auth_subject_dn`, `cert_thumbprint`) | `protocol/mtls.rs`, `mtls/select.rs`, `mtls/verifier.rs`; `cnf` carries `x5t#S256`, and a `jkt` binding reports `DPoP` in introspection | `tests/mtls.rs`, `e2e_mtls_grant`, `mtls_cert` | — |
| X-05 | Token exchange | RFC 8693 | gated | `allow_token_exchange=false`, `token_exchange_allowlist=[]` | `token/grants/token_exchange.rs` | `e2e_token_exchange` | — |
| X-06 | Resource Indicators and audience binding | RFC 8707 | gated | `resource_indicators_enabled=false` → any `resource` is `invalid_target`, never silently dropped | `params.rs::validate_resources`, `db/resource_repo.rs` (exact match only, no wildcard or normalization, uppercase scheme/host not folded), `cli/resource.rs`; the resolved audience is pinned into codes, PAR entries, and device records, refresh may narrow it but never widen it, token exchange rejects the parameter outright, and CIMD persisted state is scoped to `(client_id, resource)` (CIMD -03 §10.12) | `params/tests.rs`, `db/resource_repo/tests.rs`, `e2e_stale_catalog`, `proptest_inputs` | — |
| X-07 | Token introspection | RFC 7662 | enforced | no switch; ownership-only, `none` auth rejected, live re-check of `users.disabled` and the catalog with no cache; active JWT responses report verified `iss` and `jti` from JWT claims (RFC 9068 §4); RFC 7662 §2.2 defines these optional introspection members | `introspect.rs::introspect` | `introspect/tests.rs`, `e2e_abuse` | — |
| X-08 | Token revocation | RFC 7009 | enforced | no switch; unknown or foreign token is a 200 no-op | `revoke.rs::revoke_tokens` | `revoke/tests/*` | — |
| X-09 | Device authorization grant, RFC 10027 `user_code` entropy | -18 §7.9, RFC 8628, RFC 10027 | enforced | per-client grant registration | `device.rs::mint_unique_user_code` (Crockford alphabet, collision retry), `store/device.rs`; `verification_uri_complete`, `slow_down`, one-time codes, short TTLs from `ttl.device_secs`, and polling rate limits | `device/tests.rs`, `e2e_device` | — |
| X-10 | JWT access tokens (`at+jwt`) | RFC 9068 | gated | `jwt_access_tokens_enabled=false` **and** per-client `access_token_format`; `ES256` or `EdDSA` only | `jose/jwt_access.rs`, `token/dispatch.rs::resolve_token_format`, `jwks.rs` | `jwt_access`, `jwks` | — |
| X-11 | Dynamic client registration and management (deprecated by MCP 2026-07-28; retained fallback) | RFC 7591, RFC 7592 | gated | anonymous registration requires `allow_open_registration=true`; default requires a single-use initial access token; `dcr_redirect_policy=catalog` | `dcr.rs::authorize_caller`, `resolve_redirects`, `dcr/manage.rs` | `dcr/tests.rs`, `e2e_dcr`, `dcr_json` | — |
| X-12 | Client ID Metadata Documents | CIMD `-03` | gated | `cimd_enabled=false`; one guarded `https` fetch with `Accept: application/json`, no redirects, byte/time caps, `Cache-Control` TTL clamped to `[cimd_cache_min_secs, cimd_cache_max_secs]`; plural auth methods intersected, `jwks` or guarded/cached `jwks_uri` exactly one, grant/response types intersected; transient fetch `503`, terminal `invalid_client`; `client_id` mismatch purges refresh/grant state | `cimd.rs::resolve_client`, `cimd.rs::validate_document`, `cimd.rs::fetch_document`, `jose/jwks.rs::resolve_client_jwks`, `protocol/purge.rs::purge_client_grants`, `protocol/ssrf.rs` | `cimd/tests*.rs`, `e2e_cimd`, `ssrf`, `client_auth` | — |
| X-13 | Protected Resource Metadata | RFC 9728 | absent | the AS advertises `protected_resources` only under `protected_resources_enabled=true`; it does not serve `/.well-known/oauth-protected-resource`, which the resource server owns | `metadata.rs`, [RS-CONTRACT.md](RS-CONTRACT.md) | `metadata` | — |
| X-14 | OpenID Connect core and discovery | — | absent | the `openid` scope is rejected at config load; no `id_token` path exists | `config/scope.rs`, [OAUTH.md](OAUTH.md) | `config/tests.rs` | — |
| X-15 | Rich Authorization Requests, and COAT incremental authorization | RFC 9396 | absent | — | no `authorization_details` in `src/` | — | see `W-01` |
| X-16 | JWT Secured Authorization Response Mode | JARM | absent | — | no response-mode JWT or JWE path | — | see `W-02` |
| X-17 | OpenID Federation and trust chains | — | absent | — | no trust-anchor or chain validation | — | — |
| X-18 | SAML bearer assertions for client authentication | RFC 7522 §2.2, deprecated for new apps by RFC 10070 §3 | absent | — | no `saml2-bearer` client-assertion type | — | — |
| X-19 | DPoP server nonce | RFC 9449 §8 | absent | — | no `DPoP-Nonce` or `use_dpop_nonce` handling | — | TODO-15 |

## MCP authorization requirements

MCP `2026-07-28` is a consumer of these specs, not a new axis of support, so its
rows point at the rows that carry them. That revision deprecates dynamic client
registration (retained for at least twelve months as a fallback) and prefers
Client ID Metadata Documents; MCP clients that already hold pre-registered
credentials prefer those first. Everything here is conditional on the operator
steps in [OPERATIONS.md](OPERATIONS.md#mcp-client-registration): an MCP operator
who does not set `resource_indicators_enabled=true` and catalog the MCP server
URI gets `invalid_target` and no useful error.

| ID | MCP requirement | Carried by | Status | Operator action |
| --- | --- | --- | --- | --- |
| M-01 | Client sends `resource` in the authorization request and the token request | X-06 | gated | `resource_indicators_enabled=true` |
| M-02 | The AS accepts only a resource it has been configured for, exact match | X-06 | enforced | `resource-server create <exact URI>`, or `config sync` |
| M-03 | Client registration via CIMD, or DCR fallback where CIMD is absent | X-12, X-11 | gated | `cimd_enabled=true` (advertised in metadata), or an initial-access token/open registration for the deprecated DCR fallback |
| M-04 | Display the redirect URI hostname during authorization; warn for loopback-only redirects | C-31 | enforced | none |
| M-05 | AS discovery tries the path-inserted metadata URL | C-24 | enforced | none; issuers with a path are rejected at load |
| M-06 | PKCE `S256`, mandatory | C-09 | enforced | none |
| M-07 | Single-use codes, no wildcard or prefix redirect matching | C-01, C-10 | enforced | none |
| M-08 | Refresh tokens rotated; public-client refresh tokens sender-constrained or one-time-use | C-18, X-03 | enforced | per-client `dpop_bound_access_tokens` to constrain instead of relying on rotation alone |
| M-09 | Refresh-token lifetime bounded for browser-based clients | C-28 | enforced | none; with `cors_allowed_origins` set, load enforces `ttl.refresh_secs <= ttl.session_secs` |
| M-10 | MCP cites an earlier OAuth 2.1 draft; this server targets `-18` | Baseline | enforced | none; re-verify the pin on every MCP version change |
| M-11 | Redirect URIs are limited to `localhost` or `https` | C-12, C-29 | deviation | MCP clients must use only `https` or loopback redirect URIs; the server also accepts OAuth 2.1 private-use reverse-DNS schemes for native apps ([OAUTH.md](OAUTH.md#redirect-uri-matching)) |
| M-12 | Canonical resource URI: accept uppercase scheme/host for robustness (SHOULD) | X-06 | deviation | MCP clients must send the canonical lowercase scheme/host; catalog matching is exact and rejects uppercase ([OAUTH.md](OAUTH.md#resource-indicators-rfc-8707)) |

## Watch register

No action, and deliberately no code. Each row names the fact that promotes it to
a `TODO-nn`.

| ID | Draft or item | Promotion trigger |
| --- | --- | --- |
| W-01 | `draft-ietf-oauth-security-topics-update-03` (audience injection, COAT, session fixation and BFF) | Audience injection is covered by the RFC 10070 `aud` rule (`C-16`); COAT becomes a TODO when an incremental-authorization deployment is required |
| W-02 | `draft-ietf-oauth-rfc8725bis` (JWT BCP update) | Adoption; applies to JAR and assertions |
| W-03 | `draft-ietf-oauth-first-party-apps` (`authorization_challenge_endpoint`) | A first-party native-client requirement |
| W-04 | `draft-ietf-oauth-identity-chaining`, ID-JAG and XAA | A cross-domain token-exchange requirement |
| W-05 | `draft-ietf-oauth-refresh-token-expiration` (new response members) | Adoption plus a product need to advertise expiry |
| W-06 | `draft-ietf-oauth-attestation-based-client-auth-12` | Adoption plus an attestation-based deployment |
| W-07 | `draft-ietf-oauth-spiffe-client-auth` | A SPIFFE workload-identity deployment |
| W-08 | `draft-mcguinness-oauth-rfc9728bis-02` | Adoption; revisit the exact-match challenge rule in [RS-CONTRACT.md](RS-CONTRACT.md). Tracked as TODO-16 |
| W-09 | DPoP `DPoP-Nonce`, and `draft-emelia-oauth-as-metadata-dpop-required` | A deployment needing proof replay control beyond the `iat` window; the metadata member is an individual draft — do not add it before it is a WG item. Tracked as TODO-15 |
| W-10 | OAuth 2.1 as a published RFC | IESG submission was the WG's December 2026 milestone; on publication, re-baseline every `C-` row against the RFC section numbers in one commit |

## Routing rule: what a new draft does to this file

A spec delta has exactly four destinations. Picking one is the whole audit.

| The delta is… | Destination | Required follow-up |
| --- | --- | --- |
| already true | a `C-`/`X-` row at `enforced` | name a test that fails if the behavior regresses |
| not true | a new `TODO-nn` in [TODO.md](TODO.md) | attach it to the row's `open:` cell; the item keeps the existing four-part shape (citation, code evidence, change, acceptance) |
| deliberately not true | a row at `deviation` | a named deviation paragraph in [OAUTH.md](OAUTH.md) or [SECURITY.md](SECURITY.md), plus a test pinning the current behavior |
| not adopted upstream | a `W-nn` row | a promotion trigger sentence; no code |

There is no fifth destination. In particular, a delta never lives only in this
file, and open work never lives only here.

## Column contract

This guide is written so that a machine-readable twin — `conformance.json`, with
this file rendered from it and a checker gating it in `ci.yml` — can be added
without re-authoring a row. Until that twin exists, keep the tables conforming to
this contract by hand:

| Column | Allowed values |
| --- | --- |
| `ID` | `C-`, `X-`, `M-`, `W-` followed by two digits, unique, never reused |
| `Feature` / `Extension` / `Requirement` | free text, one line, no inline code with pipes |
| `Spec` | short citation: `-18 §4.1`, `RFC 8707`, `CIMD -03`, `RFC 7523 §3 as updated by RFC 10070 §4` |
| `Status` | exactly one of `enforced`, `gated`, `deviation`, `absent`, `partial` |
| `Gate (key=default)` | `no switch`, or the config key with its default and the off-behavior |
| `Evidence` | comma-separated `path::symbol`; **no line numbers** |
| `Tests` | comma-separated nextest-visible suite or target names; `—` only for `absent` |
| `Open` | `TODO-nn` ids, a `see W-nn` pointer, or `—` |

The intended checker asserts, and should fail `ci.yml` on any of them: every
`Tests` name resolves in `cargo nextest list` for its target; every `Evidence`
path exists; every `TODO-nn` in an `open:` cell exists in [TODO.md](TODO.md), and
every open `TODO-nn` is claimed by at least one row (`C-`, `X-`, or `W-`); every
gate key exists in `src/config/raw.rs` with the default this file claims; every
advertised-metadata claim matches
`src/protocol/metadata/snapshots/metadata_document.snap`; and every draft-version
string cited under `src/` or `docs/` equals the pinned value in the Baseline
table. That last assertion is the one that would have caught a stale revision
citation surviving an upstream revision.

## Edge cases

- A row covers a requirement, not a draft revision. When OAuth 2.1 publishes a
  new revision, `C-09` stays `C-09` and only its `Spec` cell changes.
- `gated` is not a weakness. The default-off posture is the design; the row must
  state the default so a reader knows what a fresh deployment actually does.
- `deviation` is not a failure. A recorded deviation is a decision with two
  acceptable branches; the branch that says "keep refusing and document it"
  turns the row into a permanent deviation and closes the backlog item.
- `partial` rows are the only ones where one requirement has two `open:` ids.
  Split the row instead if the halves would ever have different statuses.
- This file does not track coverage. A row can be `enforced` with a coverage gap
  and still be true; [TEST-COVERAGE.md](TEST-COVERAGE.md) answers how well it is
  tested, which is a different question.
- `M-` rows may all be `enforced` while an MCP deployment still fails, because
  the missing piece is operator configuration. That is why the `M-` table has an
  `Operator action` column and no `Evidence` column.

## Operational runbook

**Adding a row.** Pick the next free id in its class. Fill every column of the
contract. If the status is `deviation` or `partial`, open or reference a
`TODO-nn`. Add the row's guide to the same commit if the behavior needs prose.

**Auditing upstream (quarterly, or on any release).** Re-verify the Baseline
table and record the check date:

```bash
# Draft state and newest revision: read the version list and the WG milestone.
curl -sS https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
curl -sS https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/
# Has a cited draft become an RFC? The registry answers, not the draft page.
curl -sS https://www.rfc-editor.org/info/rfc10070
# The earliest machine-readable signal that protocol values are changing:
# new grant types, error codes, auth methods, and metadata members are
# registered here before implementations exist.
curl -sS https://www.iana.org/assignments/oauth-parameters/oauth-parameters.xhtml
# MCP's current version, for the M- block and the Baseline row.
curl -sS https://modelcontextprotocol.io/specification/versioning
```

**Reading a delta between two revisions.** Do not diff the raw text: the drafts
re-wrap paragraphs every revision, so a line diff is noise. Align paragraphs
first, and drop page headers and footers:

```bash
cur=18; prev=$((cur-1))
curl -sSo d$cur.txt https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-$cur.txt
curl -sSo d$prev.txt https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-$prev.txt
# Strip the page-header/footer patterns, join wrapped lines into paragraphs,
# then difflib the paragraph lists and drop pairs whose ratio exceeds 0.85:
# those are re-wrapping, not changes. The Document History appendix names the
# same items independently; use it to check that the diff found all of them.
python3 -c "import difflib,re,sys;\
strip=lambda p:[l.rstrip() for l in open(p) if l.strip() and not re.match(r'^(?:Hardt|Parecki), et al|\s*\[Page \d+\]',l)];\
print(len(list(difflib.unified_diff(strip('d$prev.txt'),strip('d$cur.txt'),lineterm=''))))"
```

**Acting on a delta.** Apply the routing rule. Then, in one commit: the Baseline
row, the affected `C-`/`X-` rows, the new `TODO-nn` in [TODO.md](TODO.md),
[CHANGELOG.md](CHANGELOG.md) if the change is client-visible, and any `src/`
comment that cites a draft version.

## File and directory references

- [TODO.md](TODO.md) for open work only, keyed `TODO-nn`.
- [OAUTH.md](OAUTH.md) and [SECURITY.md](SECURITY.md) for the behavior behind a
  row and for any deviation prose.
- [TEST-COVERAGE.md](TEST-COVERAGE.md) for how well a row is tested.
- [RS-CONTRACT.md](RS-CONTRACT.md) for the resource-server side of `X-13`.
- [OPERATIONS.md](OPERATIONS.md) for the MCP registration and `resource-server`
  commands the `M-` rows depend on.
- `src/protocol/metadata.rs` and `src/protocol/metadata/snapshots/` for what the
  deployment advertises.
- [../AGENTS.md](../AGENTS.md) for the rule that a spec-support claim belongs in
  this file.
