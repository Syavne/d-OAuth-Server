# TODO: OAuth 2.1 and MCP conformance backlog

Open work only, from the specification audit of 2026-11-23 and the follow-up
audit of 2026-12-01. Everything the server already does — the specification
baseline, the OAuth 2.1 core and optional-extension matrices, the MCP
requirement mapping, and the drafts under watch — lives in
[CONFORMANCE.md](CONFORMANCE.md). That file is the only place a support claim
belongs; this file is the only place open work belongs.

Each item carries the specification citation, the exact code evidence, the
required change, and the acceptance test, so a change can be picked up without
repeating the audit. Every item names the [CONFORMANCE.md](CONFORMANCE.md) row
it moves on a `Row:` line, and that row's `Open:` cell must name the item back.
An item nobody can reach from a row is a defect in the matrix.

Status values: `open`, `in progress`, `done`, `won't do` (with the reason
recorded), and `watch` for an item that lives in the watch register. The line
numbers in the older items are from the audit dates and drift with edits; the
items added on 2026-12-01 cite `path::symbol` instead, and that is the form to
use when editing an item.

Before implementing anything here, re-verify the upstream versions with the
Baseline table and the commands in
[CONFORMANCE.md](CONFORMANCE.md#baseline) and
[CONFORMANCE.md](CONFORMANCE.md#operational-runbook).

## P0: security and current interop

### TODO-01: `private_key_jwt` audience must be the issuer, as its sole value

Status: open

Row: `C-16`

RFC 10070 (published November 2026) updates RFCs 7521, 7522, 7523, and 9126
for audience-injection attacks. For client authentication the `aud` claim
"MUST use the issuer identifier of the authorization server as its sole
value"; the AS "MUST reject any JWT that does not contain its issuer
identifier as its sole audience value", and the token endpoint URL MUST NOT be
used. RFC 9126 (PAR) is updated to the same rule.

Evidence: `src/protocol/client_auth/assertion.rs` documents and enforces
"`aud` equal to the token endpoint" (module comment, `Aud::contains`, and the
claim check); every consumer passes the token-endpoint URL:
`src/protocol/token/dispatch.rs`, `src/protocol/par.rs`,
`src/protocol/introspect.rs`, `src/protocol/revoke.rs`,
`src/protocol/device.rs`, the authorization-code grant, and the device-poll
authentication. An array that merely contains the token endpoint is accepted.

Change:

- [ ] Replace the `Aud::contains` check with a sole-audience check against
      `state.config.issuer` (accept a string, or a one-element array equal to
      it; reject everything else).
- [ ] Rename the parameter and comment from `token_endpoint` to `issuer`.
- [ ] Update every call site, including `client_auth::token_endpoint` users
      that only exist to serve as the assertion audience.
- [ ] Document the rollout asymmetry (RFC 10070 section 6): clients that still
      send the token endpoint will break, so note the upgrade order in
      [CHANGELOG.md](CHANGELOG.md) and the client-authentication text in
      [OAUTH.md](OAUTH.md) and [SECURITY.md](SECURITY.md).

Acceptance:

- [ ] Unit: `aud == issuer` accepted; `aud == token_endpoint` rejected;
      `[issuer, token_endpoint]` rejected; single-element `[issuer]` accepted.
- [ ] e2e: a `private_key_jwt` client authenticates at `/token`, `/par`,
      `/introspect`, `/revoke`, and `/device_authorization` with issuer `aud`,
      and is rejected with the old token-endpoint `aud`.
- [ ] `cargo nextest run -E 'test(private_key_jwt)'`, then the full
      `cargo nextest run --all-targets`.

### TODO-02: accept the RFC 10070 client-authentication `typ` values

Status: open

Row: `C-17`

RFC 10070 says client authentication JWTs SHOULD use
`typ: client-authentication+jwt`, and servers are NOT RECOMMENDED to reject
JWTs that lack an explicit type (that would break clients that already meet
the tightened audience rule). Requiring exactly `"JWT"` rejects both the new
recommended type and untyped assertions.

Evidence: `src/protocol/client_auth/assertion.rs` rejects any header where
`typ != Some("JWT")`.

Change:

- [ ] Accept `JWT`, `client-authentication+jwt` (media-type comparison, case
      insensitive), and an absent `typ`; reject every other value.
- [ ] Keep rejecting `jku`/`x5u` and non-allowlisted algorithms.

Acceptance:

- [ ] Unit: `JWT`, `client-authentication+jwt`, and no `typ` are accepted;
      `at+jwt`, `JWT2`, and an arbitrary type are rejected.
- [ ] Note the change in [OAUTH.md](OAUTH.md) and [CHANGELOG.md](CHANGELOG.md).

## P1: MCP 2026-07-28 on-boarding

### TODO-03: make the `resource` requirement explicit for MCP

Status: open

Row: `X-06, M-01, M-02`

MCP clients MUST include `resource` in the authorization request and the token
request, "regardless of whether authorization servers support it". With
`resource_indicators_enabled` off, this server fails those requests with
`invalid_target`, so MCP works only after an operator enables the feature and
catalogs the MCP server URI. The MCP runbook does not mention either step.

Evidence: `src/protocol/params.rs` (`validate_resources` rejects when the flag
is off); [OPERATIONS.md](OPERATIONS.md#mcp-client-registration) covers CIMD,
open registration, and IAT-gated registration but not
`resource_indicators_enabled` or the `resource-server` catalog. The
resource-server section later in the file does cover them, which is exactly
the section an MCP operator will not read.

Change:

- [ ] Add the two mandatory steps to the MCP runbook: set
      `resource_indicators_enabled=true`, and register every MCP server URI
      with `resource-server create <uri>` (or `config sync`).
- [ ] State the failure mode: an uncataloged or unenabled `resource` is
      `invalid_target` on `/authorize` (error redirect) and on `/token`.
- [ ] Note that the canonical MCP URI may carry a path and a port, and that
      matching is exact (no wildcard, prefix, or normalization), so the
      catalog row must be the exact URI the client sends.
- [ ] Optionally add a startup warning when `cimd_enabled` or open registration
      is on while `resource_indicators_enabled` is off. Do not change the
      fail-closed default.

Acceptance:

- [ ] Documentation-only change; `python3 scripts/check_doc_links.py` passes.
- [ ] If the warning is added: a config test for the warning condition and a
      `cargo nextest run -E 'test(config)'` pass.

### TODO-04: display the redirect URI (and hostname) on consent

Status: open

Row: `C-31, M-04`

MCP's CIMD security requirements say the AS "MUST clearly display the
redirect URI hostname during authorization" and SHOULD warn for
localhost-only redirects. OAuth 2.1 -17 section 7.9 (Consent Phishing) also
says the prompt should show the client name, who registered it, and the
scopes. Today the consent page shows only the client name and scopes, and
[SECURITY.md](SECURITY.md) claims the redirect target is shown.

Evidence: `src/ui/consent.rs` (`ConsentView` has no redirect field; the
`ConsentTemplate` renders only name and scopes); the SECURITY.md sentence
about the consent page showing the redirect target.

Change:

- [ ] Carry the validated `redirect_uri` into `ConsentView` and render it,
      with the hostname visually distinct (for CIMD the hostname is the
      client's identity, and `client_name` is attacker-controlled).
- [ ] Add an explicit warning when the redirect is a localhost/loopback
      target.
- [ ] Rely on Askama auto-escaping; do not mark the value safe. A redirect URI
      with a query is not reachable today (see TODO-12), so there is no query
      to redact.
- [ ] Correct the SECURITY.md sentence in the same commit.

Acceptance:

- [ ] Render test or snapshot asserting the hostname appears and the client
      name is escaped (a name containing `<` must not become markup).
- [ ] A localhost redirect renders the warning; an `https` redirect does not.
- [ ] `cargo nextest run -E 'test(consent)'`.

### TODO-05: reject an issuer with a path, or serve the path-inserted metadata

Status: open

Row: `C-24, M-05`

MCP clients MUST try the RFC 8414 path-inserted metadata URL for an issuer
with a path (`https://auth.example.com/.well-known/oauth-authorization-server/tenant1`,
then the OIDC variants). This server validates the issuer as absolute `https`
with no trailing slash but allows a path, while the router serves only the
root well-known path, so a path issuer advertises metadata the client will
never find.

Evidence: `src/config/build.rs` (`validate_issuer` checks scheme, trailing
slash, and whitespace only); `src/routes.rs` (only
`/.well-known/oauth-authorization-server` is mounted).

Change (choose one, record the decision in this item):

- [ ] Preferred: reject an issuer with a path at config load with a typed
      error, and document "issuer is an origin, no path" in
      [CONFIGURATION.md](CONFIGURATION.md).
- [ ] Alternative: serve the path-inserted well-known route (and keep the root
      route for host-only issuers). Requires router work and an updated
      [ARCHITECTURE.md](ARCHITECTURE.md).

Acceptance:

- [ ] Config test: `https://auth.example.com/tenant` is rejected (or, for the
      alternative, metadata is served at
      `/.well-known/oauth-authorization-server/tenant` with the matching
      `issuer`).
- [ ] `cargo nextest run -E 'test(config_rejects)'` (or the metadata route
      test), then the full suite.

### TODO-17: bound the refresh-token lifetime for browser-based clients

Status: open

Row: `C-28, M-09`

Row: `C-28`, `M-09`

OAuth 2.1 -17 filled its Browser-Based Applications section with the
requirements from RFC 10017, so the refresh-token lifetime rule that used to be
advisory in a separate document is now in the framework itself: RFC 10017
section 6.3.2.3, cited by -17 section 9.3.2, requires the authorization server
to bound a refresh token issued to a browser-based application to the resource
owner's session at that server. RFC 10017 also cross-references section 4.14.2
of RFC 9700, which the rotation behavior already satisfies (a refresh token is
effectively one-time-use).

Evidence: `src/config/types.rs` (`TtlConfig::refresh` defaults to 2,592,000
seconds, `TtlConfig::session` defaults to 43,200), `src/store/refresh.rs` and
`src/store/tokens.rs` (a refresh record carries no session reference),
`src/middleware/security_headers.rs::cors_layer` (a browser client exists only
when `cors_allowed_origins` is non-empty).

Change (choose one, record the decision in this item):

- [ ] Preferred, fail closed at load: when `cors_allowed_origins` is non-empty
      and `ttl.refresh_secs` exceeds `ttl.session_secs`, reject the
      configuration with a typed error naming both keys. This is cheap, it is
      the only moment the deployment's intent is known, and it matches the
      repository's existing posture of refusing an unsafe configuration at
      startup rather than warning about it.
- [ ] Alternative: carry a per-client browser-client classification and cap the
      issued refresh-token lifetime at the session lifetime at mint time. This
      needs a schema column, a CLI flag, and a definition of the class, so it is
      a much larger change.
- [ ] Either way, state the rule in [CONFIGURATION.md](CONFIGURATION.md) under
      `ttl.refresh_secs` and in the browser-client text of
      [SECURITY.md](SECURITY.md).

Acceptance:

- [ ] Config test: CORS origins configured with
      `ttl.refresh_secs > ttl.session_secs` is rejected (or, for the
      alternative, a mint test asserting the capped lifetime).
- [ ] `cargo nextest run -E 'test(config)'`, then the full suite.

## P2: CIMD -03 conformance

### TODO-06: recognize `token_endpoint_auth_methods_supported`

Status: open

Row: `X-12`

CIMD -03 makes the plural `token_endpoint_auth_methods_supported` the primary
client-authentication declaration. The AS MUST recognize the member even if it
does not otherwise implement it, MUST intersect it with its own supported
methods, and MUST assume `none` when neither the plural nor the singular
member is present. This repo parses only the singular member, so a document
declaring `["private_key_jwt"]` is silently treated as a public `none` client
and its assertion is refused.

Evidence: `src/protocol/cimd.rs` (`CimdDocument` has only
`token_endpoint_auth_method`; `validate_document` matches on it alone).

Change:

- [ ] Parse the plural member; compute the intersection with
      `{none, private_key_jwt}`; an empty intersection is `invalid_client`.
- [ ] If both members are present, the singular value MUST be a member of the
      plural list.
- [ ] Keep the "neither present means `none`" default; never apply the
      RFC 7591 `client_secret_basic` default.
- [ ] Update the CIMD section of [OAUTH.md](OAUTH.md).

Acceptance:

- [ ] Unit: plural-only `private_key_jwt` yields a confidential synthetic
      client with a JWKS requirement; plural `["client_secret_basic"]` is
      rejected; plural `["none", "private_key_jwt"]` selects a supported
      method; neither present means `none`; singular not contained in plural
      is rejected.
- [ ] `cargo nextest run -E 'test(cimd)'`.

### TODO-07: allow `jwks_uri` for a `private_key_jwt` CIMD client

Status: open

Row: `X-12`

CIMD -03 permits `jwks` or `jwks_uri` for public-key client authentication,
requires the document to carry at least one of them for `private_key_jwt`, and
forbids both at once. This repo rejects any `jwks_uri` as "inline-only by
decision". That was a defensible hardening under -02 and is now an interop
break with the current draft.

Evidence: `src/protocol/cimd.rs` (`CimdError::JwksUriNotAllowed`,
`validate_document`); [OAUTH.md](OAUTH.md#client-id-metadata-documents-cimd)
documents the inline-only rule.

Change:

- [ ] Fetch `jwks_uri` only through the existing SSRF guard (`src/protocol/ssrf.rs`:
      `https` only, no redirects, pinned addresses, size and time caps) and
      fail closed on any fetch or parse error.
- [ ] Enforce exactly one of `jwks` / `jwks_uri`; both or neither with
      `private_key_jwt` is invalid.
- [ ] Decide and document whether the remote key set is cached; the auth path
      must not add an unbounded fetch per request.
- [ ] Update the CIMD section of [OAUTH.md](OAUTH.md) and the security note in
      [SECURITY.md](SECURITY.md).

Acceptance:

- [ ] Unit: `jwks_uri`-only `private_key_jwt` validates and authenticates;
      both members rejected; neither rejected; a blocked/redirecting/oversize
      `jwks_uri` fails closed.
- [ ] `cargo nextest run -E 'test(cimd)'` and the client-auth tests.

### TODO-08: intersect `response_types` from a CIMD document

Status: open

Row: `X-12`

CIMD -03 section 6 requires the AS to intersect both `grant_types` and
`response_types` with what it supports and to reject with `invalid_client`
when either intersection is empty. The document's `response_types` is not
parsed at all, so a document declaring only `["token"]` (implicit) is accepted
and can still run an authorization-code flow.

Evidence: `src/protocol/cimd.rs` (`CimdDocument` has no `response_types`;
`validate_document` validates grants only).

Change:

- [ ] Parse `response_types`; intersect with `["code"]`; an empty intersection
      is `invalid_client`.
- [ ] Keep the existing grant intersection.

Acceptance:

- [ ] Unit: absent/`["code"]` accepted; `["token"]` rejected; `["code","token"]`
      accepted.
- [ ] `cargo nextest run -E 'test(cimd)'`.

### TODO-09: validate the Client Identifier URL shape

Status: open

Row: `X-12`

CIMD -03 section 3 defines a Client Identifier URL as `https`, no userinfo, a
path other than `/`, no single-dot or double-dot path segments, no fragment,
and SHOULD NOT a query. This repo accepts any `https://` string and delegates
to a fetch guard that checks only scheme, host, and userinfo.

Evidence: `src/protocol/cimd.rs` (`resolve_client` checks the `https://`
prefix); `src/protocol/ssrf.rs` (`validate_fetch_url`).

Change:

- [ ] Reject before fetching when the path is `/` or empty, a dot segment is
      present, a fragment is present, or a query is present (reject the
      SHOULD-NOT rather than ignore it).
- [ ] Keep the byte-for-byte `client_id` echo comparison and the "AS MUST NOT
      normalize" rule.
- [ ] Document the URL rules in [OAUTH.md](OAUTH.md).

Acceptance:

- [ ] Unit: `https://example.com/` rejected; `/a/../b`, `/a/./b`, `#frag`,
      `?x=1`, and userinfo rejected; a normal path accepted.
- [ ] `cargo nextest run -E 'test(cimd)'`.

### TODO-10: return `invalid_client` (or 503) for CIMD failures

Status: open

Row: `X-12`

CIMD -03 section 6.1: when the document cannot be retrieved or is invalid, the
AS MUST NOT redirect to the client; at the token endpoint or PAR endpoint it
MUST return `invalid_client`, or HTTP 503 for a transient failure. This repo
maps every fetch and validation failure to `invalid_client_metadata` (and a
bad redirect set to `invalid_redirect_uri`), which is the DCR error family and
is not what a CIMD client expects at `/token`.

Evidence: `src/protocol/cimd.rs` (`From<CimdError> for AppError`; the 30 s
origin-failure negative cache; the 2 s invalid marker).

Change:

- [ ] Split transient (fetch, timeout, 5xx, DNS) from terminal (mismatch,
      malformed, unsupported method) failures.
- [ ] Terminal at `/token` and `/par`: `invalid_client`. Transient: `503
      temporarily_unavailable` with the existing `Retry-After` behavior.
- [ ] At `/authorize`: keep the no-redirect HTML error page.
- [ ] Do not cache transient failures as terminal results; keep the negative
      cache short and separate.
- [ ] Update the CIMD error-mapping paragraph in [OAUTH.md](OAUTH.md).

Acceptance:

- [ ] Tests: a terminal mismatch at `/token` is `invalid_client`; a transient
      fetch failure is `503`; `/authorize` still never redirects; the invalid
      marker replays the same class within its window.
- [ ] `cargo nextest run -E 'test(cimd)'` and the token e2e tests.

### TODO-11 (optional): send `Accept: application/json` and honor cache headers

Status: open, low priority

CIMD -03 says the fetch SHOULD send `Accept: application/json` and that the AS
SHOULD cache respecting HTTP cache headers. The fetch sends no `Accept`, and
the cache is a fixed 15 minutes.

Evidence: `src/protocol/ssrf.rs` (`fetch_pinned`); the CIMD cache TTL
constants.

Change:

- [ ] Add the `Accept` header to the guarded fetch.
- [ ] If cache headers are honored, bound them by a configured minimum and
      maximum so an origin cannot pin a document forever.

Acceptance:

- [ ] A fetch test asserts the header; a cache test asserts the clamped TTL.

### TODO-18: finish the CIMD -03 residue outside TODO-06 through TODO-11

Status: open

Row: `X-12`

Row: `X-12`

CIMD -03 adds requirements that TODO-06 through TODO-11 do not cover. They are
smaller than those items but they are the difference between "we implemented the
headline changes" and "we implement -03".

Evidence: `src/protocol/cimd.rs` (`CACHE_TTL_SECS` 15 minutes,
`NEG_CACHE_TTL_SECS` 30 seconds, `INVALID_CACHE_TTL_SECS` 2 seconds; the cache,
negative-cache, invalid-marker, and single-flight lock keys are all
`sha256(url)`-derived; `validate_document` does not parse `client_uri`,
`logo_uri`, `policy_uri`, or `tos_uri` at all), `src/protocol/purge.rs`
(`purge_subject`, `purge_sibling_sessions` — the existing subject-scoped Redis
purge to reuse), `src/store/mod.rs` (the `cimd:*` key namespace).

Change:

- [ ] Section 6.1: a terminal `client_id` mismatch SHOULD invalidate the
      client's outstanding refresh tokens immediately. Today a mismatch only
      fails the current request. Add a client-scoped purge reusing the
      `src/protocol/purge.rs` machinery, and fail closed on a Redis error rather
      than proceeding with a stale grant set.
- [ ] Section 6.1: a transient failure MUST NOT discard previously cached valid
      metadata, and SHOULD NOT invalidate the client's outstanding refresh
      tokens. Confirm the negative cache and the invalid marker cannot evict or
      mask a still-valid positive entry, and state that in the module comment.
- [ ] Section 4.4: the authorization server MUST NOT require `client_uri` to be
      on the same origin as, or a prefix of, `client_id` or any redirect URI.
      Since the informative URIs are not parsed at all today, record that as a
      deliberate choice (neither validated nor displayed) rather than leaving it
      implicit — TODO-04 will need `logo_uri` and `client_uri` decisions in the
      same area.
- [ ] Section 4.5: the Client ID Metadata Document must not be derived from
      untrusted input. This is a client-side requirement, but the AS-side
      consequence is ours: assert in a test and in a comment that the cache key
      is the byte-for-byte Client Identifier URL only, with no header, cookie,
      or requesting-user component.
- [ ] Section 10.12: decide and record whether a grant minted for one
      `resource` by a CIMD client may be refreshed for a different `resource`,
      and attach the decision to row `X-06` rather than to CIMD alone.
- [ ] Sections 10.9 and 10.10 (logo and client presentation) belong in TODO-04's
      consent work. Do not duplicate them here; cross-reference them there.

Acceptance:

- [ ] A test that a `client_id` mismatch makes an outstanding refresh token
      unusable (`invalid_grant` on the next refresh) without waiting for its
      TTL.
- [ ] A cache test that a transient fetch failure within the positive TTL keeps
      serving the cached document, and that the invalid marker replays only
      within its own window.
- [ ] `cargo nextest run -E 'test(cimd)'` plus the purge tests, then the full
      suite.

## P3: accuracy and optional additions

### TODO-12: stop advertising token exchange when it is disabled

Status: open

Row: `C-05, C-23, X-05`

`grant_types_supported` is a constant that always includes the token-exchange
URN, while `allow_token_exchange` defaults to false and the request then fails
`invalid_grant`. Metadata should not advertise a grant the deployment rejects.

Evidence: `src/protocol/metadata.rs` (`GRANT_TYPES_SUPPORTED`),
`src/protocol/token/grants/token_exchange.rs` (disabled branch).

Change:

- [ ] Build the advertised grant list from config; omit token exchange while
      `allow_token_exchange` is false.
- [ ] Update the metadata snapshot and any conformance test that pins five
      grants.

Acceptance:

- [ ] Metadata test: token exchange present only when enabled.
- [ ] `cargo nextest run -E 'test(metadata)'`.

### TODO-13: decide on query-bearing registered redirect URIs

Status: open, decision needed

Row: `C-11`

OAuth 2.1 -17 section 2.3 says the redirect URI MAY include a query string,
which MUST be retained when adding response parameters. The success and error
redirect builders already append with `&` when the target contains `?`, but
the matcher refuses to match any registered URI that carries a query, so such
a registration is unreachable.

Evidence: `src/protocol/redirect_repo.rs` (userinfo/query/fragment
registrations `continue`); `src/protocol/code.rs` and
`src/protocol/authorize.rs` (separator handling).

Change (choose one):

- [ ] Support it: exact-match including the query, and keep the existing
      retention logic; add a security review of fragment/ambiguity cases.
- [ ] Keep refusing it, and document the deliberate deviation in
      [OAUTH.md](OAUTH.md#redirect-uri-matching) and [SECURITY.md](SECURITY.md)
      so it is a recorded decision rather than an accident.

Acceptance:

- [ ] Either a new match test for a query-bearing registration, or the doc
      update plus a test pinning the current rejection.

### TODO-14: complete JWT introspection claims

Status: open, low priority

Row: `X-07`

RFC 9068 section 4 says the introspection response for a JWT access token
SHOULD carry the token's claims. This response carries `aud`, `scope`,
`client_id`, `sub`, `exp`, `iat`, `cnf`, and `act`, but not `iss` or `jti`.

Evidence: `src/protocol/introspect.rs` (`IntrospectionResponse`).

Change:

- [ ] Add `iss` and `jti` for active tokens (JWT tokens at minimum; for opaque
      tokens they are optional).
- [ ] Keep an inactive response to `{"active": false}` only.

Acceptance:

- [ ] Introspection test asserts `iss` equals the configured issuer and `jti`
      is present for a JWT access token.

### TODO-15: DPoP nonce and `dpop_bound_access_tokens_required` (optional)

Status: watch, not scheduled

Row: `X-19, W-09`

- [ ] `DPoP-Nonce` / `use_dpop_nonce` (RFC 9449 section 8) is not implemented.
      It is optional; add it only if a deployment needs proof replay control
      beyond the short `iat` window.
- [ ] `dpop_bound_access_tokens_required` is an individual draft
      (`draft-emelia-oauth-as-metadata-dpop-required`), not a WG item. Do not
      add it until it stabilizes; per-client `dpop_bound_access_tokens` covers
      the requirement today.

### TODO-16: track RFC 9728bis without changing the contract yet

Status: watch

Row: `W-08`

`draft-mcguinness-oauth-rfc9728bis-02` would relax `WWW-Authenticate`
`resource` validation from exact match to same-origin plus path-prefix, while
the metadata `resource` equality in RFC 9728 section 3.3 is unchanged.

- [ ] When the bis draft is adopted, revisit the challenge-validation rule in
      [RS-CONTRACT.md](RS-CONTRACT.md) (currently exact match). No AS code
      change is implied.

## Already conformant, and what to keep true

That list is now the status matrices in
[CONFORMANCE.md](CONFORMANCE.md): the OAuth 2.1 core rows (`C-01` … `C-35`), the
extension rows (`X-01` … `X-19`), and the MCP rows (`M-01` … `M-10`). A row at
`enforced` is a "do not regress" claim with named evidence; a row at `deviation`
is a recorded deliberate choice. Any change that touches one of those rows must
keep its claim true or change the row in the same commit.

## Watch register

The unadopted drafts live in the watch register of
[CONFORMANCE.md](CONFORMANCE.md#watch-register), where every entry names the
fact that promotes it to a `TODO-nn`. TODO-15 and TODO-16 above remain as
`watch` stubs so their ids stay stable and the rows that cite them still
resolve.

## References

The specification baseline and its upstream URLs are in
[CONFORMANCE.md](CONFORMANCE.md#baseline). The MCP sub-pages below are cited by
TODO-03, TODO-04, and TODO-05:

- MCP authorization: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>
- MCP discovery: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery>
- MCP client registration: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration>
- MCP security considerations: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations>
