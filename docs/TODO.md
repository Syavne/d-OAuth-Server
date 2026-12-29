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

No open MCP onboarding items from the 2026-12-01 audit remain.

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
      deliberate choice (neither validated nor displayed). The consent page
      now shows the redirect URI hostname and a loopback warning, but
      `logo_uri` and `client_uri` remain unparsed and unrendered.
- [ ] Section 4.5: the Client ID Metadata Document must not be derived from
      untrusted input. This is a client-side requirement, but the AS-side
      consequence is ours: assert in a test and in a comment that the cache key
      is the byte-for-byte Client Identifier URL only, with no header, cookie,
      or requesting-user component.
- [ ] Section 10.12: decide and record whether a grant minted for one
      `resource` by a CIMD client may be refreshed for a different `resource`,
      and attach the decision to row `X-06` rather than to CIMD alone.
- [ ] Sections 10.9 and 10.10 (logo and client presentation): decide whether
      `logo_uri` and `client_uri` are displayed on consent or deliberately
      ignored, and record the choice.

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
[CONFORMANCE.md](CONFORMANCE.md#baseline). The MCP sub-pages below are the
references for the MCP rows in the matrix:

- MCP authorization: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>
- MCP discovery: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery>
- MCP client registration: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration>
- MCP security considerations: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations>
