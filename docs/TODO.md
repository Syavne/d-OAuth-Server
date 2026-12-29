# TODO: OAuth 2.1 and MCP conformance backlog

Open work only, from the specification audit of 2026-11-23, the follow-up
audit of 2026-12-01, and the OAuth 2.1 `-18` / MCP 2026-07-28 re-check of
2026-12-29. Everything the server already does — the specification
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
for audience-injection attacks. OAuth 2.1 `draft-ietf-oauth-v2-1-18` now cites
RFC 10070 normatively in §1.3 and §2.4. For client authentication the `aud` claim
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
recommended type and untyped assertions. OAuth 2.1 `draft-ietf-oauth-v2-1-18`
§2.4 cites RFC 10070 for this guidance.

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

No open CIMD -03 conformance items remain.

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

### TODO-17: cap and reject oversized `state` and `code` values

Status: open

Row: `C-30`

OAuth 2.1 `draft-ietf-oauth-v2-1-18` §1.7.1 requires implementations not to
assume received values fit a particular length and recommends documenting
their own limits and accounting for redirect/request-line limits. The server
caps form pairs, resource values, and scopes, but has no asserted length cap for
`state` or `code`; an oversized `state` is stored in pending authorization
state and echoed on redirects, and the `code` parameter at redemption is read
without a length bound.

Evidence: `src/protocol/params.rs::MAX_FORM_PAIRS`,
`src/protocol/params.rs::MAX_RESOURCE_VALUES`,
`src/protocol/scope.rs::MAX_SCOPE_COUNT`, `MAX_SCOPE_TOTAL_LEN`,
`MAX_SCOPE_NAME_LEN`; `src/protocol/authorize.rs::ValidatedRequest` and
`error_redirect` carry and echo `state`;
`src/protocol/token/grants/authorization_code.rs::redeem_code` reads `code`.

Change:

- [ ] Define documented caps for `state` and `code` that keep redirects within
      the 8000-octet request-line guidance.
- [ ] Enforce the `state` cap at the authorize/PAR/JAR boundaries and the `code`
      cap at redemption, failing closed with `invalid_request` without
      reflecting the value (direct error page before redirect validation, error
      redirect after).
- [ ] Document the limits in [OAUTH.md](OAUTH.md) and [CHANGELOG.md](CHANGELOG.md).

Acceptance:

- [ ] Unit/request tests accept at-limit values and reject over-limit `state`
      and `code` with `invalid_request`.
- [ ] `cargo nextest run -E 'test(params)'`, then the scoped authorization/token
      tests.

## Already conformant, and what to keep true

That list is now the status matrices in
[CONFORMANCE.md](CONFORMANCE.md): the OAuth 2.1 core rows (`C-01` … `C-38`), the
extension rows (`X-01` … `X-19`), and the MCP rows (`M-01` … `M-12`). A row at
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
