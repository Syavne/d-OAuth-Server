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

## P1: MCP 2026-07-28 on-boarding

No open MCP onboarding items from the 2026-12-01 audit remain.

## P2: CIMD -03 conformance

No open CIMD -03 conformance items remain.

## P3: accuracy and optional additions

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
