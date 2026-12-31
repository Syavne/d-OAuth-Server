# Changelog

All notable changes to the d-OAuth-Server authorization server are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the version stays below `1.0.0`, a minor bump may carry a breaking change.

## [Unreleased]

### Added

- CLI client lifecycle commands: `d-oauth-server client create` (generated
  256-bit secret stored only as an Argon2id hash and printed once through the
  `--show-secret` guard; `--dpop-bound` required for secret-based auth;
  operator `client_credentials` grant allowlist; public `none` clients store
  no secret; `--access-token-format opaque|jwt`; no `--secret` flag),
  `client rotate-secret` (refuses unknown, deactivated, public,
  `private_key_jwt`, and mTLS clients; leaves `client_secret_expires_at` unset;
  does not revoke tokens), and `client deactivate` (revokes tokens first, then
  soft-deletes, failing closed on a Redis outage); all three emit
  `client.create` / `client.rotate_secret` / `client.deactivate` audit events
  and are documented in `docs/OPERATIONS.md`, `docs/SECURITY.md`, and
  `docs/RUNBOOK.md`.
- Shared user-mutation service `src/admin/service.rs` (`create_user`,
  `enroll_totp`, `find_user_by_email`, `find_user_by_id`, `grant_entitlement`,
  `revoke_entitlement`, `disable_user`, `tombstone_user`, `enable_user`,
  `set_admin`, `revoke_sessions`, `unlock_account`, plus guarded scope ops
  `set_scope_enabled`, `delete_scope`, `upsert_scope`) with a payload-free
  `ServiceError`; `create_user` rejects empty email/password (`InvalidInput`);
  `src/cli/user.rs` routes through it and `admin bootstrap` reuses its
  `generate_password` helper.
- `migrations/1791676800_users_tombstone_version.sql`: `users.tombstone`,
  `users.version`, and the `users_bump_version` `BEFORE UPDATE` trigger that
  bumps the version and stamps `updated_at`.
- Last-enabled-administrator guard shared by `user disable`,
  `service::tombstone_user`, `admin:users:*` entitlement revocation,
  `service::set_admin` demotion, and catalog `scope disable` / `scope delete`
  / `config sync` when the mutation would leave zero protected admins,
  serialized on `pg_advisory_xact_lock(hashtext('d_oauth_admin_bootstrap'))`
  and refused before any Redis purge; `admin bootstrap` and its audited admin
  count use the same protected-set definition.
- Pre-contract database fixture (`tests/common/mod.rs`) and the
  `tests/migration_pii_contract.rs` refusal/final-schema suite exercise the
  contract migration against the exact release-N schema.

### Changed

- Dev profile builds with `debug = "line-tables-only"` (`Cargo.toml`): stock dev
  debuginfo made every artifact of this crate about 390 MB (about 90% `.debug_*`
  sections), and because Cargo never garbage-collects superseded build units the
  unpruned `target/` had grown to 161 GB. Panic backtraces, nextest, and the
  `cargo llvm-cov` line attribution behind the coverage floors are unchanged;
  full debuginfo on request is `RUSTFLAGS='-C debuginfo=2' cargo build`, and
  [CONTRIBUTING.md](CONTRIBUTING.md) documents the prune that keeps the build
  directory bounded.
- Contract release N+1: `migrations/1791590400_pii_contract.sql` locks `users`,
  `oauth_clients`, and `redirect_uris` in `ACCESS EXCLUSIVE` mode, preflights
  legacy plaintext rows, missing required ciphertext/blind indexes, unpaired
  mTLS fields, and below-v3 TOTP blobs, then adds `NOT NULL` to the five
  required encrypted/indexed columns and drops the legacy plaintext columns,
  constraints, and indexes. A refusal leaves the schema unchanged. The quiesced
  cutover is `d-oauth-server pii verify && d-oauth-server migrate`.
- `pii verify` now reports only the structural checks (`undecryptable`,
  `totp_below_v3`, `index_mismatch`, `unpaired_mtls`); required presence is
  enforced by the contracted schema. `pii rotate`, `totp rewrap`, TOTP v1/v2
  decrypt compatibility, and `citext` remain. The tracked SQLx offline cache
  is regenerated for the contracted schema.

### Removed

- `pii backfill` (command and module), the `pii verify` plaintext and
  required-presence counters, and the startup transition guard
  (`transition_unsafe`, `probe_transition_unsafe`, `src/state/tests_guard.rs`).
- Legacy plaintext PII columns and their constraints/indexes on `users`,
  `oauth_clients`, and `redirect_uris` (dropped by the contract migration).

## [0.1.1] - 2026-12-30

### Added

- Active JWT token introspection responses include the verified `iss` and
  `jti` claims from the JWT (RFC 9068 §4); RFC 7662 §2.2 defines these
  optional introspection members. Opaque active responses keep their shape and
  inactive responses remain exactly `{"active": false}`. `IntrospectionResponse`
  `Debug` redacts `jti` and `sub`.
- Release notes for `v*` tags are rendered by `scripts/release_notes.py` from
  the exact matching `docs/CHANGELOG.md` section, excluding Markdown reference
  definitions, plus the signed image digest; missing, duplicated, or
  bullet-less sections fail the release job.

### Changed

- Encrypt-only PII runtime: the runtime repositories, DCR/CIMD paths, CLI,
  startup guard, and TOTP writers now read and write only `_enc`/`_index`
  columns. The raw `pii_dual_write` key is rejected at config load with
  `ConfigError::PiiDualWriteUnsupported` when true. `pii backfill` and the
  `pii verify` plaintext check remain for lagging installations; `pii verify`
  adds structural checks for required encrypted fields, required blind indexes,
  and unpaired mTLS fields; `totp rewrap` upgrades v1/v2 blobs to v3. The
  expansion schema is unchanged and the plaintext columns drop in the contract
  release.
- Upgrade note for an existing pre-backfill database: the encrypt-only runtime
  no longer matches legacy plaintext-only rows, and startup readiness stays
  `503` while any plaintext PII column remains. Run `pii backfill` and
  `pii verify` with the app tier quiesced before starting the server, and do not
  run other mutating CLI commands (`user create`, `admin bootstrap`,
  `config sync`, `redirect create`) before the backfill: a sealed row created
  beside a legacy plaintext row carries a distinct blind index, so the later
  backfill of the legacy row can fail on the partial unique index
  (`ux_users_email_index`, `ux_redirect_uris_uri_index_kind`, or
  `ux_oauth_clients_tls_*_index`) until the duplicate is removed manually.
  Fresh installations and databases that can be erased and rebuilt are
  unaffected.

### Removed

- Stale early-build `TODO(task N)` markers, the archived plan path, and the
  unused `app()` skeleton with its `crate_builds` smoke test.

## [0.1.0] - 2026-12-29

The first release. This is an OAuth 2.1-only authorization server, not a
backwards-compatible OAuth 2.0 server. The deltas are deliberate: see
[OAUTH.md](OAUTH.md) for the exact differences.

### Added

- Client ID metadata documents (CIMD `-03`): with `cimd_enabled` on, an
  `https://` `client_id` resolves to a fetched, strictly validated metadata
  document with no registration row and no initial-access token. The fetch is
  `https` only with `Accept: application/json`, follows no redirects, pins DNS,
  disables the proxy, rejects special-use/private/loopback targets, and caps
  the body (`cimd_max_bytes`) and duration (`cimd_fetch_timeout_secs`).
  `token_endpoint_auth_methods_supported` is intersected with
  `{none, private_key_jwt}` (the singular member remains a backward-compatible
  fallback and must be a member when both exist); `private_key_jwt` accepts
  exactly one of inline `jwks` or a guarded `jwks_uri` (remote key sets cached
  five minutes under `{state}jwks:<sha256>`); `grant_types` and
  `response_types` are intersected with what the server supports. Documents
  cache under `{state}` honoring `Cache-Control` clamped to
  `[cimd_cache_min_secs, cimd_cache_max_secs]` (new keys, defaults 60/900 s),
  with a 30-second transient-failure negative cache and a 2-second terminal
  invalid-document marker; the positive entry always wins over both markers.
- RFC 8707 resource indicators: a repeated `resource` parameter on `/authorize`,
  `/par`, `/token`, `/device_authorization`, and `/introspect` (the last as a
  local RFC 7662 extension) binds the token audience to the enabled
  `resource_servers` catalog. The catalog is exact-match only (no wildcard,
  prefix, or normalization) and is managed with
  `resource-server create|list|enable|disable|delete` or `config sync`; the
  feature is gated by `resource_indicators_enabled`. The AS advertises
  `resource_indicators_supported` (a local RFC 8414 extension) only while the
  flag is on. The audience is pinned into the pending/PAR/code/device records
  and must be re-presented exactly at redemption; duplicates are deduplicated
  and at most 32 raw values are accepted per request.
- JWT access tokens (the RFC 9068 `at+jwt` profile), opt-in twice: the
  deployment switch `jwt_access_tokens_enabled` and a per-client
  `access_token_format = jwt` set only by the operator with
  `client set-access-token-format --client-id <id> --format opaque|jwt`.
  Refresh tokens and the grant chain stay opaque and hashed. While the switch
  is on the AS advertises `jwks_uri` at `/jwks.json` and
  `access_token_signing_alg_values_supported`, serves an RFC 7517 key set with
  retained verify-only keys, and keeps a Redis `jwt:<jti-hash>` allowlist
  marker so AS-side revocation, introspection, and refresh observe a kill; a
  resource server that verifies locally cannot see that marker before `exp`
  (see [SECURITY.md](SECURITY.md)). Signing is `ES256` or `EdDSA` over raw
  32-byte keys with `kid` rotation.
- RFC 9728 `protected_resources` AS metadata, gated by
  `protected_resources_enabled` and `protected_resource_ids`, plus the
  resource-server contract in [RS-CONTRACT.md](RS-CONTRACT.md) and the
  onboarding runbook in
  [OPERATIONS.md](OPERATIONS.md#resource-server-onboarding-rfc-9728).
- `allow_localhost_redirect` opts the RFC 8252 loopback exception in for the
  host `localhost`; `127.0.0.1` and `[::1]` stay loopback regardless.
- The consent page now shows the validated redirect URI with its hostname
  visually distinct and renders an explicit warning when the redirect target
  is a loopback address.
- Container release publishing on GHCR. A `v*` git tag builds and pushes the
  signed multi-arch image under semver tags (`X.Y.Z`, `X.Y`, `X`, `latest`; a
  pre-release gets only `X.Y.Z`) and creates a GitHub Release. The image path is
  `ghcr.io/syavne/d-oauth-server`.
- Application-level envelope encryption for the PII directory: emails, client
  names, contacts, redirect URIs, JAR request URIs, JWKS URLs, software ids, and
  mTLS subject DNs/thumbprints are sealed with versioned AES-256-GCM under a new
  mandatory `pii_encryption_key`, and the looked-up or unique values carry a
  keyed-HMAC blind index. TOTP secrets move to a per-row envelope (blob version
  3) so a DEK can be re-wrapped without re-encrypting the secret. New
  `pii backfill`, `pii verify`, and `pii rotate` commands run the one-shot
  migration and PII key rotation, and `totp rewrap` re-wraps the TOTP DEKs. The
  expansion adds `_enc`/`_index` columns; the backfill blanks the plaintext
  columns but this release does **not** drop them (the contract drop is a later
  release).
- Documentation for the encryption model, the new keys, the
  expand/dual-write/scale-to-zero-backfill/cutover rollout, and the PII/TOTP
  rotation runbooks across `docs/DATABASE.md`, `docs/SECURITY.md`,
  `docs/CONFIGURATION.md`, and `docs/OPERATIONS.md`.
- `GET /logout` and `POST /logout` (a server-specific session endpoint, not
  an OAuth 2.1 or OIDC feature) end the browser session so a different user
  can sign in. `GET /logout` is read-only: it renders a confirm page (live
  session) or a neutral signed-out page (anonymous) and never destroys the
  session or writes cookies. Only `POST /logout`, carrying the session-bound
  CSRF `form_token`, destroys the session and expires the cookie, then renders
  a neutral page or redirects to
  the flow's registered `post_logout` URI. It accepts no query parameters: the
  redirect target is frozen in session meta when the authorization flow is bound
  and used only while the owning client is active and still registers that exact
  URI (exact-string match, with the RFC 8252 loopback exception). There is no
  `post_logout_redirect_uri` parameter, no `id_token_hint`, and no
  `end_session_endpoint` in metadata.
- The `redirect_uris` catalog gains a `kind` column (`authorize` | `post_logout`);
  existing rows backfill to `authorize`. `redirect-uri create|enable|disable|delete`
  and `client attach|detach-redirect-uri` accept `--kind`, and `config sync` file
  entries accept a `kind` field. A client may register at most one enabled
  `post_logout` URI.
- The server-rendered pages (login, consent, device, TOTP) now share an embedded
  same-origin stylesheet served at `GET /assets/app.css` (`src/ui/app.css`). It
  adds no JavaScript and needs no CSP change: the page policy's existing
  `style-src 'self'` covers it, so `script-src 'none'` still holds.
- TOTP enrollment now renders the `otpauth://` URI as a server-side inline SVG
  QR code beside the text secret and URI, so users can scan instead of
  hand-typing. The new `qrcode` dependency is pinned SVG-only (no `image`
  codecs); the text secret, URI, and one-time recovery codes are unchanged.
- A full-database-disclosure response procedure: `docs/SECURITY.md` gains the
  dump blast-radius table and the ordered rotation (token pepper, TOTP key,
  PII field-encryption key, client secrets, DCR registration tokens), and `RUNBOOK.md` gains the
  matching operator checklist with concrete commands.
- Cluster hardening in `deploy/k8s`: the token pepper and TOTP key mount as
  `0400` tmpfs files under `/run/secrets` (read through
  `D_OAUTH_TOKEN_PEPPER_FILE` / `D_OAUTH_TOTP_ENCRYPTION_KEY_FILE`, mirrored
  in `compose.yaml`), the image reference defaults to the mutable `:latest`
  tag (a digest pin is available but not the default; see
  `docs/DEPLOYMENT.md`), a NetworkPolicy
  default-denies pod egress except DNS plus Postgres/Redis scoped to their
  namespace (no internet-wide `0.0.0.0/0` peer; `scripts/check_manifests.py`
  rejects one), and `automountServiceAccountToken` is `false`. Remote JAR
  `request_uri` is documented as unsupported under the default-deny, with the
  Cilium FQDN opt-in path in `docs/DEPLOYMENT.md`.
- `user disable` now purges all subject-scoped Redis state for the subject (sessions and their
  meta, codes, devices with their sidecars and mappings, grants via cascade
  revoke, standalone tokens, and the lockout counter) before flipping
  `users.disabled`; records without a subject (PAR, pending, DPoP and
  `private_key_jwt` replay markers, rotation map, TOTP replay, rate-limit
  counters) are untouched. A Redis failure aborts before the flag changes, so the
  command fails closed.
- `POST /revoke` authenticates mTLS-registered clients (RFC 8705 §2) with the
  verified peer chain injected by the TLS accept loop, exactly as the token and
  introspection endpoints do; a missing or unregistered chain fails closed as
  `invalid_client`. Client certificates are expected to be short-lived, so
  expiry bounds exposure without a revocation list.
- The token-pepper key ring can retain a previous pepper, matching TOTP and
  PII: `token_pepper_previous_key` / `token_pepper_previous_key_file` with an
  explicit `token_pepper_previous_key_id` lets a rotated pepper keep verifying
  hashes issued under the old one, so rotation no longer invalidates live
  opaque tokens.
- Authorization-code grant with mandatory PKCE `S256`; `plain` and missing
  challenges are rejected. Implicit and resource-owner-password grants do not
  exist.
- Refresh-token grant with rotation, tombstones, and reuse detection. Rotation
  is idempotent under a deterministic `rotation_request_id`, so a retried
  request returns the same tokens instead of double-rotating.
- `client_credentials`, device-code (RFC 8628, with the user-facing `/device`
  page), and policy-gated token-exchange (RFC 8693) grants.
- Opaque access and refresh tokens: 256 bits of CSPRNG output, base64url
  encoded, stored only as a keyed HMAC-SHA256 hash under a versioned pepper.
  No raw token ever reaches Postgres, Redis, a log, or an error body.
- Dynamic client registration (RFC 7591) and management (RFC 7592), protected
  by a one-time initial-access token; open registration is off by default.
  Registration access tokens are hashed in Postgres so client management
  survives a Redis loss.
- Sender-constrained tokens: DPoP (RFC 9449) and mTLS (RFC 8705), plus PAR
  (RFC 9126) and JAR (RFC 9101). `private_key_jwt` is client authentication
  only and is never treated as a sender constraint.
- Introspection (RFC 7662) and revocation (RFC 7009), including grant-chain
  cascade revocation.
- RFC 8414 authorization-server metadata with `scopes_supported` served from
  the enabled `scopes` table. The document carries no `jwks_uri`: the server
  signs no artifact of its own.
- Resource-owner login with Argon2id, TOTP (RFC 6238, plus recovery codes and
  a used-code replay cache), server-side Redis sessions, and server-rendered
  login/consent pages with CSP and CSRF protection.
- Runtime-managed scope catalog and redirect-URI catalog. Scope reduction is
  enforced as `requested ∩ client-registered ∩ user-entitled ∩ enabled`.
- Operator CLI for every administrative action: `migrate`, `serve`, `user`,
  `scope`, `redirect-uri`, `client`, `config sync`, `config check`,
  `admin bootstrap`, `initial-access-token issue`, `keygen`, and `healthcheck`.
  There is no HTTP admin API and no default credential.
- Admin bootstrap that creates exactly one admin under an advisory lock in a
  single transaction, with a forced password change and TOTP enrollment before
  the account gains authority.
- Fail-closed dependency handling: a Postgres or Redis outage returns
  `503 temporarily_unavailable` with `Retry-After` on security paths, never a
  fail-open success and never a `500` or panic.
- A minimal multi-arch container image (static musl, non-root UID 65532, no
  shell) and a `healthcheck` subcommand that probes the plaintext health
  listener without a shell or curl.
- Redis topologies from day one: single node, Sentinel (with hand-built master
  re-resolution), and Cluster (with native slot refresh). Multi-key atomic
  operations stay on one hash slot through the `{state}` hash tag.

### Changed

- OAuth 2.1 `-18` conformance closure (`TODO-01`, `TODO-02`, `TODO-12`,
  `TODO-13`, `TODO-17`):
  - `private_key_jwt` assertions require the issuer as their sole `aud` value
    (RFC 10070 §4; the token endpoint, empty/multi-element arrays, and
    non-string values are rejected) and accept `typ` `JWT` or
    `client-authentication+jwt` (case-insensitive ASCII) or an absent `typ`
    (RFC 10070 §3.2). Rollout asymmetry (RFC 10070 §6): clients still sending
    the token endpoint as `aud` fail after server upgrade, so update clients
    before upgrading the server.
  - Registered redirect URIs may carry a static query, matched byte-for-byte
    and retained on success, error, and consent-denial redirects; the RFC 8252
    loopback arm ignores only the port and requires query equality. One shared
    validator rejects userinfo, fragments, and raw or percent-encoded
    authorization-response parameter names (`code`, `state`, `iss`, `error`,
    `error_description`, `error_uri`) in registered queries across CLI upsert,
    `config sync`, DCR, CIMD, and the matcher; DCR loopback policies accept a
    static query.
  - `state` is capped at 1024 bytes and `code` at 256 bytes (documented
    implementation limits consistent with `-18` §1.7.1). Oversized `state` is a
    direct 400 `invalid_request` page at `/authorize` (no `Location`, no echo)
    and `invalid_request` at `/par`; oversized `code` is `invalid_request` at
    `/token` after client authentication and sender-proof verification, before
    resource validation, keyed hashing, or consume.
  - `grant_types_supported` is built from configuration and omits the
    token-exchange URN while `allow_token_exchange` is false (default).
  - Conformance record: `C-11`, `C-16`, `C-17`, `C-23`, and `C-30` are
    `enforced`, the five backlog items are removed, and the guides and source
    comments describe the new behavior.

- Conformance record updated to OAuth 2.1 `draft-ietf-oauth-v2-1-18`
  (2026-12-11) and the 2026-07-28 MCP re-check: the baseline is pinned to
  `-18`, draft citations in guides and source comments are aligned, and the
  `-18` deltas already met by the server are recorded as `C-36` (`token68`
  access tokens), `C-37` (HTTPS-only protocol URLs except loopback redirects),
  and `C-38` (explicit refresh-token issuance decision). `C-25` now names the
  authorization-endpoint `invalid_client` code, `TODO-17` tracks the remaining
  `state`/`code` value-size gap (`C-30`), and two MCP deviations are recorded:
  `M-11` (private-use native redirect schemes beyond MCP's localhost/HTTPS
  limit) and `M-12` (exact-match resource catalog rejects uppercase scheme/host
  where MCP has a robustness SHOULD). MCP 2026-07-28 deprecates dynamic client
  registration; the MCP runbook marks DCR as a gated fallback behind CIMD and
  records the client preference order.

- The Rust toolchain is pinned to an exact version (`1.100.0`) instead of
  `stable`, and the pin now carries `llvm-tools-preview` so the coverage job's
  instrumented build resolves inside the pinned toolchain. A `stable` release
  changes which lines the compiler attributes coverage to: 1.100.0 moved
  `src/middleware/audit.rs` from 105 to 143 instrumented lines and missed two
  module floors with no source change. The floors in
  `scripts/coverage_floors.json` are re-derived from the 1.100.0 baseline
  (floor = truncate(baseline) - 1.0); the security aggregate floor moves to
  90.0, and the `db`, `config`, `keys`, `error`, and `routes` floors rise.

- The `issuer` must be a bare `https` origin: a path, query, or fragment is
  rejected at load with `IssuerHasPath`. When `cors_allowed_origins` is
  non-empty, `ttl.refresh_secs` must not exceed `ttl.session_secs`
  (`RefreshExceedsSession`), bounding browser-client refresh tokens to the
  server-side session. A CIMD `client_id` URL must have a non-root path and
  no userinfo, query, fragment, or dot segments before any fetch.
- Public clients are Bearer by default. DPoP is mandatory only when the client
  carries `dpop_bound_access_tokens: true`; a DPoP-bound public client still
  presents a fresh proof at every gate. Operators that require DPoP for public
  clients must register them with the flag, because unbound public clients
  become bearer-capable on upgrade.
- Access tokens remain opaque unless an operator opts a client into
  `access_token_format = jwt`; dynamic registration always stores `opaque`, and
  a `jwt` client fails closed with `503` while `jwt_access_tokens_enabled` is
  off instead of falling back to opaque.
- Unit and integration tests now use the shared Postgres and Redis from
  `compose.test.yaml` instead of starting a container per test. Only the
  lifecycle, topology, durability, and dedicated-node suites keep
  `testcontainers`. The `fuzz/` workspace stays outside the root gates and is
  built by CI; build it locally when a change reshapes a type or function a
  fuzz target constructs.
- The key ring now holds three independent chains (token pepper, TOTP
  encryption key, and PII field-encryption key), each with an optional retained
  previous key. `pii_dual_write` (default `false`, encrypt-only) turns on
  dual-write for the rolling-upgrade window; readiness fails closed while the
  switch is off and any blanked plaintext PII column still holds a value.
- TOTP secrets now use a per-row envelope (blob version 3): a random DEK
  wrapped by AES-256-GCM under HKDF-SHA256 (info `totp-kek-v1`), so
  `totp rewrap` re-wraps the DEK without re-encrypting the secret. Versions 1
  (bare `SHA256(totp_key)`) and 2 (HKDF info `totp-gcm-v2`) keep decrypting
  through a legacy fallback, so no re-enrollment is needed.

- `GET /.well-known/oauth-authorization-server` now carries an explicit
  `Cache-Control: public, max-age=3600` instead of relying on browser
  heuristic freshness, so metadata caching is intentional and tunable. The
  plaintext health listener (which does not mount the public router's
  security-header layer) now sets `Cache-Control: no-store` and
  `X-Content-Type-Options: nosniff` on its own probe responses, with a
  regression test pinning both.
- Forwarded client-cert and IP headers are never trusted; the dead
  proxy-header fallback is removed.
- The login lockout now also covers TOTP enrollment confirmation, and the rate
  limiter classifies requests by their full path.
- Key ids are `String`-backed and preserved verbatim end to end: a `vN` id
  mixes the 4-byte big-endian generation into the token HMAC message
  (byte-identical to the pre-change scheme) and any other id mixes its UTF-8
  bytes, stored as `<kid>.<digest>`, so non-`vN` labels hash distinctly and
  every `trim/parse::<u32>` collapse site is gone. Back-compat is scoped to
  `vN` ids: hashes issued under an old `vN` id keep verifying through the
  retained-key chain (newest-first, capped at 8 generations), so rotation
  needs no re-issuance.

### Security

- CIMD discovery failures are classified per CIMD `-03` §6.1: transient fetch
  failures (network/TLS/timeout, DNS, 5xx/408/429) return `503
  temporarily_unavailable` without discarding cached metadata or refresh
  tokens; terminal fetch/validation failures return `invalid_client` and never
  redirect from `/authorize`. A terminal `client_id` mismatch purges the URL's
  outstanding grant families and standalone refresh tokens fail-closed via
  `purge_client_grants`. The Client Identifier URL shape is validated before
  fetch, and informative URI members (`client_uri`, `logo_uri`, `policy_uri`,
  `tos_uri`) are deliberately neither fetched nor displayed.
- `cookie` moved to 0.18.3, clearing RUSTSEC-2026-0594 (a `Key` nonce-reuse
  hazard after `fork`, reached through `axum-extra`'s cookie feature) from
  `cargo audit` and `cargo deny`.
- `curve25519-dalek` moved to 5.1.0, clearing RUSTSEC-2026-0620 (an AVX-512
  scalar-multiplication arithmetic bug) from the `ed25519-dalek` path.
- The JOSE crypto stack moved to jsonwebtoken 12, p256 0.14, and
  ed25519-dalek 3, which carry the fixed RustCrypto chain (rsa 0.10,
  crypto-bigint >=0.7.6). The RUSTSEC-2023-0071 (rsa Marvin timing) and
  RUSTSEC-2026-0387 (crypto-bigint timing) ignores in `deny.toml` and
  `.cargo/audit.toml` were dropped; both advisories are now patched in the
  resolved graph, including the ES256 signing path.
- Disabling or deleting a `resource_servers` row is a kill switch for that
  audience. Refresh and device mints re-validate the stored audience against the
  current enabled catalog, so a disabled/deleted member (or the indicator flag
  turned off) fails `invalid_target` instead of minting: a refresh token stays
  live for a retry, a device code is already consumed by the poll, and an
  authorization code is validated before redemption so it survives a bad
  `resource`. Re-enabling the identifier lets the client re-authorize or retry
  the live refresh token.
- `/token`, `/introspect`, and `/device_authorization` authenticate the client
  before validating `resource` values, so an unauthenticated caller observes
  `invalid_client` rather than a catalog error.
- Resource identifiers are stricter than RFC 8707 §2: an absolute `https` URI
  with a host and no userinfo, query, or fragment, exact-match against the
  enabled catalog; values containing an ASCII control character are
  `invalid_target` before any catalog lookup.
- A PII or TOTP ciphertext that fails to open (tamper, truncation, or a missing
  key id) is fail-closed: the request returns `503 temporarily_unavailable` and
  emits a `pii.decrypt_failure` audit event carrying only the request id, never
  a value. Full-blob substitution by an attacker with database write access
  remains out of the threat model and is documented in `docs/SECURITY.md`.
- Introspection and refresh re-check `users.disabled`, and refresh re-checks
  the subject's current entitlements; a disabled subject introspects inactive
  and refresh rejects with `invalid_grant` before any token is minted.
- Master keys (the token pepper, TOTP key, PII key, and any retained previous
  key) shorter than 32 bytes are rejected at load with `WeakKeyMaterial`.
- `private_key_jwt` assertion lifetime is capped and its `jti` replay marker
  now tracks the remaining validity; `PS256` is added to the assertion
  algorithm allowlist.
- DCR `open` redirect policy now accepts only `https` or RFC 8252 loopback
  URIs, and the SSRF guard pins the fetch to the addresses it pre-validated.
- Secret-holding token types keep a locked `Debug`: the pepper,
  `TokenService`, and minted pairs print ids/lengths plus a `[REDACTED]`
  marker, never raw pepper bytes or token strings, and the located-token
  wrappers stay transitive through identifier-only records. Positive
  `[REDACTED]` assertions pin the markers.
- Regression tests pin the hardening headers (`no-store`, `nosniff`) on
  every short-circuit path: limiter 429/503, CORS preflights, body-limit
  413, and resilience 503.
- The TOTP replay fingerprint is an HMAC under the token pepper instead of
  unkeyed SHA-256, so a Redis dump no longer exposes the 6-digit code space.
- JAR request objects are verified against an explicit asymmetric allowlist
  (`RS256`/`PS256`/`ES256`/`EdDSA`, kept in sync with the `private_key_jwt`
  assertion allowlist); anything else is rejected before key selection.
- Token lookup validates the 43-char base64url shape before HMAC and Redis
  work, so junk tokens are rejected fast. This is a cost guard only:
  well-formed lookups still retry retained peppers newest-first.
- `POST /logout` verifies the session-bound CSRF `form_token` and rejects a
  missing or forged token with `invalid_request` leaving the session intact,
  so a cross-site POST cannot sign the user out; `GET /logout` is read-only
  (confirm page, no `Set-Cookie`) and the clearing cookie mirrors every
  attribute of the session cookie.
- `#![forbid(unsafe_code)]` across the crate; `unwrap`, `expect`, and `panic`
  are denied by lint in request paths.
- Opaque hash-at-rest token storage with a versioned key ring for the token
  pepper and the TOTP encryption key.
- Rate limiting per IP and per client, with counters in a keyspace separated
  from token state so counters can never evict tokens.
- Security headers: CSP with `frame-ancestors 'none'`, `X-Content-Type-Options`,
  `Referrer-Policy`, and HSTS on the TLS listener.
- No wildcard CORS. Browser public clients require an explicit origin
  allowlist.

### Fixed

- A fresh-fetch CIMD validation failure is cached with its error class
  (`redirect` or `metadata`), so a retry within the 2-second window replays the
  original `invalid_redirect_uri` or `invalid_client_metadata` instead of a
  generic failure; an unknown or legacy marker fails closed as the metadata
  class.
- Authorization-code redemption validates the presented audience before
  consuming the code, so a bad or disabled `resource` fails `invalid_target`
  without burning a live code; refresh and device mints also re-check the stored
  audience against the current catalog before minting.
- CIMD resolution blocks the document fetch for an existing inactive
  `https://` client row, so deactivation cannot be bypassed, and an inline
  `jwks` on a `none` document is ignored.
- CIMD caches the parsed document instead of the raw body, caches origin-level
  fetch failures negatively for 30 seconds, short-caches fresh-fetch validation
  failures, and elects one fetcher per URL; a Redis read or lock failure stays a
  fail-closed `503`.
- Introspection reports `token_type` (`DPoP` for a `cnf.jkt` token, `Bearer` for
  unbound or mTLS-only tokens, omitted for refresh) and filters with the
  validated audience set.
- A JWT access token always carries a non-empty audience; an unbound `jwt`
  client fails `invalid_target` rather than minting `aud: []`.
- `GET /.well-known/oauth-authorization-server` reads the enabled scope catalog
  from Postgres on every request. A scope added, enabled, or disabled via the
  CLI now appears in `scopes_supported` immediately on every replica, instead of
  only after a restart; the previous in-process cache was never invalidated by
  the out-of-process CLI mutation.
- Responses on the OAuth surface are now `Cache-Control: no-store`
  (+ `Pragma: no-cache`) except `/.well-known/…` metadata, so authorization and
  consent pages, token bodies, request handles, and errors are never cached by
  a browser, the back/forward cache, or an intermediary. Token-endpoint error
  responses now carry `no-store`, closing a documented gap against
  draft-ietf-oauth-v2-1-18 §3.2.3.
- `GET /login?request_id=…` rebinds an already-authenticated session to the
  fresh authorization request instead of redirecting on the session's stale
  pending binding.
- Permanent Redis infrastructure failures (`OOM`, `READONLY`, `CROSSSLOT`,
  auth, and connection-type errors) fail closed as `503
  temporarily_unavailable` instead of `500`, while programming-error classes
  stay masked as `server_error` so 500-alerts still fire on real bugs.
- Dead audit-misleading code is removed: the `client_assertion` JOSE stub
  (the real logic lives in `protocol::client_auth::assertion`) and the
  caller-less `store::grants::add_token` helper.
- Auditor-facing comments corrected: the `jose` module TODO no longer lists
  the deleted stub, the token shape-gate comment no longer claims to mask
  generation probing, and the two algorithm allowlists carry keep-in-sync
  pointers.
- Device `decide` runs a single conditional-`HSET` Lua script instead of
  `EXISTS`-then-`HSET`, so a concurrent consume cannot leave a zombie record;
  the device poll marker is a Lua compare-and-set admitting exactly one poller
  (the rest get `slow_down`).
- PAR/code consume binds the ownership check into the consume Lua
  (`consume_bound` over `client_id`, plus `redirect_uri`/PKCE challenge for
  codes): a foreign-client or wrong-verifier presentation leaves the single-use
  record intact instead of burning the victim's value.
- The token endpoint accepts a missing or empty `redirect_uri` on
  `grant_type=authorization_code` and skips the binding check
  (draft-ietf-oauth-v2-1-18 §4.1.3, §10.2); a supplied value must still match
  exactly or redemption fails `invalid_grant`.
- A private-use redirect-URI scheme must contain reverse-DNS dot notation
  (draft-ietf-oauth-v2-1-18 §2.3.1): `com.example.app:/` is accepted and
  `myapp:/` is rejected with `invalid_redirect_uri` on DCR and `invalid input`
  on the CLI; `https` and the RFC 8252 loopback exception are unchanged.
- Refresh rotation splits the scope (draft-ietf-oauth-v2-1-18 §4.3.1 +
  §4.3.3): the replacement refresh token retains the presented scope re-checked
  against the current `enabled` catalog, client registration, and user
  entitlements (revoked entries drop silently), while an explicit narrower
  `scope` narrows only the access token and the response `scope`.
- Grant cascade `revoke` drains in a bounded loop until the member set reads
  empty, and the rotation script carries a grant-record fence (`NOGRANT`
  before any write), so a token minted mid-cascade is deleted by a later pass
  or refused outright.
- A durability-barrier failure after the originating write returns the minted
  pair (`RotatedUnbarriered` on rotation) or deletes the won DPoP marker so the
  originating `jti` can re-claim, instead of locking the client out; other
  callers stay fail-closed (a `Replay` hit discards its orphan pre-mint and
  rejects with `invalid_grant`).

[Unreleased]: https://github.com/Syavne/d-OAuth-Server/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Syavne/d-OAuth-Server/releases/tag/v0.1.1
[0.1.0]: https://github.com/Syavne/d-OAuth-Server/releases/tag/v0.1.0
