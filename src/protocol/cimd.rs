//! Client ID Metadata Documents (CIMD) — fetch, validate, and cache.
//!
//! A registration-free client identifies itself with an `https://` URL as its
//! `client_id`; the authorization server fetches that URL and validates the
//! returned JSON document before treating it as client metadata. This module
//! owns the fetch and the strict validation rules; the request-path wiring
//! (authorize/token/client auth) lives in the callers.
//!
//! Strict rules (CIMD `-03` §3/§4.1/§5/§6):
//!
//! - The Client Identifier URL has the §3 shape: absolute `https`, a non-root
//!   path, no userinfo, no query, no fragment, no single-dot or double-dot
//!   path segments.
//! - The document URL is fetched through the single guarded fetcher
//!   [`ssrf::fetch_guarded_response_with`] with `Accept: application/json`:
//!   `https` only, no redirects, special-use/private/loopback targets rejected,
//!   the configured timeout, and the configured byte cap.
//! - The response MUST be a JSON object whose `client_id` is byte-for-byte the
//!   fetched URL. A terminal `client_id` mismatch purges the URL's outstanding
//!   grants/refresh tokens before returning the error.
//! - `token_endpoint_auth_methods_supported` is the primary authentication
//!   declaration (intersected with `{none, private_key_jwt}`); the singular
//!   `token_endpoint_auth_method` is accepted for backwards compatibility when
//!   the plural member is absent, and must be a member of the plural when both
//!   are present. Neither means `none` (never RFC 7591's
//!   `client_secret_basic`). Every shared-secret method is rejected.
//! - `private_key_jwt` requires exactly one of `jwks` (inline) and a guarded
//!   `jwks_uri`; the remote set is fetched through the SSRF guard and cached
//!   under `{state}` for five minutes by the shared client-JWKS resolver used
//!   by both assertion authentication and JAR verification.
//! - `redirect_uris` MUST be a non-empty array. Every URI must be `https`, or
//!   plaintext `http` to an RFC 8252 §7.3 loopback host (`127.0.0.1`, `[::1]`,
//!   and `localhost` only while `allow_localhost` is set). The checks delegate
//!   to [`redirect_repo::match_redirect_uri`] so CIMD and registered clients
//!   share exactly one loopback rule. Wildcards are never accepted.
//! - `grant_types` and `response_types` are intersected with what the server
//!   supports (`{authorization_code, refresh_token}` and `{code}`); an empty
//!   intersection is terminal. `scope` MUST be a subset of the enabled catalog.
//!
//! Cache: a validated document is cached under `{state}` as
//! `cimd:<sha256(url)>`. The key is the byte-for-byte Client Identifier URL
//! only — no header, cookie, or requesting-user component (§4.5). The cache
//! stores the raw document; it is revalidated on every read so a scope
//! disabled during the TTL takes effect immediately. The TTL honors
//! `Cache-Control` (`s-maxage`/`max-age`, `no-store`, `private`, `no-cache`)
//! clamped to `[cimd_cache_min_secs, cimd_cache_max_secs]`; a response with no
//! freshness directive uses the configured maximum. Positive cache entries are
//! checked before the negative cache and invalid marker, so a transient fetch
//! failure never discards or masks a still-valid cached document, and neither
//! marker can evict a positive entry.
//!
//! This module never writes an `/register` row and never consumes an initial
//! access token; it only resolves metadata.

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_principal;

use std::{
  collections::HashSet,
  future::Future,
  pin::Pin,
  sync::{Arc, LazyLock},
  time::Duration,
};

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::{
  db::{client_repo, scope_repo},
  error::AppError,
  keys::KeyRing,
  protocol::{
    purge,
    redirect_repo::{self, RedirectDecision},
    ssrf,
  },
  state::RedisConn,
  store::{Store, StoreError, sha256_hex},
};

/// How long a transient fetch failure stays negatively cached (seconds).
const NEG_CACHE_TTL_SECS: u64 = 30;

/// How long a fresh-fetch validation failure stays short-cached (seconds).
/// This is a single-flight completion marker: it stops every waiter from
/// re-fetching a deterministically invalid document, while a corrected
/// document is seen within this short window.
const INVALID_CACHE_TTL_SECS: u64 = 2;

/// Extra lifetime on the single-flight lock beyond the fetch budget: the
/// elected fetcher finishes its bounded fetch and cache write inside this.
const LOCK_TTL_MARGIN: Duration = Duration::from_secs(1);

/// Extra wait beyond the fetch budget before a waiter tries to acquire the
/// lock itself: longer than [`LOCK_TTL_MARGIN`] so an abandoned lock expires.
const LOCK_WAIT_MARGIN: Duration = Duration::from_millis(1_500);

/// Waiter poll interval for the positive and negative cache.
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Grant types a CIMD client may declare (CIMD §4.1/§6; no device or
/// client-credentials grants in a registration-free document).
const ALLOWED_GRANTS: [&str; 2] = ["authorization_code", "refresh_token"];

/// Response types the server supports; the document's list is intersected
/// with this set (CIMD §6).
const ALLOWED_RESPONSE_TYPES: [&str; 1] = ["code"];

/// A CIMD document as returned by the `client_id` URL.
///
/// Unknown members are ignored, so a document may carry additional metadata
/// (logos, contacts, policy URIs) without failing validation. Only the members
/// the server acts on are modeled here.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CimdDocument {
  /// The client identifier; MUST equal the fetched URL.
  pub client_id: String,
  /// Registered redirect URIs.
  pub redirect_uris: Vec<String>,
  /// Singular token-endpoint authentication method (backwards compatibility).
  #[serde(default)]
  pub token_endpoint_auth_method: Option<String>,
  /// Plural supported token-endpoint authentication methods (primary).
  #[serde(default)]
  pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
  /// Requested grant types (default `["authorization_code"]`).
  #[serde(default)]
  pub grant_types: Option<Vec<String>>,
  /// Requested response types (default `["code"]`).
  #[serde(default)]
  pub response_types: Option<Vec<String>>,
  /// Space-delimited scope bound for the client.
  #[serde(default)]
  pub scope: Option<String>,
  /// Inline JWKS (one of `jwks`/`jwks_uri` for `private_key_jwt`).
  #[serde(default)]
  pub jwks: Option<serde_json::Value>,
  /// Remote JWKS URI (mutually exclusive with `jwks`).
  #[serde(default)]
  pub jwks_uri: Option<String>,
  /// Human-readable client name.
  #[serde(default)]
  pub client_name: Option<String>,
  /// Whether the client opts into DPoP-bound access tokens.
  #[serde(default)]
  pub dpop_bound_access_tokens: Option<bool>,
  /// Effective cache lifetime computed from the response's `Cache-Control`
  /// clamped to the configured bounds. Never serialized into the cache.
  #[serde(skip)]
  pub cache_ttl_secs: Option<u64>,
}

/// Client authentication method accepted from a CIMD document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdAuthMethod {
  /// Public client (the registration-free default).
  None,
  /// `private_key_jwt` with an inline `jwks` or a guarded `jwks_uri`.
  PrivateKeyJwt,
}

impl CimdAuthMethod {
  /// The wire value stored in the synthetic client's
  /// `token_endpoint_auth_method`.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::None => "none",
      Self::PrivateKeyJwt => "private_key_jwt",
    }
  }
}

/// The validated subset of a CIMD document, ready for request handling.
#[derive(Debug, Clone)]
pub struct ValidatedCimd {
  /// The client identifier (equals the fetched URL).
  pub client_id: String,
  /// Redirect URIs declared by the document.
  pub redirect_uris: Vec<String>,
  /// Accepted client authentication method.
  pub token_endpoint_auth_method: CimdAuthMethod,
  /// Deduplicated grant types.
  pub grant_types: Vec<String>,
  /// Space-joined scope, already checked against the enabled catalog.
  pub scope: String,
  /// Inline JWKS for `private_key_jwt`, if any.
  pub jwks: Option<serde_json::Value>,
  /// Remote JWKS URI for `private_key_jwt`, if any.
  pub jwks_uri: Option<String>,
  /// Human-readable client name.
  pub client_name: Option<String>,
  /// Whether the client opts into DPoP-bound access tokens.
  pub dpop_bound_access_tokens: bool,
}

impl ValidatedCimd {
  /// Materialize the registration-free principal as a synthetic
  /// [`client_repo::Client`] so every existing code path works unchanged.
  ///
  /// Field mapping: `client_id` is the document URL; the auth method, grant
  /// allowlist, scope bound, DPoP flag, and `jwks`/`jwks_uri` come from the
  /// validated document; secrets, mTLS pins, pre-registered `request_uris`,
  /// contacts, and PII are empty; `access_token_format` is
  /// always `opaque` (a document can never opt into JWT); the row is active
  /// with fresh timestamps and a random surrogate id. No row is written: the
  /// value is in-memory only, and the next resolution revalidates the cached
  /// document, so a scope or catalog change takes effect immediately.
  #[must_use]
  pub fn to_client(&self) -> client_repo::Client {
    let now = time::OffsetDateTime::now_utc();
    client_repo::Client {
      id: uuid::Uuid::new_v4(),
      client_id: self.client_id.clone(),
      client_secret_expires_at: None,
      client_id_issued_at: now,
      client_name: self
        .client_name
        .clone()
        .unwrap_or_else(|| self.client_id.clone()),
      grant_types: self.grant_types.clone(),
      response_types: vec!["code".to_owned()],
      scope: self.scope.clone(),
      token_endpoint_auth_method: self.token_endpoint_auth_method.as_str().to_owned(),
      jwks: self.jwks.clone(),
      jwks_uri: self.jwks_uri.clone(),
      tls_client_auth_subject_dn: None,
      tls_client_auth_cert_thumbprint: None,
      request_uris: None,
      contacts: None,
      software_id: None,
      dpop_bound_access_tokens: self.dpop_bound_access_tokens,
      access_token_format: "opaque".to_owned(),
      active: true,
      created_at: now,
      updated_at: now,
    }
  }
}

/// Per-fetch limits from the validated configuration.
#[derive(Debug, Clone, Copy)]
pub struct CimdLimits {
  /// Maximum accepted document size in bytes (`cimd_max_bytes`).
  pub max_bytes: usize,
  /// Total fetch budget (`cimd_fetch_timeout`).
  pub timeout: Duration,
  /// Minimum effective cache lifetime in seconds (`cimd_cache_min_secs`).
  pub cache_min_secs: u64,
  /// Maximum effective cache lifetime in seconds (`cimd_cache_max_secs`).
  pub cache_max_secs: u64,
}

/// An injectable CIMD document fetch: `fetch_document` in production, a
/// counting or failing stub in tests. The higher-ranked bound lets one value
/// serve any borrow of the URL.
pub type CimdFetchFuture<'a> =
  Pin<Box<dyn Future<Output = Result<CimdDocument, CimdError>> + Send + 'a>>;
/// Shared fetcher handle threaded through [`AppState`](crate::state::AppState)
/// and the CIMD carrier structs down to [`resolve`].
pub type CimdFetcher =
  Arc<dyn for<'a> Fn(&'a str, CimdLimits) -> CimdFetchFuture<'a> + Send + Sync>;

/// Box one fetch so the higher-ranked [`CimdFetcher`] closure compiles: the
/// named helper pins the elided borrow lifetime instead of asking inference
/// to thread it through the closure.
fn boxed<'a>(
  f: impl Future<Output = Result<CimdDocument, CimdError>> + Send + 'a,
) -> CimdFetchFuture<'a> {
  Box::pin(f)
}

/// The production fetcher: exactly one guarded [`fetch_document`] per fetch,
/// with the same limits and error mapping (CIMD draft §4.1/§5, §8.6/§8.7).
#[must_use]
pub fn ssrf_fetcher() -> CimdFetcher {
  Arc::new(|url, limits| boxed(fetch_document(url, limits)))
}

/// Validation inputs resolved by the caller (keeps this module pure).
pub struct CimdValidation<'a> {
  /// Every enabled scope name (`scope_repo::list_enabled`).
  pub enabled_scopes: &'a HashSet<String>,
  /// Config `allow_localhost_redirect`: whether the host `localhost` joins
  /// the RFC 8252 §7.3 loopback exception.
  pub allow_localhost: bool,
}

/// Fail-closed CIMD failures.
///
/// Terminal failures map to `invalid_client` via [`From<CimdError>`]; a
/// transient fetch failure maps to `503 temporarily_unavailable` with
/// `Retry-After` so the caller can retry without losing a cached document.
#[derive(Debug, thiserror::Error)]
pub enum CimdError {
  /// The Client Identifier URL did not have the required shape (https,
  /// non-root path, no userinfo/query/fragment/dot segments).
  #[error("invalid client identifier URL")]
  InvalidClientIdUrl,
  /// Transient fetch failure (network, timeout, DNS, 5xx/408/429).
  #[error("client metadata document fetch failed")]
  Fetch,
  /// Terminal fetch failure (policy block, redirect, 4xx, or size cap).
  #[error("client metadata document fetch was rejected")]
  FetchRejected,
  /// The fetched body was not JSON or not the expected document shape.
  #[error("client metadata document is not valid JSON")]
  InvalidJson,
  /// The document `client_id` does not equal the fetched URL.
  #[error("client metadata document client_id does not match its URL")]
  ClientIdMismatch,
  /// No supported token-endpoint authentication method remained.
  #[error("unsupported token_endpoint_auth_method")]
  UnsupportedAuthMethod,
  /// `private_key_jwt` was declared without `jwks` or `jwks_uri`.
  #[error("private_key_jwt requires jwks or jwks_uri")]
  JwksRequired,
  /// `private_key_jwt` declared both `jwks` and `jwks_uri`.
  #[error("jwks and jwks_uri must not both be present")]
  JwksBothPresent,
  /// The `jwks_uri` value was not a valid guarded-fetch URL.
  #[error("invalid jwks_uri")]
  InvalidJwksUri,
  /// A redirect URI was missing, wildcarded, non-https, or non-loopback
  /// plaintext `http`.
  #[error("invalid redirect_uris")]
  InvalidRedirectUri,
  /// No supported grant type remained in the intersection.
  #[error("unsupported grant_type")]
  UnsupportedGrantType,
  /// No supported response type remained in the intersection.
  #[error("unsupported response_type")]
  UnsupportedResponseType,
  /// A scope token is not in the enabled catalog.
  #[error("scope is not a subset of the enabled catalog")]
  UnknownScope,
  /// The cache or scope catalog could not be read (fail closed, `503`).
  #[error("client metadata backend failure")]
  Backend(#[source] AppError),
  /// The registered-row lookup failed. Pass-through: the inner error is
  /// returned unchanged so typed row failures (e.g. a corrupt sealed PII
  /// field surfacing as `PiiDecrypt`) are never flattened into a `503`.
  /// A database outage still surfaces as `temporarily_unavailable` through
  /// the existing `From<sqlx::Error> for AppError`.
  #[error("client row lookup failed")]
  Lookup(#[source] AppError),
}

impl From<CimdError> for AppError {
  /// Map a CIMD failure to a client-safe OAuth error. A transient fetch
  /// failure is a retryable `503 temporarily_unavailable`; every terminal
  /// failure is `invalid_client`; a dependency failure is fail-closed `503`.
  /// No document contents or fetch internals are included.
  fn from(error: CimdError) -> Self {
    match error {
      CimdError::Fetch | CimdError::Backend(_) => Self::temporarily_unavailable(),
      CimdError::Lookup(inner) => inner,
      CimdError::InvalidClientIdUrl
      | CimdError::FetchRejected
      | CimdError::InvalidJson
      | CimdError::ClientIdMismatch
      | CimdError::UnsupportedAuthMethod
      | CimdError::JwksRequired
      | CimdError::JwksBothPresent
      | CimdError::InvalidJwksUri
      | CimdError::InvalidRedirectUri
      | CimdError::UnsupportedGrantType
      | CimdError::UnsupportedResponseType
      | CimdError::UnknownScope => Self::invalid_client_non_basic(),
    }
  }
}

/// The class of a short-cached fresh-fetch terminal failure. It is stored as
/// a tiny marker in `cimd:invalid:<sha256>` so a retry replays the same
/// `invalid_client` error class (the internal `Redirect`/`Metadata` tag keeps
/// the marker compatible across releases).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvalidClass {
  /// [`CimdError::InvalidRedirectUri`].
  Redirect,
  /// Every other validation failure, replayed as [`CimdError::InvalidJson`].
  Metadata,
}

impl InvalidClass {
  /// The stored marker value.
  const fn marker(self) -> &'static str {
    match self {
      Self::Redirect => "redirect",
      Self::Metadata => "metadata",
    }
  }

  /// Classify a validation failure.
  const fn of(error: &CimdError) -> Self {
    match error {
      CimdError::InvalidRedirectUri => Self::Redirect,
      _ => Self::Metadata,
    }
  }

  /// Replay a stored marker. An unknown marker (a legacy `"1"` or a corrupt
  /// entry) fails closed as the generic metadata class.
  const fn from_marker(raw: &str) -> Self {
    match raw.as_bytes() {
      b"redirect" => Self::Redirect,
      _ => Self::Metadata,
    }
  }

  /// The client-visible error replayed for this class.
  const fn to_error(self) -> CimdError {
    match self {
      Self::Redirect => CimdError::InvalidRedirectUri,
      Self::Metadata => CimdError::InvalidJson,
    }
  }
}

/// The cache key for a validated document: `{state}`-prefixed
/// `cimd:<sha256(url)>`.
///
/// `token_prefix` is the configured token keyspace prefix (which carries the
/// `{state}` hash tag); the key therefore never lands in the `{rl}` keyspace.
#[must_use]
pub fn cache_key(token_prefix: &str, client_id_url: &str) -> String {
  format!(
    "{token_prefix}cimd:{}",
    sha256_hex(client_id_url.as_bytes())
  )
}

/// The negative cache key for origin-level fetch failures: `{state}`-prefixed
/// `cimd:neg:<sha256(url)>`, same prefix/hash conventions as [`cache_key`].
/// The raw URL is never stored.
#[must_use]
pub fn negative_cache_key(token_prefix: &str, client_id_url: &str) -> String {
  format!(
    "{token_prefix}cimd:neg:{}",
    sha256_hex(client_id_url.as_bytes())
  )
}

/// The short cache key for a fresh-fetch validation failure:
/// `{state}`-prefixed `cimd:invalid:<sha256(url)>`.
#[must_use]
pub fn invalid_cache_key(token_prefix: &str, client_id_url: &str) -> String {
  format!(
    "{token_prefix}cimd:invalid:{}",
    sha256_hex(client_id_url.as_bytes())
  )
}

/// Per-request CIMD resolution settings for a client-auth consumer.
///
/// `None` at a call site means CIMD is disabled there (`config.cimd_enabled`
/// is off): an `https://` `client_id` with no registered row keeps the
/// existing unknown-client behavior. `Some` enables the registered-row-wins
/// fallback for that consumer.
#[derive(Clone)]
pub struct CimdSettings {
  /// Maximum accepted document size (`config.cimd_max_bytes`).
  pub max_bytes: usize,
  /// Total fetch budget (`config.cimd_fetch_timeout`).
  pub timeout: Duration,
  /// Config `allow_localhost_redirect`: whether the host `localhost` joins
  /// the RFC 8252 §7.3 loopback exception.
  pub allow_localhost: bool,
  /// Config `cimd_cache_min_secs`: minimum effective cache lifetime.
  pub cache_min_secs: u64,
  /// Config `cimd_cache_max_secs`: maximum effective cache lifetime.
  pub cache_max_secs: u64,
  /// Document fetcher: [`ssrf_fetcher`] in production, an injected stub in
  /// tests. Cloned (never re-fetched) at every construction site. Crate
  /// private so the SSRF guard cannot be swapped by a downstream consumer.
  pub(crate) fetcher: CimdFetcher,
}

impl std::fmt::Debug for CimdSettings {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("CimdSettings")
      .field("max_bytes", &self.max_bytes)
      .field("timeout", &self.timeout)
      .field("allow_localhost", &self.allow_localhost)
      .field("cache_min_secs", &self.cache_min_secs)
      .field("cache_max_secs", &self.cache_max_secs)
      .finish_non_exhaustive()
  }
}

/// The single client-principal resolution for every client-auth consumer
/// (token dispatch, `client_auth`, `/revoke`, `/introspect`, authorize/JAR,
/// PAR, device poll).
///
/// A registered row always wins: when `find_by_client_id_any_state` names a
/// row — including a row whose `client_id` happens to be an `https://` URL —
/// an active row is returned and an inactive row resolves to `None` (no fetch,
/// so deactivation cannot be bypassed). Otherwise, when `settings` is
/// `Some` and the id parses as `https://`, the document is resolved through
/// [`resolve_with_catalog`] (cache, else guarded fetch + strict validation)
/// and materialized via [`ValidatedCimd::to_client`]. Any other id, or a
/// disabled feature, resolves to `None` so the caller keeps its existing
/// unknown-client error.
///
/// Only `none` and `private_key_jwt` documents can resolve here: validation
/// rejects every shared-secret and mTLS method before a principal exists
/// (CIMD draft §4.1); a `private_key_jwt` document resolves with either an
/// inline `jwks` or a guarded, cached `jwks_uri`.
///
/// # Errors
///
/// Returns the [`CimdError`] of a failed fetch or validation (mapped by the
/// caller per [`From<CimdError>`]: `invalid_client` or fail-closed `503`), a
/// pass-through [`CimdError::Lookup`] preserving the row lookup's own error,
/// or a [`CimdError::Backend`] when the scope catalog or the cache fails.
pub async fn resolve_client(
  pool: &PgPool,
  keys: &KeyRing,
  conn: &mut RedisConn,
  store: &Store,
  settings: Option<CimdSettings>,
  client_id: &str,
) -> Result<Option<client_repo::Client>, CimdError> {
  let row = client_repo::find_by_client_id_any_state(pool, keys, client_id)
    .await
    .map_err(CimdError::Lookup)?;
  if let Some(client) = row {
    if client.active {
      return Ok(Some(client));
    }
    // A disabled row is dead: the caller keeps its unknown-client error
    // and no document is fetched, so deactivation cannot be bypassed.
    return Ok(None);
  }
  let Some(settings) = settings else {
    return Ok(None);
  };
  // CIMD draft §3: only an `https://` URL names a metadata document.
  if !client_id.starts_with("https://") {
    return Ok(None);
  }
  validate_client_id_url(client_id)?;
  let limits = CimdLimits {
    max_bytes: settings.max_bytes,
    timeout: settings.timeout,
    cache_min_secs: settings.cache_min_secs,
    cache_max_secs: settings.cache_max_secs,
  };
  let validated = resolve_with_catalog(
    conn,
    store,
    pool,
    client_id,
    settings.allow_localhost,
    limits,
    &settings.fetcher,
  )
  .await?;
  Ok(Some(validated.to_client()))
}
/// Fetch a CIMD document by URL through the guarded fetcher.
///
/// Uses exactly one fetcher ([`ssrf::fetch_guarded_response_with`]) with
/// `Accept: application/json`: `https` only, no redirects,
/// special-use/private addresses rejected, `limits` enforced. Transient
/// failures (DNS, network, timeout, 5xx/408/429) map to [`CimdError::Fetch`];
/// terminal fetch rejections map to [`CimdError::FetchRejected`].
///
/// # Errors
///
/// Returns [`CimdError::Fetch`] for a transient failure,
/// [`CimdError::FetchRejected`] for a terminal policy/status/size failure,
/// and [`CimdError::InvalidJson`] when the body is not a document-shaped JSON
/// object.
pub async fn fetch_document(
  client_id_url: &str,
  limits: CimdLimits,
) -> Result<CimdDocument, CimdError> {
  validate_client_id_url(client_id_url)?;
  let response =
    ssrf::fetch_guarded_response_with(client_id_url, limits.max_bytes, limits.timeout, true)
      .await
      .map_err(map_fetch_error)?;
  let mut document: CimdDocument =
    serde_json::from_slice(&response.bytes).map_err(|_| CimdError::InvalidJson)?;
  document.cache_ttl_secs = Some(effective_cache_ttl_secs(response.cache, limits));
  Ok(document)
}

/// Classify an SSRF failure for CIMD §6.1: DNS/network/timeout and 5xx/408/429
/// are transient; policy blocks, redirects, other 4xx statuses, and size caps
/// are terminal.
fn map_fetch_error(error: ssrf::SsrfError) -> CimdError {
  use ssrf::SsrfError;
  match error {
    SsrfError::DnsFailed | SsrfError::FetchFailed => CimdError::Fetch,
    SsrfError::BadStatus(code) if code >= 500 || matches!(code, 408 | 429) => CimdError::Fetch,
    SsrfError::MalformedUrl
    | SsrfError::NonHttps
    | SsrfError::MissingHost
    | SsrfError::CredentialsInUrl
    | SsrfError::BlockedTarget
    | SsrfError::BadStatus(_)
    | SsrfError::TooLarge => CimdError::FetchRejected,
  }
}

/// Effective document cache lifetime: `no-store`/`private`/`no-cache` or
/// `max-age=0` suppress caching; an explicit freshness lifetime is clamped to
/// the configured bounds; no freshness header uses the configured maximum.
fn effective_cache_ttl_secs(cache: ssrf::CacheControl, limits: CimdLimits) -> u64 {
  if cache.no_store || cache.no_cache {
    return 0;
  }
  match cache.max_age_secs {
    Some(0) => 0,
    Some(secs) => clamp_cache_ttl_secs(secs, limits),
    None => limits.cache_max_secs,
  }
}

/// Clamp `secs` into the configured bounds without panicking if a library
/// caller supplies inverted bounds (`min > max` collapses to `max`).
fn clamp_cache_ttl_secs(secs: u64, limits: CimdLimits) -> u64 {
  let max = limits.cache_max_secs;
  secs.clamp(limits.cache_min_secs.min(max), max)
}

/// Validate the Client Identifier URL shape (CIMD §3).
///
/// The URL must be absolute `https`, carry no userinfo, query, or fragment,
/// contain a non-root path, and contain no single-dot or double-dot path
/// segments. The raw string is checked for dot segments before parsing because
/// the URL parser normalizes them away.
///
/// # Errors
///
/// Returns [`CimdError::InvalidClientIdUrl`] when any rule fails.
pub(crate) fn validate_client_id_url(raw: &str) -> Result<(), CimdError> {
  let Some(rest) = raw.strip_prefix("https://") else {
    return Err(CimdError::InvalidClientIdUrl);
  };
  if rest.is_empty()
    || raw.contains(['?', '#'])
    || raw.contains('\\')
    || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
  {
    return Err(CimdError::InvalidClientIdUrl);
  }
  let (authority, path) = match rest.find('/') {
    Some(index) => (&rest[..index], &rest[index..]),
    None => (rest, ""),
  };
  if authority.is_empty()
    || authority.contains('@')
    || authority.contains(char::is_whitespace)
    || path.is_empty()
    || path == "/"
  {
    return Err(CimdError::InvalidClientIdUrl);
  }
  for segment in path.split('/').skip(1) {
    let normalized = segment.to_ascii_lowercase();
    if normalized == "."
      || normalized == ".."
      || normalized == "%2e"
      || normalized == "%2e%2e"
      || normalized == ".%2e"
      || normalized == "%2e."
    {
      return Err(CimdError::InvalidClientIdUrl);
    }
  }
  let url = reqwest::Url::parse(raw).map_err(|_| CimdError::InvalidClientIdUrl)?;
  if url.scheme() != "https"
    || !url.username().is_empty()
    || url.password().is_some()
    || url.query().is_some()
    || url.fragment().is_some()
    || url.path() == "/"
  {
    return Err(CimdError::InvalidClientIdUrl);
  }
  Ok(())
}

/// Validate a document against the strict CIMD rules.
///
/// # Errors
///
/// Returns the specific [`CimdError`] for the first violated rule. The
/// checks are ordered cheapest/most-specific first: identifier echo, auth
/// method and JWKS policy, redirect set, scope subset, grant/response types.
pub fn validate_document(
  client_id_url: &str,
  document: &CimdDocument,
  validation: &CimdValidation<'_>,
) -> Result<ValidatedCimd, CimdError> {
  // CIMD §4.1: the document must identify itself as the URL it was fetched
  // from, exactly. No normalization is performed.
  if document.client_id != client_id_url {
    return Err(CimdError::ClientIdMismatch);
  }

  // CIMD -03 §5: the plural member is primary; the singular member is a
  // backwards-compatible fallback and, when both are present, must be a member
  // of the plural list. Neither present means `none` (never RFC 7591's
  // `client_secret_basic` default).
  let token_endpoint_auth_method = select_auth_method(document)?;

  // CIMD §4.1: jwks and jwks_uri MUST NOT both be present; a private_key_jwt
  // client MUST carry exactly one of them. A jwks_uri is validated as a
  // guarded https URL here and fetched later by the shared client-JWKS
  // resolver through the SSRF guard (cached and shared by assertion auth and
  // JAR verification).
  if document.jwks.is_some() && document.jwks_uri.is_some() {
    return Err(CimdError::JwksBothPresent);
  }
  let (jwks, jwks_uri) = match token_endpoint_auth_method {
    CimdAuthMethod::PrivateKeyJwt => match (document.jwks.as_ref(), document.jwks_uri.as_deref()) {
      (Some(value), None) => {
        validate_jwks_shape(value)?;
        (Some(value.clone()), None)
      }
      (None, Some(uri)) => {
        ssrf::validate_fetch_url(uri).map_err(|_| CimdError::InvalidJwksUri)?;
        (None, Some(uri.to_owned()))
      }
      (None, None) => return Err(CimdError::JwksRequired),
      (Some(_), Some(_)) => return Err(CimdError::JwksBothPresent),
    },
    CimdAuthMethod::None => (None, None),
  };

  validate_redirect_uris(&document.redirect_uris, validation.allow_localhost)?;

  let scope = validate_scope(document.scope.as_deref(), validation.enabled_scopes)?;
  let grant_types = validate_grants(document.grant_types.as_ref())?;
  validate_response_types(document.response_types.as_ref())?;

  Ok(ValidatedCimd {
    client_id: document.client_id.clone(),
    redirect_uris: document.redirect_uris.clone(),
    token_endpoint_auth_method,
    grant_types,
    scope,
    jwks,
    jwks_uri,
    client_name: document.client_name.clone(),
    dpop_bound_access_tokens: document.dpop_bound_access_tokens.unwrap_or(false),
  })
}

/// Fetch and validate in one step (no cache).
///
/// # Errors
///
/// Returns a fetch, parse, or validation [`CimdError`].
pub async fn fetch_and_validate(
  client_id_url: &str,
  validation: &CimdValidation<'_>,
  limits: CimdLimits,
) -> Result<ValidatedCimd, CimdError> {
  let document = fetch_document(client_id_url, limits).await?;
  validate_document(client_id_url, &document, validation)
}

/// Resolve a CIMD client: positive cache hit first, else negative-cache hit,
/// else invalid marker, else one elected fetcher plus waiters.
///
/// A transient fetch failure (`Fetch`) is negatively cached for 30 seconds
/// under `cimd:neg:<sha256(url)>` without touching a positive entry. A
/// terminal fetch or validation failure is short-cached for
/// [`INVALID_CACHE_TTL_SECS`] under `cimd:invalid:<sha256(url)>` as a
/// single-flight completion marker tagged with the failure class, so a retry
/// replays the same client-visible error and a corrected document is seen
/// within that short window; a validation failure on a cached document writes
/// no marker. A cached document is revalidated against the current catalog on
/// every read and writes its cache entry with the clamped `Cache-Control` TTL
/// (or uses the configured maximum when no freshness header is present)
/// unless the response suppressed caching. If the cache write after a
/// successful validation fails, the validated document is still served
/// (uncached).
///
/// Concurrent misses for the same URL elect exactly one fetcher through a
/// `{state}` Redis lock (`cimd:lock:<sha256(url)>`, TTL = the fetch budget plus
/// [`LOCK_TTL_MARGIN`]). The other requests poll the positive and negative
/// caches for up to the fetch budget plus [`LOCK_WAIT_MARGIN`], then try once
/// more to acquire the lock; if it is still held they fail closed with
/// [`CimdError::Fetch`]. A holder's `release_lock` is a compare-and-delete, and
/// the lock TTL bounds a crashed holder.
///
/// `token_prefix` must carry the `{state}` hash tag.
///
/// # Errors
///
/// Returns any fetch/parse/validation [`CimdError`], or
/// [`CimdError::Backend`] when Redis cannot be read or written (fail closed).
pub async fn resolve(
  conn: &mut RedisConn,
  store: &Store,
  client_id_url: &str,
  validation: &CimdValidation<'_>,
  limits: CimdLimits,
  fetcher: &CimdFetcher,
) -> Result<ValidatedCimd, CimdError> {
  let token_prefix = store.token_prefix();
  let keys = CacheKeys::of(token_prefix, client_id_url);
  let lock = lock_key(token_prefix, client_id_url);
  // Positive cache first: a still-valid document is never masked by a
  // negative cache or invalid marker (CIMD §6.1/§6.2).
  if let Some(document) = get_cached(conn, &keys.key).await? {
    return validate_document_with_purge(conn, store, client_id_url, &document, validation).await;
  }
  if is_negatively_cached(conn, &keys.neg_key).await? {
    return Err(CimdError::Fetch);
  }
  if let Some(error) = is_invalid_cached(conn, &keys.invalid_key).await? {
    return Err(error);
  }

  let ttl_ms = lock_ttl_ms(limits);
  if let Some(token) = acquire_lock(conn, &lock, ttl_ms).await? {
    let result = resolve_under_lock(
      conn,
      store,
      &keys,
      client_id_url,
      validation,
      limits,
      fetcher,
    )
    .await;
    // Best effort: a missed release is bounded by the lock TTL.
    let _ = release_lock(conn, &lock, &token).await;
    return result;
  }

  let deadline = tokio::time::Instant::now()
    .checked_add(limits.timeout)
    .and_then(|instant| instant.checked_add(LOCK_WAIT_MARGIN))
    .unwrap_or_else(tokio::time::Instant::now);
  loop {
    if let Some(document) = get_cached(conn, &keys.key).await? {
      return validate_document_with_purge(conn, store, client_id_url, &document, validation).await;
    }
    if is_negatively_cached(conn, &keys.neg_key).await? {
      return Err(CimdError::Fetch);
    }
    if let Some(error) = is_invalid_cached(conn, &keys.invalid_key).await? {
      return Err(error);
    }
    // A holder that failed validation releases without a cache entry; stop
    // waiting as soon as the lock is gone and try to elect the next fetcher.
    let lock_present: bool = redis::cmd("EXISTS")
      .arg(&lock)
      .query_async(conn)
      .await
      .map_err(cache_backend)?;
    if !lock_present {
      break;
    }
    let now = tokio::time::Instant::now();
    if now >= deadline {
      break;
    }
    let left = deadline.saturating_duration_since(now);
    tokio::time::sleep(left.min(LOCK_POLL_INTERVAL)).await;
  }

  if let Some(token) = acquire_lock(conn, &lock, ttl_ms).await? {
    let result = resolve_under_lock(
      conn,
      store,
      &keys,
      client_id_url,
      validation,
      limits,
      fetcher,
    )
    .await;
    let _ = release_lock(conn, &lock, &token).await;
    return result;
  }
  Err(CimdError::Fetch)
}

/// Validate a document; a terminal `client_id` mismatch also purges the URL's
/// outstanding grants/refresh tokens before the error is returned (CIMD §6.1).
async fn validate_document_with_purge(
  conn: &mut RedisConn,
  store: &Store,
  client_id_url: &str,
  document: &CimdDocument,
  validation: &CimdValidation<'_>,
) -> Result<ValidatedCimd, CimdError> {
  match validate_document(client_id_url, document, validation) {
    Err(CimdError::ClientIdMismatch) => {
      purge::purge_client_grants(conn, store, client_id_url)
        .await
        .map_err(CimdError::Backend)?;
      Err(CimdError::ClientIdMismatch)
    }
    other => other,
  }
}

/// The lock-held path: re-check the caches (another holder may have just
/// published), then fetch, validate, and cache.
async fn resolve_under_lock(
  conn: &mut RedisConn,
  store: &Store,
  keys: &CacheKeys,
  client_id_url: &str,
  validation: &CimdValidation<'_>,
  limits: CimdLimits,
  fetcher: &CimdFetcher,
) -> Result<ValidatedCimd, CimdError> {
  if let Some(document) = get_cached(conn, &keys.key).await? {
    return validate_document_with_purge(conn, store, client_id_url, &document, validation).await;
  }
  if is_negatively_cached(conn, &keys.neg_key).await? {
    return Err(CimdError::Fetch);
  }
  if let Some(error) = is_invalid_cached(conn, &keys.invalid_key).await? {
    return Err(error);
  }
  let document = match fetcher(client_id_url, limits).await {
    Ok(document) => document,
    Err(error @ CimdError::Fetch) => {
      // Transient only: a short negative cache, separate from terminal
      // invalid markers, and never touching a positive cached document.
      put_negative(conn, &keys.neg_key).await?;
      return Err(error);
    }
    Err(error @ (CimdError::FetchRejected | CimdError::InvalidJson)) => {
      if put_invalid(conn, &keys.invalid_key, InvalidClass::of(&error))
        .await
        .is_err()
      {
        tracing::warn!("cimd invalid-document marker write failed");
      }
      return Err(error);
    }
    Err(error) => return Err(error),
  };
  let validated =
    match validate_document_with_purge(conn, store, client_id_url, &document, validation).await {
      Ok(validated) => validated,
      Err(error) => {
        if matches!(error, CimdError::Backend(_)) {
          return Err(error);
        }
        if put_invalid(conn, &keys.invalid_key, InvalidClass::of(&error))
          .await
          .is_err()
        {
          tracing::warn!("cimd invalid-document marker write failed");
        }
        return Err(error);
      }
    };
  let ttl_secs = match document.cache_ttl_secs {
    Some(0) => 0,
    Some(secs) => clamp_cache_ttl_secs(secs, limits),
    None => limits.cache_max_secs,
  };
  if ttl_secs > 0
    && put_cached(conn, &keys.key, &document, ttl_secs)
      .await
      .is_err()
  {
    tracing::warn!("cimd cache population failed after validation");
  }
  Ok(validated)
}

/// The three `{state}`-prefixed cache keys for one CIMD URL, derived once
/// per resolution and shared by the lock-holder and waiter paths.
struct CacheKeys {
  /// Positive document cache (`cimd:<sha256(url)>`).
  key: String,
  /// Origin-failure negative cache (`cimd:neg:<sha256(url)>`).
  neg_key: String,
  /// Fresh-fetch validation-failure marker (`cimd:invalid:<sha256(url)>`).
  invalid_key: String,
}

impl CacheKeys {
  /// Derive all three keys from the token prefix and the document URL.
  fn of(token_prefix: &str, client_id_url: &str) -> Self {
    Self {
      key: cache_key(token_prefix, client_id_url),
      neg_key: negative_cache_key(token_prefix, client_id_url),
      invalid_key: invalid_cache_key(token_prefix, client_id_url),
    }
  }
}

/// The single-flight lock key: `{state}`-prefixed, hash of the URL, never the
/// raw URL.
fn lock_key(token_prefix: &str, client_id_url: &str) -> String {
  format!(
    "{token_prefix}cimd:lock:{}",
    sha256_hex(client_id_url.as_bytes())
  )
}

/// Lock lifetime in milliseconds: the fetch budget plus a scheduling margin.
fn lock_ttl_ms(limits: CimdLimits) -> u64 {
  u64::try_from(limits.timeout.saturating_add(LOCK_TTL_MARGIN).as_millis()).unwrap_or(u64::MAX)
}

/// Acquire the single-flight lock with `SET NX PX`. The random token is the
/// compare-and-delete value; `None` means another request holds it.
async fn acquire_lock(
  conn: &mut RedisConn,
  key: &str,
  ttl_ms: u64,
) -> Result<Option<String>, CimdError> {
  let token = crate::crypto::tokens::mint_token()
    .map_err(|_| CimdError::Backend(AppError::temporarily_unavailable()))?;
  let acquired: Option<String> = redis::cmd("SET")
    .arg(key)
    .arg(&token)
    .arg("NX")
    .arg("PX")
    .arg(ttl_ms)
    .query_async(conn)
    .await
    .map_err(cache_backend)?;
  Ok(acquired.map(|_| token))
}

/// Compare-and-delete the single-flight lock, so a holder whose TTL expired
/// cannot release a successor's lock.
static RELEASE_LOCK: LazyLock<redis::Script> = LazyLock::new(|| {
  redis::Script::new(
    "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) else return 0 end",
  )
});

/// Release the lock only when it still holds `token`.
async fn release_lock(conn: &mut RedisConn, key: &str, token: &str) -> Result<(), CimdError> {
  let mut invocation = RELEASE_LOCK.prepare_invoke();
  invocation.key(key);
  invocation.arg(token);
  let _: i64 = invocation.invoke_async(conn).await.map_err(cache_backend)?;
  Ok(())
}

/// Resolve a CIMD client while loading the enabled scope catalog from
/// Postgres. Convenience wrapper for request handlers.
///
/// # Errors
///
/// Returns [`CimdError::Backend`] when the catalog read fails, plus every
/// [`resolve`] failure.
pub async fn resolve_with_catalog(
  conn: &mut RedisConn,
  store: &Store,
  pool: &PgPool,
  client_id_url: &str,
  allow_localhost: bool,
  limits: CimdLimits,
  fetcher: &CimdFetcher,
) -> Result<ValidatedCimd, CimdError> {
  validate_client_id_url(client_id_url)?;
  let enabled_scopes: HashSet<String> = scope_repo::list_enabled(pool)
    .await
    .map_err(CimdError::Backend)?
    .into_iter()
    .map(|record| record.name)
    .collect();
  resolve(
    conn,
    store,
    client_id_url,
    &CimdValidation {
      enabled_scopes: &enabled_scopes,
      allow_localhost,
    },
    limits,
    fetcher,
  )
  .await
}

/// Read a cached document. Malformed cache entries are deleted and treated as
/// a miss; a Redis failure is fail-closed [`CimdError::Backend`].
async fn get_cached(conn: &mut RedisConn, key: &str) -> Result<Option<CimdDocument>, CimdError> {
  let raw: Option<String> = redis::cmd("GET")
    .arg(key)
    .query_async(conn)
    .await
    .map_err(cache_backend)?;
  let Some(raw) = raw else {
    return Ok(None);
  };
  match serde_json::from_str(&raw) {
    Ok(document) => Ok(Some(document)),
    Err(_) => {
      // A corrupt entry is not trusted: drop it and fetch afresh.
      let _: Result<i64, _> = redis::cmd("DEL").arg(key).query_async(conn).await;
      Ok(None)
    }
  }
}

/// Whether an origin-level fetch failure is negatively cached. A Redis
/// failure is fail-closed [`CimdError::Backend`].
async fn is_negatively_cached(conn: &mut RedisConn, neg_key: &str) -> Result<bool, CimdError> {
  let present: bool = redis::cmd("EXISTS")
    .arg(neg_key)
    .query_async(conn)
    .await
    .map_err(cache_backend)?;
  Ok(present)
}

/// Record a transient origin-level fetch failure for [`NEG_CACHE_TTL_SECS`].
/// A Redis failure is fail-closed [`CimdError::Backend`].
async fn put_negative(conn: &mut RedisConn, neg_key: &str) -> Result<(), CimdError> {
  redis::cmd("SET")
    .arg(neg_key)
    .arg("1")
    .arg("EX")
    .arg(NEG_CACHE_TTL_SECS)
    .query_async::<()>(conn)
    .await
    .map_err(cache_backend)
}

/// The class of a short-cached fresh-fetch validation failure; `None` when no
/// marker is present. A Redis failure is fail-closed [`CimdError::Backend`].
async fn is_invalid_cached(
  conn: &mut RedisConn,
  invalid_key: &str,
) -> Result<Option<CimdError>, CimdError> {
  let raw: Option<String> = redis::cmd("GET")
    .arg(invalid_key)
    .query_async(conn)
    .await
    .map_err(cache_backend)?;
  Ok(
    raw
      .as_deref()
      .map(InvalidClass::from_marker)
      .map(InvalidClass::to_error),
  )
}

/// Record a fresh-fetch terminal failure for [`INVALID_CACHE_TTL_SECS`],
/// tagged with its class so a retry replays the same `invalid_client` error.
async fn put_invalid(
  conn: &mut RedisConn,
  invalid_key: &str,
  class: InvalidClass,
) -> Result<(), CimdError> {
  redis::cmd("SET")
    .arg(invalid_key)
    .arg(class.marker())
    .arg("EX")
    .arg(INVALID_CACHE_TTL_SECS)
    .query_async::<()>(conn)
    .await
    .map_err(cache_backend)
}

/// Cache a validated document for `ttl_secs`.
async fn put_cached(
  conn: &mut RedisConn,
  key: &str,
  document: &CimdDocument,
  ttl_secs: u64,
) -> Result<(), CimdError> {
  let payload = serde_json::to_string(document).map_err(|_| CimdError::InvalidJson)?;
  redis::cmd("SET")
    .arg(key)
    .arg(payload)
    .arg("EX")
    .arg(ttl_secs)
    .query_async::<()>(conn)
    .await
    .map_err(cache_backend)
}

/// Map a Redis error to a fail-closed backend error.
fn cache_backend(error: redis::RedisError) -> CimdError {
  CimdError::Backend(StoreError::Redis(error).into())
}

/// Redirect URIs are `https`, or plaintext `http` only for an RFC 8252 §7.3
/// loopback host. Every entry first passes the shared
/// [`redirect_repo::validate_registered_redirect_uri`] shape check (no
/// userinfo, fragment, or reserved authorization-response query parameter; a
/// static query is allowed). The loopback decision (including `localhost`
/// behind `allow_localhost`) reuses [`redirect_repo::match_redirect_uri`] so
/// CIMD and registered clients can never disagree. Wildcards are rejected
/// outright.
fn validate_redirect_uris(uris: &[String], allow_localhost: bool) -> Result<(), CimdError> {
  if uris.is_empty() {
    return Err(CimdError::InvalidRedirectUri);
  }
  for uri in uris {
    if uri.contains('*') {
      return Err(CimdError::InvalidRedirectUri);
    }
    redirect_repo::validate_registered_redirect_uri(uri)
      .map_err(|_| CimdError::InvalidRedirectUri)?;
    let parsed = reqwest::Url::parse(uri).map_err(|_| CimdError::InvalidRedirectUri)?;
    if !matches!(parsed.scheme(), "https" | "http")
      || parsed.host_str().is_none_or(str::is_empty)
      || !parsed.username().is_empty()
      || parsed.password().is_some()
    {
      return Err(CimdError::InvalidRedirectUri);
    }
    // `match_redirect_uri` is the single source of truth for the loopback
    // exception and rejects plaintext `http` for every non-loopback host.
    if redirect_repo::match_redirect_uri(uris, uri, allow_localhost) == RedirectDecision::Reject {
      return Err(CimdError::InvalidRedirectUri);
    }
  }
  Ok(())
}

/// Check every requested scope token against the enabled catalog.
fn validate_scope(
  scope: Option<&str>,
  enabled_scopes: &HashSet<String>,
) -> Result<String, CimdError> {
  let mut accepted = Vec::new();
  for token in scope.unwrap_or_default().split_whitespace() {
    if !enabled_scopes.contains(token) {
      return Err(CimdError::UnknownScope);
    }
    accepted.push(token);
  }
  Ok(accepted.join(" "))
}

/// Select the synthetic client's authentication method from the CIMD -03
/// plural member (primary) and singular member (backwards compatibility).
///
/// The plural list is intersected with `{none, private_key_jwt}`; shared-
/// secret methods are rejected outright (§4.1) while other unsupported
/// values are ignored (§5). When both `private_key_jwt` and `none` remain,
/// `private_key_jwt` is selected. When both members are present the singular
/// value MUST be contained in the plural list; neither present means `none`.
fn select_auth_method(document: &CimdDocument) -> Result<CimdAuthMethod, CimdError> {
  let singular = document.token_endpoint_auth_method.as_deref();
  let Some(plural) = document.token_endpoint_auth_methods_supported.as_deref() else {
    return match singular {
      None | Some("none") => Ok(CimdAuthMethod::None),
      Some("private_key_jwt") => Ok(CimdAuthMethod::PrivateKeyJwt),
      Some(_) => Err(CimdError::UnsupportedAuthMethod),
    };
  };
  if let Some(singular) = singular
    && !plural.iter().any(|method| method == singular)
  {
    return Err(CimdError::UnsupportedAuthMethod);
  }
  if plural.iter().any(|method| {
    matches!(
      method.as_str(),
      "client_secret_basic" | "client_secret_post" | "client_secret_jwt"
    )
  }) {
    return Err(CimdError::UnsupportedAuthMethod);
  }
  if plural.iter().any(|method| method == "private_key_jwt") {
    Ok(CimdAuthMethod::PrivateKeyJwt)
  } else if plural.iter().any(|method| method == "none") {
    Ok(CimdAuthMethod::None)
  } else {
    Err(CimdError::UnsupportedAuthMethod)
  }
}

/// Intersect `grant_types` with [`ALLOWED_GRANTS`]; absent defaults to
/// `["authorization_code"]`, an empty intersection is terminal. Duplicates
/// collapse in first-seen order.
fn validate_grants(grants: Option<&Vec<String>>) -> Result<Vec<String>, CimdError> {
  let Some(grants) = grants else {
    return Ok(vec!["authorization_code".to_owned()]);
  };
  let mut seen = HashSet::with_capacity(grants.len());
  let mut out = Vec::with_capacity(grants.len());
  for grant in grants {
    if ALLOWED_GRANTS.contains(&grant.as_str()) && seen.insert(grant.clone()) {
      out.push(grant.clone());
    }
  }
  if out.is_empty() {
    return Err(CimdError::UnsupportedGrantType);
  }
  Ok(out)
}

/// Intersect `response_types` with [`ALLOWED_RESPONSE_TYPES`]; absent defaults
/// to `["code"]`, an empty intersection is terminal.
fn validate_response_types(response_types: Option<&Vec<String>>) -> Result<(), CimdError> {
  let Some(response_types) = response_types else {
    return Ok(());
  };
  if response_types
    .iter()
    .any(|response| ALLOWED_RESPONSE_TYPES.contains(&response.as_str()))
  {
    Ok(())
  } else {
    Err(CimdError::UnsupportedResponseType)
  }
}

/// Require an inline JWKS document to carry a non-empty `keys` array. Mirrors
/// the DCR shape check; signature validation belongs to the assertion
/// verifier.
fn validate_jwks_shape(value: &serde_json::Value) -> Result<(), CimdError> {
  let has_keys = value
    .get("keys")
    .and_then(|keys| keys.as_array())
    .is_some_and(|keys| !keys.is_empty());
  if has_keys {
    Ok(())
  } else {
    Err(CimdError::JwksRequired)
  }
}
