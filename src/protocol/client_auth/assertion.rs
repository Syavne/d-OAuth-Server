//! `private_key_jwt` client authentication (RFC 7521/7523, RFC 9700 §2.5).
//!
//! The assertion is verified against the client's inline `jwks`, or against
//! `jwks_uri` fetched ONLY through the SSRF guard. Enforced: `alg`
//! allowlist (`RS256`/`PS256`/`ES256`/`EdDSA`; never `none`/HMAC), `typ`,
//! `iss` and `sub` equal to `client_id`, `aud` equal to the token endpoint,
//! `exp` with clock-skew leeway and a bounded lifetime, `exp >= iat` (with
//! skew) when `iat` is present, and single-use `jti` via the
//! `oauth:client_assertion_jti:<hash>` replay store, with the marker TTL
//! derived from the assertion's remaining validity so the marker always
//! outlives the assertion.

use std::time::Duration;

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use time::OffsetDateTime;

use super::{AuthContext, AuthStores, AuthenticatedClient};
use crate::{
  db::{Client, TokenEndpointAuthMethod},
  error::AppError,
  protocol::ssrf,
  store::{self, StoreError, dcr},
};

/// Allowed client-assertion signing algorithms (matches the metadata
/// `token_endpoint_auth_signing_alg_values_supported` allowlist).
/// Mirrored by `crate::jose::jar::verify` (`ALLOWED_ALGS`): keep the two
/// allowlists in sync when adding or removing an algorithm.
pub(crate) const ALLOWED_ALGS: [Algorithm; 4] = [
  Algorithm::RS256,
  Algorithm::PS256,
  Algorithm::ES256,
  Algorithm::EdDSA,
];

/// Clock-skew leeway applied to `exp`/`nbf`/`iat` (seconds).
const CLOCK_SKEW_SECS: u64 = 30;

/// Maximum assertion lifetime past `now` (seconds), before skew. The
/// single-use `jti` marker TTL is derived from the remaining validity, so an
/// assertion claiming to live longer than this cannot be covered by it.
const MAX_ASSERTION_LIFETIME_SECS: u64 = 300;

/// Maximum assertion compact-serialization length accepted.
const MAX_ASSERTION_BYTES: usize = 16 * 1024;

/// Maximum `jti` length accepted (unbounded ids become unbounded keys).
const MAX_JTI_LEN: usize = 256;

/// `aud` is either a single string or an array of strings (RFC 7523 §3).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Aud {
  /// A single audience value.
  One(String),
  /// Several audience values; one must be the token endpoint.
  Many(Vec<String>),
}

impl Aud {
  /// Whether `token_endpoint` is among the audiences (exact match only).
  fn contains(&self, token_endpoint: &str) -> bool {
    match self {
      Self::One(one) => one == token_endpoint,
      Self::Many(many) => many.iter().any(|a| a == token_endpoint),
    }
  }
}

/// Registered claims of a `private_key_jwt` assertion (RFC 7523 §3).
#[derive(Debug, Deserialize)]
struct AssertionClaims {
  /// Issuer: must equal `client_id`.
  iss: String,
  /// Subject: must equal `client_id`.
  sub: String,
  /// Audience: must contain the token endpoint.
  aud: Aud,
  /// Unique id: single-use via the replay store.
  jti: String,
  /// Expiry (Unix seconds, enforced with leeway).
  exp: i64,
  /// Issued-at (Unix seconds, optional; when present must be sane).
  iat: Option<i64>,
}

/// A verified assertion: the `jti` hash reserved for the replay claim.
#[derive(Debug)]
pub struct ValidatedAssertion {
  /// Hex hash of the `jti`, the replay-store key suffix.
  pub jti_hash: String,
  /// Lifetime for the `jti` replay marker: the assertion's remaining validity
  /// (`exp + skew - now`), clamped to `[1s, 300s + 2*skew]`.
  pub jti_ttl: Duration,
}

/// Read `iss` from an assertion WITHOUT verifying the signature.
///
/// Used only to locate the candidate client row; every security decision
/// happens in [`validate_assertion`] after signature verification.
#[must_use]
pub fn unverified_iss(assertion: &str) -> Option<String> {
  use base64::Engine as _;

  let payload = assertion.split('.').nth(1)?;
  let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
    .decode(payload)
    .ok()?;
  let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
  value
    .get("iss")
    .and_then(|iss| iss.as_str())
    .map(str::to_owned)
}

/// Remote `jwks_uri` cache lifetime (five minutes, matching the published
/// JWKS cache window).
const JWKS_URI_CACHE_TTL_SECS: u64 = 300;

/// Resolve the client's JWKS document: inline `jwks` preferred, else a cached
/// or guarded fetch of `jwks_uri`. The fetched document is cached under
/// `{state}jwks:<sha256(uri)>` for five minutes so the auth path never issues
/// an unbounded fetch per request; a cache parse failure drops the entry and
/// refetches. A client with neither is rejected.
async fn resolve_jwks(
  stores: &mut AuthStores<'_>,
  client: &Client,
) -> Result<serde_json::Value, AppError> {
  if let Some(inline) = client.jwks.clone() {
    return Ok(inline);
  }
  let Some(uri) = client.jwks_uri.as_deref() else {
    return Err(AppError::invalid_client_non_basic());
  };
  let key = stores
    .store
    .client_jwks_key(&store::sha256_hex(uri.as_bytes()));
  let cached: Option<String> = redis::cmd("GET")
    .arg(&key)
    .query_async(stores.conn)
    .await
    .map_err(|error| AppError::from(StoreError::Redis(error)))?;
  if let Some(raw) = cached {
    if let Ok(document) = serde_json::from_str::<serde_json::Value>(&raw) {
      return Ok(document);
    }
    let _: Result<i64, _> = redis::cmd("DEL").arg(&key).query_async(stores.conn).await;
  }
  let document = ssrf::fetch_guarded_json(uri)
    .await
    .map_err(|_| AppError::invalid_client_non_basic())?;
  if let Ok(payload) = serde_json::to_string(&document) {
    let _: Result<(), _> = redis::cmd("SET")
      .arg(&key)
      .arg(payload)
      .arg("EX")
      .arg(JWKS_URI_CACHE_TTL_SECS)
      .query_async(stores.conn)
      .await;
  }
  Ok(document)
}

/// Verify the assertion signature and claims (no I/O).
///
/// Every failure maps to `invalid_client` (400: assertions travel in the
/// body, never via Basic).
pub fn validate_assertion(
  assertion: &str,
  jwks_doc: &serde_json::Value,
  client_id: &str,
  token_endpoint: &str,
  now: OffsetDateTime,
) -> Result<ValidatedAssertion, AppError> {
  let invalid = AppError::invalid_client_non_basic;
  if assertion.len() > MAX_ASSERTION_BYTES {
    return Err(invalid());
  }
  let header = decode_header(assertion).map_err(|_| invalid())?;
  if !ALLOWED_ALGS.contains(&header.alg) {
    return Err(invalid());
  }
  if header.typ.as_deref() != Some("JWT") {
    return Err(invalid());
  }
  // `jku`/`x5u` are fetch directives: never honored (SSRF bypass), so a
  // token carrying them is rejected outright.
  if header.jku.is_some() || header.x5u.is_some() {
    return Err(invalid());
  }

  let set: jsonwebtoken::jwk::JwkSet =
    serde_json::from_value(jwks_doc.clone()).map_err(|_| invalid())?;
  if set.keys.is_empty() {
    return Err(invalid());
  }
  let wanted = header.kid.clone().unwrap_or_default();
  let mut candidates: Vec<DecodingKey> = Vec::new();
  for key in &set.keys {
    if (wanted.is_empty() || key.common.key_id.as_deref() == Some(wanted.as_str()))
      && let Ok(decoding) = DecodingKey::try_from(key)
    {
      candidates.push(decoding);
    }
  }
  // Without a `kid` the set must hold exactly one usable key; otherwise the
  // assertion does not name its key.
  if candidates.len() != 1 {
    return Err(invalid());
  }
  let Some(decoding) = candidates.pop() else {
    return Err(invalid());
  };

  let mut validation = Validation::new(header.alg);
  validation.leeway = CLOCK_SKEW_SECS;
  validation.validate_exp = true;
  validation.validate_nbf = true;
  validation.set_required_spec_claims(&["exp"]);
  validation.validate_aud = false;
  let claims = decode::<AssertionClaims>(assertion, &decoding, &validation)
    .map_err(|_| invalid())?
    .claims;

  if claims.iss != client_id || claims.sub != client_id {
    return Err(invalid());
  }
  if !claims.aud.contains(token_endpoint) {
    return Err(invalid());
  }
  if claims.jti.is_empty() || claims.jti.len() > MAX_JTI_LEN {
    return Err(invalid());
  }
  let skew = i64::try_from(CLOCK_SKEW_SECS).unwrap_or(i64::MAX);
  let now_secs = now.unix_timestamp();
  if claims.exp.saturating_add(skew) < now_secs {
    return Err(invalid());
  }
  let max_lifetime = i64::try_from(MAX_ASSERTION_LIFETIME_SECS).unwrap_or(i64::MAX);
  if claims.exp > now_secs.saturating_add(max_lifetime.saturating_add(skew)) {
    return Err(invalid());
  }
  if let Some(iat) = claims.iat {
    if iat > now_secs.saturating_add(skew) {
      return Err(invalid());
    }
    if claims.exp.saturating_add(skew) < iat {
      return Err(invalid());
    }
  }
  let max_ttl = i64::try_from(MAX_ASSERTION_LIFETIME_SECS.saturating_add(2 * CLOCK_SKEW_SECS))
    .unwrap_or(i64::MAX);
  let remaining_secs = claims
    .exp
    .saturating_add(skew)
    .saturating_sub(now_secs)
    .clamp(1, max_ttl);
  Ok(ValidatedAssertion {
    jti_hash: store::sha256_hex(claims.jti.as_bytes()),
    jti_ttl: Duration::from_secs(u64::try_from(remaining_secs).unwrap_or(1)),
  })
}

/// Authenticate a client by `private_key_jwt`: resolve JWKS, verify the
/// assertion, then single-use claim its `jti` (replay → `invalid_client`).
///
/// # Errors
///
/// Returns `invalid_client` for any verification, fetch-guard, or replay
/// failure; internal errors only surface when the replay store itself fails
/// in a non-client-attributable way (mapped by the store layer).
pub async fn authenticate(
  stores: &mut AuthStores<'_>,
  client: &Client,
  assertion_str: &str,
  ctx: &AuthContext<'_>,
) -> Result<AuthenticatedClient, AppError> {
  let jwks_doc = resolve_jwks(stores, client).await?;
  let validated = validate_assertion(
    assertion_str,
    &jwks_doc,
    &client.client_id,
    ctx.token_endpoint,
    ctx.now,
  )?;
  let claimed = dcr::claim_client_assertion_jti(
    stores.conn,
    stores.store,
    &validated.jti_hash,
    validated.jti_ttl,
  )
  .await?;
  if !claimed {
    return Err(AppError::invalid_client_non_basic());
  }
  Ok(AuthenticatedClient {
    client: client.clone(),
    method: TokenEndpointAuthMethod::PrivateKeyJwt,
  })
}
