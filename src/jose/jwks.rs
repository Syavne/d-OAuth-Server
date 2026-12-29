//! Shared client JWKS resolution with a guarded, cached `jwks_uri` fetch.
//!
//! Inline `jwks` is preferred; otherwise `jwks_uri` is read from the
//! `{state}jwks:<sha256>` cache, fetched through the SSRF guard on a miss, and
//! cached for five minutes. A transient or policy fetch failure is negatively
//! cached briefly so repeated authentication attempts do not trigger one
//! outbound request each.

use serde_json::Value;

use crate::{
  db::client_repo::Client,
  error::AppError,
  protocol::ssrf,
  state::RedisConn,
  store::{Store, StoreError, sha256_hex},
};

/// Positive `jwks_uri` cache lifetime (five minutes).
const JWKS_CACHE_TTL_SECS: u64 = 300;
/// Negative `jwks_uri` cache lifetime for fetch failures.
const JWKS_NEG_CACHE_TTL_SECS: u64 = 30;

/// Why a client JWKS could not be resolved.
#[derive(Debug)]
pub(crate) enum ClientJwksError {
  /// The client carries neither inline `jwks` nor `jwks_uri`.
  Missing,
  /// The guarded `jwks_uri` fetch failed (policy, transport, status, size, or
  /// malformed JSON).
  Fetch,
  /// A store operation failed; the inner error preserves the fail-closed
  /// status mapping (`503` for infrastructure failures).
  Backend(AppError),
}

impl ClientJwksError {
  /// Map to a client-authentication failure: inline/fetch failures are
  /// `invalid_client`, while store failures keep their original mapping.
  pub(crate) fn into_invalid_client(self) -> AppError {
    match self {
      Self::Backend(error) => error,
      Self::Missing | Self::Fetch => AppError::invalid_client_non_basic(),
    }
  }

  /// Map to a JAR verification failure: missing/unfetchable keys are
  /// `invalid_request_object`, while store failures keep fail-closed `503`.
  pub(crate) fn into_invalid_request_object(self) -> AppError {
    match self {
      Self::Backend(error) => error,
      Self::Missing | Self::Fetch => {
        AppError::invalid_request_object("client has no usable verification keys")
      }
    }
  }
}

/// Resolve the client's verification key set.
///
/// # Errors
///
/// Returns [`ClientJwksError`] when the client has no key source, the guarded
/// fetch fails, or Redis fails.
pub(crate) async fn resolve_client_jwks(
  conn: &mut RedisConn,
  store: &Store,
  client: &Client,
) -> Result<Value, ClientJwksError> {
  if let Some(inline) = client.jwks.clone() {
    return Ok(inline);
  }
  let Some(uri) = client.jwks_uri.as_deref() else {
    return Err(ClientJwksError::Missing);
  };
  let uri_hash = sha256_hex(uri.as_bytes());
  let key = store.client_jwks_key(&uri_hash);
  let neg_key = store.client_jwks_neg_key(&uri_hash);
  let cached: Option<String> = redis::cmd("GET")
    .arg(&key)
    .query_async(conn)
    .await
    .map_err(|error| ClientJwksError::Backend(AppError::from(StoreError::Redis(error))))?;
  if let Some(raw) = cached {
    if let Ok(document) = serde_json::from_str::<Value>(&raw) {
      return Ok(document);
    }
    let _: Result<i64, _> = redis::cmd("DEL").arg(&key).query_async(conn).await;
  }
  let negatively_cached: bool = redis::cmd("EXISTS")
    .arg(&neg_key)
    .query_async(conn)
    .await
    .map_err(|error| ClientJwksError::Backend(AppError::from(StoreError::Redis(error))))?;
  if negatively_cached {
    return Err(ClientJwksError::Fetch);
  }
  match ssrf::fetch_guarded_json(uri).await {
    Ok(document) => {
      if let Ok(payload) = serde_json::to_string(&document) {
        let _: Result<(), _> = redis::cmd("SET")
          .arg(&key)
          .arg(payload)
          .arg("EX")
          .arg(JWKS_CACHE_TTL_SECS)
          .query_async(conn)
          .await;
      }
      let _: Result<i64, _> = redis::cmd("DEL").arg(&neg_key).query_async(conn).await;
      Ok(document)
    }
    Err(_) => {
      let _: Result<(), _> = redis::cmd("SET")
        .arg(&neg_key)
        .arg("1")
        .arg("EX")
        .arg(JWKS_NEG_CACHE_TTL_SECS)
        .query_async(conn)
        .await;
      Err(ClientJwksError::Fetch)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::{ClientJwksError, resolve_client_jwks};
  use crate::{
    config::DurabilityMode, db::Client, error::OAuthErrorCode, state::RedisConn, store::Store,
  };

  type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

  fn client_with_jwks_uri(uri: &str) -> Client {
    Client {
      id: uuid::Uuid::nil(),
      client_id: "jwks-cache-test".to_owned(),
      client_secret_expires_at: None,
      client_id_issued_at: time::OffsetDateTime::UNIX_EPOCH,
      client_name: "JWKS Cache Test".to_owned(),
      grant_types: Vec::new(),
      response_types: Vec::new(),
      scope: String::new(),
      token_endpoint_auth_method: "private_key_jwt".to_owned(),
      jwks: None,
      jwks_uri: Some(uri.to_owned()),
      tls_client_auth_subject_dn: None,
      tls_client_auth_cert_thumbprint: None,
      request_uris: None,
      contacts: None,
      software_id: None,
      dpop_bound_access_tokens: false,
      access_token_format: "opaque".to_owned(),
      active: true,
      created_at: time::OffsetDateTime::UNIX_EPOCH,
      updated_at: time::OffsetDateTime::UNIX_EPOCH,
    }
  }

  /// A blocked `jwks_uri` fails as a fetch error, writes the short negative
  /// cache marker, and a repeat attempt short-circuits on that marker.
  #[tokio::test]
  async fn jwks_failed_fetch_is_negatively_cached() -> TestResult {
    let manager = crate::test_support::redis_manager().await?;
    let mut conn = RedisConn::Single(manager);
    let (token_prefix, rl_prefix) = crate::test_support::unique_prefixes();
    let store = Store::from_parts(token_prefix, rl_prefix, DurabilityMode::WaitAof);
    let uri = "https://127.0.0.1:9/jwks.json";
    let client = client_with_jwks_uri(uri);
    for _ in 0..2 {
      match resolve_client_jwks(&mut conn, &store, &client).await {
        Err(ClientJwksError::Fetch) => {}
        Err(ClientJwksError::Backend(error)) => {
          return Err(format!("backend error: {}", error.code()).into());
        }
        Err(ClientJwksError::Missing) => {
          return Err("configured jwks_uri reported missing".into());
        }
        Ok(_) => return Err("blocked jwks_uri resolved".into()),
      }
    }
    let neg_key = store.client_jwks_neg_key(&crate::store::sha256_hex(uri.as_bytes()));
    let present: bool = redis::cmd("EXISTS")
      .arg(&neg_key)
      .query_async(&mut conn)
      .await?;
    if !present {
      return Err("failed fetch must write the negative cache".into());
    }
    let err = ClientJwksError::Fetch.into_invalid_client();
    if err.code() != OAuthErrorCode::InvalidClient {
      return Err("fetch failure must map to invalid_client".into());
    }
    Ok(())
  }
}
