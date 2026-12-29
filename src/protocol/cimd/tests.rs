//! `test(cimd_)` suite: strict CIMD fetch/validation rules (offline except
//! the cache round-trip, which uses the shared compose Redis).

use std::{
  collections::HashSet,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

use serde_json::{Value, json};

use super::{
  CimdAuthMethod, CimdDocument, CimdError, CimdFetcher, CimdLimits, CimdValidation, ValidatedCimd,
  acquire_lock, boxed, cache_key, effective_cache_ttl_secs, fetch_document, get_cached,
  invalid_cache_key, lock_key, negative_cache_key, put_cached, release_lock, resolve, ssrf_fetcher,
  validate_client_id_url, validate_document,
};
use crate::{
  config::DurabilityMode,
  error::{AppError, OAuthErrorCode},
  protocol::ssrf::CacheControl,
  state::RedisConn,
  store::{Store, sha256_hex},
};

/// This suite's error type (no `unwrap`/`expect` under the deny lints).
type TestResult = Result<(), TestError>;

/// Test scaffolding failures.
#[derive(Debug, thiserror::Error)]
enum TestError {
  /// An assertion observed an unexpected value.
  #[error("unexpected test value: {0}")]
  Unexpected(String),
}

/// A minimal store handle for the direct resolve tests (token prefix only).
fn store_for(prefix: &str) -> Store {
  Store::from_parts(
    prefix.to_owned(),
    "oauth:{rl}:test".to_owned(),
    DurabilityMode::WaitAof,
  )
}

/// The enabled scope catalog used by the validation tests.
fn scopes() -> HashSet<String> {
  ["profile", "email"]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Build a document value; callers override one member per test.
fn document_value(client_id: &str, redirect_uris: &[&str]) -> Value {
  json!({
    "client_id": client_id,
    "redirect_uris": redirect_uris,
    "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code"],
    "scope": "profile",
  })
}

/// Parse a test document.
fn parse(value: Value) -> Result<CimdDocument, TestError> {
  serde_json::from_value(value)
    .map_err(|error| TestError::Unexpected(format!("document parse: {error}")))
}

/// Parse and validate one document, requiring acceptance.
fn expect_ok(
  client_id: &str,
  value: Value,
  enabled_scopes: &HashSet<String>,
  allow_localhost: bool,
) -> Result<ValidatedCimd, TestError> {
  let document = parse(value)?;
  validate_document(
    client_id,
    &document,
    &CimdValidation {
      enabled_scopes,
      allow_localhost,
    },
  )
  .map_err(|error| TestError::Unexpected(format!("{client_id}: rejected ({error})")))
}

/// Parse and validate one document, requiring rejection; returns the error.
fn expect_err(
  client_id: &str,
  value: Value,
  enabled_scopes: &HashSet<String>,
  allow_localhost: bool,
) -> Result<CimdError, TestError> {
  let document = parse(value)?;
  match validate_document(
    client_id,
    &document,
    &CimdValidation {
      enabled_scopes,
      allow_localhost,
    },
  ) {
    Ok(_) => Err(TestError::Unexpected(format!("{client_id}: accepted"))),
    Err(error) => Ok(error),
  }
}

/// The guarded fetcher rejects special-use and private IP literals before any
/// connection is attempted (no DNS, no network I/O).
#[tokio::test]
async fn cimd_rejects_special_use_ip() -> TestResult {
  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 60,
    cache_max_secs: 900,
  };
  for url in [
    "https://127.0.0.1/cimd.json",
    "https://10.0.0.1/cimd.json",
    "https://169.254.169.254/latest/meta-data",
    "https://192.168.1.10/cimd.json",
    "https://[::1]/cimd.json",
  ] {
    match fetch_document(url, limits).await {
      Err(CimdError::FetchRejected) => {}
      Err(other) => {
        return Err(TestError::Unexpected(format!("{url}: wrong error {other}")));
      }
      Ok(_) => {
        return Err(TestError::Unexpected(format!(
          "{url}: fetched a blocked target"
        )));
      }
    }
  }
  Ok(())
}

/// Empty, wildcarded, non-http(s), and reserved-response-parameter query
/// redirect URIs are all rejected; the strict redirect matcher is the single
/// authority.
#[test]
fn cimd_rejects_redirect() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";
  for redirects in [
    Vec::<&str>::new(),
    vec!["https://client.example/*"],
    vec!["https://*.client.example/cb"],
    vec!["com.example.app:/cb"],
    vec!["https://client.example/cb?code=1"],
  ] {
    match expect_err(
      client_id,
      document_value(client_id, &redirects),
      &enabled,
      false,
    )? {
      CimdError::InvalidRedirectUri => {}
      other => {
        return Err(TestError::Unexpected(format!(
          "{redirects:?}: wrong error {other}"
        )));
      }
    }
  }
  Ok(())
}

/// A static query on a CIMD redirect URI is allowed (reserved response
/// parameter names are rejected by the previous test).
#[test]
fn cimd_accepts_static_query_redirect() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";
  let value = document_value(client_id, &["https://client.example/cb?tenant=acme"]);
  expect_ok(client_id, value, &enabled, false)?;
  Ok(())
}

/// CIMD §4.1: every shared-secret and mTLS method is rejected; only `none`
/// and `private_key_jwt` are registration-free-safe.
#[test]
fn cimd_rejects_shared_secret_method() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";
  for method in [
    "client_secret_basic",
    "client_secret_post",
    "client_secret_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth",
  ] {
    let mut value = document_value(client_id, &["https://client.example/cb"]);
    value["token_endpoint_auth_method"] = json!(method);
    match expect_err(client_id, value, &enabled, false)? {
      CimdError::UnsupportedAuthMethod => {}
      other => {
        return Err(TestError::Unexpected(format!(
          "{method}: wrong error {other}"
        )));
      }
    }
  }
  Ok(())
}

/// CIMD -03 §5: `private_key_jwt` accepts exactly one of inline `jwks` and a
/// guarded `jwks_uri`; both present or neither present is rejected.
#[test]
fn cimd_accepts_jwks_uri_only_and_rejects_both_or_neither() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";

  let mut remote = document_value(client_id, &["https://client.example/cb"]);
  remote["token_endpoint_auth_method"] = json!("private_key_jwt");
  remote["jwks_uri"] = json!("https://client.example/jwks.json");
  let validated = expect_ok(client_id, remote, &enabled, false)?;
  if validated.token_endpoint_auth_method != CimdAuthMethod::PrivateKeyJwt
    || validated.jwks_uri.as_deref() != Some("https://client.example/jwks.json")
  {
    return Err(TestError::Unexpected(
      "jwks_uri-only: wrong validated principal".to_owned(),
    ));
  }

  let mut missing = document_value(client_id, &["https://client.example/cb"]);
  missing["token_endpoint_auth_method"] = json!("private_key_jwt");
  match expect_err(client_id, missing, &enabled, false)? {
    CimdError::JwksRequired => {}
    other => {
      return Err(TestError::Unexpected(format!(
        "no jwks: wrong error {other}"
      )));
    }
  }

  let mut both = document_value(client_id, &["https://client.example/cb"]);
  both["token_endpoint_auth_method"] = json!("private_key_jwt");
  both["jwks_uri"] = json!("https://client.example/jwks.json");
  both["jwks"] = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": "x", "y": "y" }] });
  match expect_err(client_id, both, &enabled, false)? {
    CimdError::JwksBothPresent => {}
    other => {
      return Err(TestError::Unexpected(format!(
        "both jwks and jwks_uri: wrong error {other}"
      )));
    }
  }

  let mut bad_uri = document_value(client_id, &["https://client.example/cb"]);
  bad_uri["token_endpoint_auth_method"] = json!("private_key_jwt");
  bad_uri["jwks_uri"] = json!("http://client.example/jwks.json");
  match expect_err(client_id, bad_uri, &enabled, false)? {
    CimdError::InvalidJwksUri => {}
    other => {
      return Err(TestError::Unexpected(format!(
        "invalid jwks_uri: wrong error {other}"
      )));
    }
  }

  let mut inline = document_value(client_id, &["https://client.example/cb"]);
  inline["token_endpoint_auth_method"] = json!("private_key_jwt");
  inline["jwks"] = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": "x", "y": "y" }] });
  let validated = expect_ok(client_id, inline, &enabled, false)?;
  if validated.token_endpoint_auth_method != CimdAuthMethod::PrivateKeyJwt {
    return Err(TestError::Unexpected(
      "inline jwks: wrong auth method".to_owned(),
    ));
  }
  Ok(())
}

/// Plaintext `http` is accepted only for a loopback host; a non-loopback host
/// (and `localhost` with the flag off) is rejected while `https` passes.
#[test]
fn cimd_rejects_non_loopback_http() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";
  for uri in ["http://example.com/cb", "http://localhost/cb"] {
    match expect_err(
      client_id,
      document_value(client_id, &[uri]),
      &enabled,
      false,
    )? {
      CimdError::InvalidRedirectUri => {}
      other => {
        return Err(TestError::Unexpected(format!("{uri}: wrong error {other}")));
      }
    }
  }
  // https is always acceptable, and a loopback literal is acceptable even
  // with the `localhost` flag off.
  for uri in [
    "https://client.example/cb",
    "http://127.0.0.1/cb",
    "http://[::1]/cb",
  ] {
    expect_ok(
      client_id,
      document_value(client_id, &[uri]),
      &enabled,
      false,
    )?;
  }
  Ok(())
}

/// RFC 8252 §7.3 loopback: plaintext `http` to `127.0.0.1`/`[::1]` is always
/// accepted; the exact host `localhost` only while `allow_localhost` is on.
#[test]
fn cimd_accepts_loopback_redirect() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";
  for uri in [
    "http://127.0.0.1/cb",
    "http://127.0.0.1:8080/cb",
    "http://[::1]/cb",
    "http://[::1]:9000/cb",
    "http://localhost/cb",
    "http://localhost:3000/cb",
  ] {
    expect_ok(client_id, document_value(client_id, &[uri]), &enabled, true)?;
  }
  for uri in ["http://localhost/cb", "http://localhost:3000/cb"] {
    match expect_err(
      client_id,
      document_value(client_id, &[uri]),
      &enabled,
      false,
    )? {
      CimdError::InvalidRedirectUri => {}
      other => {
        return Err(TestError::Unexpected(format!("{uri}: wrong error {other}")));
      }
    }
  }
  Ok(())
}

/// The document must echo the fetched URL exactly.
#[test]
fn cimd_rejects_invalid_client_id_url_shape() -> TestResult {
  for bad in [
    "https://example.com/",
    "https://example.com",
    "https://example.com/a/../b",
    "https://example.com/a/./b",
    "https://example.com/cb#frag",
    "https://example.com/cb?x=1",
    "https://user@example.com/cb",
    "http://example.com/cb",
    "https://example.com/a\\..\\b",
    "https://example.com/foo\\bar",
    "https://example.com/a b",
  ] {
    match validate_client_id_url(bad) {
      Err(CimdError::InvalidClientIdUrl) => {}
      other => {
        return Err(TestError::Unexpected(format!(
          "{bad} must be rejected, got {other:?}"
        )));
      }
    }
  }
  for good in [
    "https://example.com/client.json",
    "https://example.com/server/mcp-metadata.json",
  ] {
    if let Err(error) = validate_client_id_url(good) {
      return Err(TestError::Unexpected(format!(
        "{good} must be accepted, got {error}"
      )));
    }
  }
  Ok(())
}

/// A backend failure while purging a mismatched document must not be cached
/// as a terminal `invalid_client` marker: repeat resolution keeps surfacing
/// `CimdError::Backend` until the dependency recovers.
#[tokio::test]
async fn cimd_backend_failure_not_cached_as_invalid() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let url = "https://client.invalid/backend-failure.json";
  let mut wrong = document_value(url, &["https://client.invalid/cb"]);
  wrong["client_id"] = json!("https://client.invalid/other.json");
  let document = parse(wrong)?;
  let fetcher: CimdFetcher = Arc::new(move |_url: &str, _limits: CimdLimits| {
    let document = document.clone();
    boxed(async move { Ok(document) })
  });
  // Force the purge's grant-index read/hash pass to fail with WRONGTYPE.
  let poison = format!("{prefix}client_grants:{}", sha256_hex(url.as_bytes()));
  redis::cmd("SET")
    .arg(&poison)
    .arg("not-a-set")
    .arg("EX")
    .arg(60)
    .query_async::<()>(&mut conn)
    .await
    .map_err(|error| TestError::Unexpected(format!("seed poison: {error}")))?;
  let enabled = scopes();
  let validation = CimdValidation {
    enabled_scopes: &enabled,
    allow_localhost: false,
  };
  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 60,
    cache_max_secs: 900,
  };
  let store = store_for(&prefix);
  for _ in 0..2 {
    match resolve(&mut conn, &store, url, &validation, limits, &fetcher).await {
      Err(CimdError::Backend(_)) => {}
      Err(other) => {
        return Err(TestError::Unexpected(format!(
          "backend failure leaked as {other:?}"
        )));
      }
      Ok(_) => {
        return Err(TestError::Unexpected(
          "backend failure resolved successfully".to_owned(),
        ));
      }
    }
    if redis::cmd("EXISTS")
      .arg(invalid_cache_key(&prefix, url))
      .query_async::<bool>(&mut conn)
      .await
      .map_err(|error| TestError::Unexpected(format!("invalid marker check: {error}")))?
    {
      return Err(TestError::Unexpected(
        "backend failure must not write an invalid marker".to_owned(),
      ));
    }
  }
  Ok(())
}

#[test]
fn cimd_rejects_client_id_mismatch() -> TestResult {
  let enabled = scopes();
  let fetched = "https://client.example/cimd.json";
  let document = document_value(
    "https://other.example/cimd.json",
    &["https://other.example/cb"],
  );
  match expect_err(fetched, document, &enabled, false)? {
    CimdError::ClientIdMismatch => Ok(()),
    other => Err(TestError::Unexpected(format!("wrong error {other}"))),
  }
}

/// A validated document is cached under `{state}` `cimd:<sha256>` for 15
/// minutes; `resolve` serves the cached copy without fetching.
#[tokio::test]
async fn cimd_cache_round_trip() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  // `.invalid` never resolves, so a cache miss would fail the fetch.
  let url = "https://client.invalid/cimd.json";
  let document = parse(document_value(url, &["https://client.invalid/cb"]))?;

  let key = cache_key(&prefix, url);
  if !key.starts_with(&prefix) || !key.contains("{state}") || !key.contains("cimd:") {
    return Err(TestError::Unexpected(format!("bad cache key {key}")));
  }
  put_cached(&mut conn, &key, &document, 900)
    .await
    .map_err(|error| TestError::Unexpected(format!("cache write: {error}")))?;
  match get_cached(&mut conn, &key)
    .await
    .map_err(|error| TestError::Unexpected(format!("cache read: {error}")))?
  {
    Some(cached) if cached.client_id == url => {}
    Some(_) => return Err(TestError::Unexpected("cached wrong document".to_owned())),
    None => return Err(TestError::Unexpected("cache miss".to_owned())),
  }

  let enabled = scopes();
  let fetcher = ssrf_fetcher();
  let resolved = resolve(
    &mut conn,
    &store_for(&prefix),
    url,
    &CimdValidation {
      enabled_scopes: &enabled,
      allow_localhost: false,
    },
    CimdLimits {
      max_bytes: 5_120,
      timeout: Duration::from_secs(1),
      cache_min_secs: 60,
      cache_max_secs: 900,
    },
    &fetcher,
  )
  .await
  .map_err(|error| TestError::Unexpected(format!("resolve: {error}")))?;
  if resolved.client_id != url {
    return Err(TestError::Unexpected("resolved wrong client".to_owned()));
  }
  Ok(())
}

/// A still-valid positive cache entry is served even while a stale negative
/// marker exists: the negative cache never masks valid metadata (CIMD §6.1).
#[tokio::test]
async fn cimd_negative_cache_does_not_mask_positive() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  // `.invalid` can never fetch; the positive entry must win over the stale
  // negative marker.
  let url = "https://client.invalid/neg-blocked.json";
  let document = parse(document_value(url, &["https://client.invalid/cb"]))?;
  let key = cache_key(&prefix, url);
  put_cached(&mut conn, &key, &document, 900)
    .await
    .map_err(|error| TestError::Unexpected(format!("cache write: {error}")))?;
  let neg = negative_cache_key(&prefix, url);
  if !neg.starts_with(&prefix) || !neg.contains("cimd:neg:") || neg.contains("client.invalid") {
    return Err(TestError::Unexpected(format!("bad negative key {neg}")));
  }
  redis::cmd("SET")
    .arg(&neg)
    .arg("1")
    .arg("EX")
    .arg(30)
    .query_async::<()>(&mut conn)
    .await
    .map_err(|error| TestError::Unexpected(format!("negative seed: {error}")))?;
  let invalid = invalid_cache_key(&prefix, url);
  redis::cmd("SET")
    .arg(&invalid)
    .arg("metadata")
    .arg("EX")
    .arg(2)
    .query_async::<()>(&mut conn)
    .await
    .map_err(|error| TestError::Unexpected(format!("invalid seed: {error}")))?;
  let enabled = scopes();
  let fetcher = ssrf_fetcher();
  let resolved = resolve(
    &mut conn,
    &store_for(&prefix),
    url,
    &CimdValidation {
      enabled_scopes: &enabled,
      allow_localhost: false,
    },
    CimdLimits {
      max_bytes: 5_120,
      timeout: Duration::from_secs(1),
      cache_min_secs: 60,
      cache_max_secs: 900,
    },
    &fetcher,
  )
  .await
  .map_err(|error| TestError::Unexpected(format!("positive cache masked: {error}")))?;
  if resolved.client_id != url {
    return Err(TestError::Unexpected(
      "negative marker resolved the wrong document".to_owned(),
    ));
  }
  // The valid positive entry survives the negative hit untouched.
  match get_cached(&mut conn, &key)
    .await
    .map_err(|error| TestError::Unexpected(format!("cache read: {error}")))?
  {
    Some(cached) if cached.client_id == url => Ok(()),
    _ => Err(TestError::Unexpected(
      "positive cache must survive a negative hit".to_owned(),
    )),
  }
}

/// An origin-level fetch failure writes the negative key (30 s TTL); a
/// validation failure served from cache never does, so a fixed document is
/// seen immediately.
#[tokio::test]
async fn cimd_fetch_failure_negatively_cached() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let url = "https://client.invalid/neg-write.json";
  let enabled = scopes();
  let fetcher = ssrf_fetcher();
  match resolve(
    &mut conn,
    &store_for(&prefix),
    url,
    &CimdValidation {
      enabled_scopes: &enabled,
      allow_localhost: false,
    },
    CimdLimits {
      max_bytes: 5_120,
      timeout: Duration::from_secs(2),
      cache_min_secs: 60,
      cache_max_secs: 900,
    },
    &fetcher,
  )
  .await
  {
    Err(CimdError::Fetch | CimdError::InvalidJson) => {}
    Err(other) => {
      return Err(TestError::Unexpected(format!(
        "unfetchable origin must fail fetch-side, got {other}"
      )));
    }
    Ok(_) => {
      return Err(TestError::Unexpected(
        "unfetchable origin resolved".to_owned(),
      ));
    }
  }
  let neg = negative_cache_key(&prefix, url);
  let ttl: i64 = redis::cmd("TTL")
    .arg(&neg)
    .query_async(&mut conn)
    .await
    .map_err(|error| TestError::Unexpected(format!("negative ttl: {error}")))?;
  if ttl <= 0 || ttl > 30 {
    return Err(TestError::Unexpected(format!(
      "negative key must carry a 30 s TTL, got {ttl}"
    )));
  }
  Ok(())
}

/// A validation failure served from cache is not negatively cached (no fetch
/// occurred); only a fresh-fetch validation failure writes the 2 s
/// `cimd:invalid:` completion marker. The cached document echoes another URL,
/// so `resolve` reports `ClientIdMismatch` and leaves no negative key behind.
#[tokio::test]
async fn cimd_validation_failure_not_negatively_cached() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let url = "https://client.invalid/neg-nocache.json";
  let wrong = parse(document_value(
    "https://other.invalid/cimd.json",
    &["https://other.invalid/cb"],
  ))?;
  let key = cache_key(&prefix, url);
  put_cached(&mut conn, &key, &wrong, 900)
    .await
    .map_err(|error| TestError::Unexpected(format!("cache write: {error}")))?;
  let enabled = scopes();
  let fetcher = ssrf_fetcher();
  match resolve(
    &mut conn,
    &store_for(&prefix),
    url,
    &CimdValidation {
      enabled_scopes: &enabled,
      allow_localhost: false,
    },
    CimdLimits {
      max_bytes: 5_120,
      timeout: Duration::from_secs(1),
      cache_min_secs: 60,
      cache_max_secs: 900,
    },
    &fetcher,
  )
  .await
  {
    Err(CimdError::ClientIdMismatch) => {}
    Err(other) => {
      return Err(TestError::Unexpected(format!(
        "mismatched cache hit must be ClientIdMismatch, got {other}"
      )));
    }
    Ok(_) => {
      return Err(TestError::Unexpected(
        "mismatched cached document was accepted".to_owned(),
      ));
    }
  }
  let neg = negative_cache_key(&prefix, url);
  let present: bool = redis::cmd("EXISTS")
    .arg(&neg)
    .query_async(&mut conn)
    .await
    .map_err(|error| TestError::Unexpected(format!("negative read: {error}")))?;
  if present {
    return Err(TestError::Unexpected(
      "validation failure must not be negatively cached".to_owned(),
    ));
  }
  Ok(())
}

/// The injected fetcher serves the single fetch: its failure is the resolve
/// failure, and the negative cache blocks a second call (the count stays 1).
#[tokio::test]
async fn cimd_injected_fetcher_failure_is_negatively_cached() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let url = "https://client.invalid/injected-fetch.json";
  let calls = Arc::new(AtomicUsize::new(0));
  let counting = Arc::clone(&calls);
  let fetcher: CimdFetcher = Arc::new(move |_url: &str, _limits: CimdLimits| {
    counting.fetch_add(1, Ordering::SeqCst);
    boxed(async { Err::<CimdDocument, _>(CimdError::Fetch) })
  });
  let enabled = scopes();
  let validation = CimdValidation {
    enabled_scopes: &enabled,
    allow_localhost: false,
  };
  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 60,
    cache_max_secs: 900,
  };
  for _ in 0..2 {
    match resolve(
      &mut conn,
      &store_for(&prefix),
      url,
      &validation,
      limits,
      &fetcher,
    )
    .await
    {
      Err(CimdError::Fetch) => {}
      Err(other) => {
        return Err(TestError::Unexpected(format!(
          "injected failure must be Fetch, got {other}"
        )));
      }
      Ok(_) => {
        return Err(TestError::Unexpected(
          "injected failure resolved".to_owned(),
        ));
      }
    }
  }
  if calls.load(Ordering::SeqCst) != 1 {
    return Err(TestError::Unexpected(format!(
      "negative cache must block the second fetch, saw {} calls",
      calls.load(Ordering::SeqCst)
    )));
  }
  Ok(())
}

/// The single-flight lock is exclusive, ignores a release with the wrong
/// token, and can be reacquired after the owner releases it.
#[tokio::test]
async fn cimd_single_flight_lock_is_exclusive() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let key = lock_key(&prefix, "https://client.invalid/lock.json");
  let ttl = 3_000;
  let Some(token) = acquire_lock(&mut conn, &key, ttl)
    .await
    .map_err(|error| TestError::Unexpected(format!("acquire: {error}")))?
  else {
    return Err(TestError::Unexpected("first acquire must win".to_owned()));
  };
  if acquire_lock(&mut conn, &key, ttl)
    .await
    .map_err(|error| TestError::Unexpected(format!("second acquire: {error}")))?
    .is_some()
  {
    return Err(TestError::Unexpected(
      "a held lock must not be acquired twice".to_owned(),
    ));
  }
  release_lock(&mut conn, &key, "wrong-token")
    .await
    .map_err(|error| TestError::Unexpected(format!("wrong release: {error}")))?;
  if acquire_lock(&mut conn, &key, ttl)
    .await
    .map_err(|error| TestError::Unexpected(format!("reacquire: {error}")))?
    .is_some()
  {
    return Err(TestError::Unexpected(
      "a wrong-token release must not drop the lock".to_owned(),
    ));
  }
  release_lock(&mut conn, &key, &token)
    .await
    .map_err(|error| TestError::Unexpected(format!("owner release: {error}")))?;
  let Some(next) = acquire_lock(&mut conn, &key, ttl)
    .await
    .map_err(|error| TestError::Unexpected(format!("final acquire: {error}")))?
  else {
    return Err(TestError::Unexpected(
      "the owner release must free the lock".to_owned(),
    ));
  };
  release_lock(&mut conn, &key, &next)
    .await
    .map_err(|error| TestError::Unexpected(format!("final release: {error}")))?;
  Ok(())
}

/// Two concurrent cache misses for the same uncached URL both return the
/// document published by the elected fetcher. The `.invalid` host proves
/// neither waiter started a fetch of its own.
#[tokio::test]
async fn cimd_single_flight_waiters_share_one_fetch() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut holder = RedisConn::Single(manager.clone());
  let mut waiter_a = RedisConn::Single(manager.clone());
  let mut waiter_b = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let url = "https://client.invalid/single-flight.json";
  let lock = lock_key(&prefix, url);
  let token = acquire_lock(&mut holder, &lock, 3_000)
    .await
    .map_err(|error| TestError::Unexpected(format!("lock: {error}")))?
    .ok_or_else(|| TestError::Unexpected("lock must be free".to_owned()))?;
  let key = cache_key(&prefix, url);
  let document = parse(document_value(url, &["https://client.invalid/cb"]))?;
  let enabled = scopes();
  let validation = CimdValidation {
    enabled_scopes: &enabled,
    allow_localhost: false,
  };
  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 60,
    cache_max_secs: 900,
  };
  let fetcher = ssrf_fetcher();
  let store = store_for(&prefix);
  let a = resolve(&mut waiter_a, &store, url, &validation, limits, &fetcher);
  let b = resolve(&mut waiter_b, &store, url, &validation, limits, &fetcher);
  let publish = async {
    tokio::time::sleep(Duration::from_millis(100)).await;
    put_cached(&mut holder, &key, &document, 900)
      .await
      .map_err(|error| TestError::Unexpected(format!("cache write: {error}")))?;
    release_lock(&mut holder, &lock, &token)
      .await
      .map_err(|error| TestError::Unexpected(format!("release: {error}")))?;
    Ok::<(), TestError>(())
  };
  let (a_result, b_result, published) = tokio::join!(a, b, publish);
  published?;
  for (label, result) in [("a", a_result), ("b", b_result)] {
    match result {
      Ok(validated) if validated.client_id == url => {}
      Ok(validated) => {
        return Err(TestError::Unexpected(format!(
          "waiter {label} saw the wrong client: {}",
          validated.client_id
        )));
      }
      Err(error) => {
        return Err(TestError::Unexpected(format!(
          "waiter {label} rejected the published document: {error}"
        )));
      }
    }
  }
  Ok(())
}

/// A waiter observes the elected fetcher's negative cache and fails with the
/// same fetch error instead of starting a second fetch.
#[tokio::test]
async fn cimd_single_flight_waiter_observes_negative() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut holder = RedisConn::Single(manager.clone());
  let mut waiter = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let url = "https://client.invalid/single-flight-neg.json";
  let lock = lock_key(&prefix, url);
  let token = acquire_lock(&mut holder, &lock, 3_000)
    .await
    .map_err(|error| TestError::Unexpected(format!("lock: {error}")))?
    .ok_or_else(|| TestError::Unexpected("lock must be free".to_owned()))?;
  let neg = negative_cache_key(&prefix, url);
  let enabled = scopes();
  let validation = CimdValidation {
    enabled_scopes: &enabled,
    allow_localhost: false,
  };
  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 60,
    cache_max_secs: 900,
  };
  let fetcher = ssrf_fetcher();
  let store = store_for(&prefix);
  let waiting = resolve(&mut waiter, &store, url, &validation, limits, &fetcher);
  let publish = async {
    tokio::time::sleep(Duration::from_millis(100)).await;
    redis::cmd("SET")
      .arg(&neg)
      .arg("1")
      .arg("EX")
      .arg(30)
      .query_async::<()>(&mut holder)
      .await
      .map_err(|error| TestError::Unexpected(format!("negative seed: {error}")))?;
    release_lock(&mut holder, &lock, &token)
      .await
      .map_err(|error| TestError::Unexpected(format!("release: {error}")))?;
    Ok::<(), TestError>(())
  };
  let (result, published) = tokio::join!(waiting, publish);
  published?;
  match result {
    Err(CimdError::Fetch) => Ok(()),
    Err(other) => Err(TestError::Unexpected(format!(
      "waiter must observe the elected fetch failure, got {other}"
    ))),
    Ok(_) => Err(TestError::Unexpected(
      "waiter accepted a token the elected fetcher rejected".to_owned(),
    )),
  }
}

/// A fresh-fetch validation failure is short-cached under `cimd:invalid:`
/// with its class marker: a later resolve for the same URL fails fast with
/// the original error class without a network fetch, and the marker TTL is
/// the 2-second completion window.
#[tokio::test]
async fn cimd_invalid_cache_blocks_fetch() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let enabled = scopes();
  for (marker, expected_redirect) in [("metadata", false), ("redirect", true)] {
    let url = format!("https://client.invalid/invalid-cached-{marker}.json");
    let key = invalid_cache_key(&prefix, &url);
    if !key.starts_with(&prefix) || !key.contains("cimd:invalid:") || key.contains("client.invalid")
    {
      return Err(TestError::Unexpected(format!("bad invalid key {key}")));
    }
    redis::cmd("SET")
      .arg(&key)
      .arg(marker)
      .arg("EX")
      .arg(2)
      .query_async::<()>(&mut conn)
      .await
      .map_err(|error| TestError::Unexpected(format!("invalid seed: {error}")))?;
    match resolve(
      &mut conn,
      &store_for(&prefix),
      &url,
      &CimdValidation {
        enabled_scopes: &enabled,
        allow_localhost: false,
      },
      CimdLimits {
        max_bytes: 5_120,
        timeout: Duration::from_secs(1),
        cache_min_secs: 60,
        cache_max_secs: 900,
      },
      &ssrf_fetcher(),
    )
    .await
    {
      Err(CimdError::InvalidRedirectUri) if expected_redirect => {}
      Err(CimdError::InvalidJson) if !expected_redirect => {}
      Err(other) => {
        return Err(TestError::Unexpected(format!(
          "{marker}-cache hit must replay its class, got {other}"
        )));
      }
      Ok(_) => {
        return Err(TestError::Unexpected(
          "invalid-cache hit fetched or accepted a document".to_owned(),
        ));
      }
    }
    let ttl: i64 = redis::cmd("TTL")
      .arg(&key)
      .query_async(&mut conn)
      .await
      .map_err(|error| TestError::Unexpected(format!("invalid ttl: {error}")))?;
    if ttl <= 0 || ttl > 2 {
      return Err(TestError::Unexpected(format!(
        "invalid key must carry a 2 s TTL, got {ttl}"
      )));
    }
  }
  Ok(())
}

/// CIMD -03 §5: the plural member is primary, intersected with the supported
/// set; the singular must be a member when both are present.
#[test]
fn cimd_plural_auth_methods_select_supported_method() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";
  let jwks = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": "x", "y": "y" }] });

  let mut plural_private = document_value(client_id, &["https://client.example/cb"]);
  plural_private
    .as_object_mut()
    .map(|object| object.remove("token_endpoint_auth_method"));
  plural_private["token_endpoint_auth_methods_supported"] = json!(["private_key_jwt"]);
  match expect_err(client_id, plural_private.clone(), &enabled, false)? {
    CimdError::JwksRequired => {}
    other => {
      return Err(TestError::Unexpected(format!(
        "plural private_key_jwt without jwks: {other}"
      )));
    }
  }
  plural_private["jwks"] = jwks.clone();
  let validated = expect_ok(client_id, plural_private, &enabled, false)?;
  if validated.token_endpoint_auth_method != CimdAuthMethod::PrivateKeyJwt {
    return Err(TestError::Unexpected(
      "plural private_key_jwt must be confidential".to_owned(),
    ));
  }

  let mut only_secret = document_value(client_id, &["https://client.example/cb"]);
  only_secret
    .as_object_mut()
    .map(|object| object.remove("token_endpoint_auth_method"));
  only_secret["token_endpoint_auth_methods_supported"] = json!(["client_secret_basic"]);
  match expect_err(client_id, only_secret, &enabled, false)? {
    CimdError::UnsupportedAuthMethod => {}
    other => {
      return Err(TestError::Unexpected(format!(
        "plural shared-secret only: {other}"
      )));
    }
  }

  let mut both = document_value(client_id, &["https://client.example/cb"]);
  both
    .as_object_mut()
    .map(|object| object.remove("token_endpoint_auth_method"));
  both["token_endpoint_auth_methods_supported"] = json!(["none", "private_key_jwt"]);
  both["jwks"] = jwks.clone();
  let validated = expect_ok(client_id, both, &enabled, false)?;
  if validated.token_endpoint_auth_method != CimdAuthMethod::PrivateKeyJwt {
    return Err(TestError::Unexpected(
      "plural none+private_key_jwt must select private_key_jwt".to_owned(),
    ));
  }

  let mut neither = document_value(client_id, &["https://client.example/cb"]);
  neither
    .as_object_mut()
    .map(|object| object.remove("token_endpoint_auth_method"));
  let validated = expect_ok(client_id, neither, &enabled, false)?;
  if validated.token_endpoint_auth_method != CimdAuthMethod::None {
    return Err(TestError::Unexpected(
      "neither auth member must mean none".to_owned(),
    ));
  }

  let mut mismatch = document_value(client_id, &["https://client.example/cb"]);
  mismatch["token_endpoint_auth_method"] = json!("none");
  mismatch["token_endpoint_auth_methods_supported"] = json!(["private_key_jwt"]);
  mismatch["jwks"] = jwks;
  match expect_err(client_id, mismatch, &enabled, false)? {
    CimdError::UnsupportedAuthMethod => {}
    other => {
      return Err(TestError::Unexpected(format!(
        "singular outside plural: {other}"
      )));
    }
  }
  Ok(())
}

/// CIMD -03 §6: grant_types and response_types are intersected with what the
/// server supports; an empty intersection is terminal.
#[test]
fn cimd_intersects_grant_and_response_types() -> TestResult {
  let enabled = scopes();
  let client_id = "https://client.example/cimd.json";
  for value in [json!(null), json!(["code"]), json!(["code", "token"])] {
    let mut document = document_value(client_id, &["https://client.example/cb"]);
    if value == json!(null) {
      document
        .as_object_mut()
        .map(|object| object.remove("response_types"));
    } else {
      document["response_types"] = value.clone();
    }
    expect_ok(client_id, document, &enabled, false)?;
  }
  for response_types in [json!([]), json!(["token"]), json!(["id_token"])] {
    let mut document = document_value(client_id, &["https://client.example/cb"]);
    document["response_types"] = response_types;
    match expect_err(client_id, document, &enabled, false)? {
      CimdError::UnsupportedResponseType => {}
      other => {
        return Err(TestError::Unexpected(format!(
          "bad response_types: {other}"
        )));
      }
    }
  }

  let mut extra_grant = document_value(client_id, &["https://client.example/cb"]);
  extra_grant["grant_types"] = json!(["authorization_code", "client_credentials"]);
  let validated = expect_ok(client_id, extra_grant, &enabled, false)?;
  if validated.grant_types != vec!["authorization_code".to_owned()] {
    return Err(TestError::Unexpected(
      "grant intersection must keep authorization_code only".to_owned(),
    ));
  }
  let mut unsupported_grant = document_value(client_id, &["https://client.example/cb"]);
  unsupported_grant["grant_types"] = json!(["client_credentials"]);
  match expect_err(client_id, unsupported_grant, &enabled, false)? {
    CimdError::UnsupportedGrantType => {}
    other => {
      return Err(TestError::Unexpected(format!("unsupported grant: {other}")));
    }
  }
  Ok(())
}

/// CIMD -03 §6.1/§6.2: transient failures are retryable 503s, terminal
/// failures are invalid_client, and the cache TTL honors Cache-Control clamped
/// to the configured bounds.
#[test]
fn cimd_error_mapping_and_cache_ttl_bounds() -> TestResult {
  if AppError::from(CimdError::Fetch).code() != OAuthErrorCode::TemporarilyUnavailable {
    return Err(TestError::Unexpected(
      "transient fetch must be temporarily_unavailable".to_owned(),
    ));
  }
  for terminal in [
    CimdError::FetchRejected,
    CimdError::InvalidJson,
    CimdError::ClientIdMismatch,
    CimdError::UnsupportedAuthMethod,
    CimdError::JwksRequired,
    CimdError::JwksBothPresent,
    CimdError::InvalidJwksUri,
    CimdError::InvalidRedirectUri,
    CimdError::UnsupportedGrantType,
    CimdError::UnsupportedResponseType,
    CimdError::UnknownScope,
    CimdError::InvalidClientIdUrl,
  ] {
    if AppError::from(terminal).code() != OAuthErrorCode::InvalidClient {
      return Err(TestError::Unexpected(
        "terminal CIMD failure must map to invalid_client".to_owned(),
      ));
    }
  }

  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 60,
    cache_max_secs: 900,
  };
  let cases = [
    (
      CacheControl {
        no_store: false,
        no_cache: false,
        max_age_secs: Some(86_400),
      },
      900,
    ),
    (
      CacheControl {
        no_store: false,
        no_cache: false,
        max_age_secs: Some(1),
      },
      60,
    ),
    (
      CacheControl {
        no_store: false,
        no_cache: false,
        max_age_secs: Some(0),
      },
      0,
    ),
    (
      CacheControl {
        no_store: false,
        no_cache: false,
        max_age_secs: None,
      },
      900,
    ),
    (
      CacheControl {
        no_store: true,
        no_cache: false,
        max_age_secs: Some(300),
      },
      0,
    ),
    (
      CacheControl {
        no_store: false,
        no_cache: true,
        max_age_secs: Some(300),
      },
      0,
    ),
  ];
  for (cache, expected) in cases {
    if effective_cache_ttl_secs(cache, limits) != expected {
      return Err(TestError::Unexpected(format!(
        "cache {cache:?} must clamp to {expected}"
      )));
    }
  }
  Ok(())
}

/// Inverted cache bounds must not panic in the public `CimdLimits` API:
/// they collapse to the maximum bound.
#[test]
fn cimd_inverted_cache_bounds_do_not_panic() -> TestResult {
  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 900,
    cache_max_secs: 60,
  };
  let cache = CacheControl {
    no_store: false,
    no_cache: false,
    max_age_secs: Some(300),
  };
  if effective_cache_ttl_secs(cache, limits) != 60 {
    return Err(TestError::Unexpected(
      "inverted bounds must clamp to max without panicking".to_owned(),
    ));
  }
  Ok(())
}

/// CIMD -03 §4.5/§6.2: the cache key derives only from the byte-for-byte
/// Client Identifier URL (plus the state prefix), never headers/cookies/user.
#[test]
fn cimd_cache_key_is_url_only() -> TestResult {
  let prefix = "oauth:{state}:";
  let url = "https://client.example/cimd.json";
  let expected = format!("{prefix}cimd:{}", sha256_hex(url.as_bytes()));
  if cache_key(prefix, url) != expected {
    return Err(TestError::Unexpected(
      "cache key must be sha256 of the URL under the state prefix".to_owned(),
    ));
  }
  if cache_key(prefix, url) == cache_key(prefix, "https://client.example/CIMD.json") {
    return Err(TestError::Unexpected(
      "cache key must preserve URL byte case".to_owned(),
    ));
  }
  if cache_key(prefix, url).contains(url) {
    return Err(TestError::Unexpected(
      "cache key must not contain the raw URL".to_owned(),
    ));
  }
  Ok(())
}

/// The document cache TTL written to Redis is the Clamp from Cache-Control:
/// an origin advertising a year cannot pin the document beyond
/// `cimd_cache_max_secs`, and a no-store document is not cached at all.
#[tokio::test]
async fn cimd_resolve_clamps_persisted_cache_ttl() -> TestResult {
  let manager = crate::test_support::redis_manager()
    .await
    .map_err(|error| TestError::Unexpected(format!("shared redis: {error}")))?;
  let mut conn = RedisConn::Single(manager);
  let (prefix, _ratelimit) = crate::test_support::unique_prefixes();
  let url = "https://client.invalid/ttl.json";
  let mut document = parse(document_value(url, &["https://client.invalid/cb"]))?;
  document.cache_ttl_secs = Some(86_400);
  let fetcher: CimdFetcher = Arc::new(move |_url: &str, _limits: CimdLimits| {
    let document = document.clone();
    boxed(async move { Ok(document) })
  });
  let enabled = scopes();
  let limits = CimdLimits {
    max_bytes: 5_120,
    timeout: Duration::from_secs(1),
    cache_min_secs: 60,
    cache_max_secs: 900,
  };
  let store = store_for(&prefix);
  resolve(
    &mut conn,
    &store,
    url,
    &CimdValidation {
      enabled_scopes: &enabled,
      allow_localhost: false,
    },
    limits,
    &fetcher,
  )
  .await
  .map_err(|error| TestError::Unexpected(format!("resolve: {error}")))?;
  let ttl: i64 = redis::cmd("TTL")
    .arg(cache_key(&prefix, url))
    .query_async(&mut conn)
    .await
    .map_err(|error| TestError::Unexpected(format!("ttl: {error}")))?;
  if ttl <= 0 || ttl > 900 {
    return Err(TestError::Unexpected(format!(
      "persisted TTL must be clamped <= 900, got {ttl}"
    )));
  }
  Ok(())
}
