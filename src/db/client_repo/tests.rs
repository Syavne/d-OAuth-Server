//! `test(client_repo)` — real-Postgres tests for `db::client_repo`.
//!
//! Covers encrypted CRUD round-trips, secret verification, the active/deactivated
//! projection rules, the metadata allowlist, the redirect/scope rules, and
//! registration-token hash storage. Every test gets a fresh migrated database
//! from [`crate::db::test_support`].

use secrecy::SecretString;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use super::{Client, ClientMetadata, NewClient, TokenEndpointAuthMethod};
use super::{deactivate, find_active_by_client_id, find_by_id, insert, list};
use super::{redirect_uri_allowed, registration_token_hash, rotate_secret_hash, scope_allowed};
use super::{set_registration_token_hash, update_metadata, verify_secret};
use crate::crypto::secret::{Argon2Params, hash_secret};
use crate::db::redirect_repo;
use crate::db::test_support::{TestError, migrated_pool};
use crate::error::{AppError, OAuthErrorCode};
use crate::keys::{KeyId, KeyRing};

/// Test PII key ring for the encrypted client projection.
fn test_keys() -> Result<KeyRing, TestError> {
  Ok(KeyRing::from_parts(
    vec![(
      KeyId::new("v1"),
      SecretString::from("client-repo-test-pepper"),
    )],
    vec![(
      KeyId::new("v1"),
      SecretString::from("client-repo-test-totp"),
    )],
    vec![(KeyId::new("v1"), SecretString::from("client-repo-test-pii"))],
  )?)
}

/// Low-cost Argon2id parameters keep the tests fast.
fn params() -> Result<Argon2Params, TestError> {
  Ok(Argon2Params::new(8, 1, 1, 32)?)
}

/// A minimal confidential-client fixture with a hashed secret.
fn confidential(client_id: &str) -> NewClient {
  NewClient {
    id: Uuid::new_v4(),
    client_id: client_id.to_owned(),
    client_secret_hash: None,
    client_secret_expires_at: None,
    client_name: "Test Client".to_owned(),
    grant_types: vec!["authorization_code".to_owned()],
    response_types: vec!["code".to_owned()],
    scope: "api:read api:write".to_owned(),
    token_endpoint_auth_method: "client_secret_basic".to_owned(),
    jwks: None,
    jwks_uri: None,
    tls_client_auth_subject_dn: None,
    tls_client_auth_cert_thumbprint: None,
    request_uris: None,
    contacts: None,
    software_id: None,
    dpop_bound_access_tokens: false,
    access_token_format: "opaque".to_owned(),
    registration_access_token_hash: None,
  }
}

/// Hash a secret with the fast test parameters.
fn hashed(secret: &str) -> Result<String, TestError> {
  Ok(hash_secret(secret, &params()?)?)
}

/// Insert a scope catalog row.
async fn insert_scope(pool: &PgPool, name: &str, enabled: bool) -> Result<(), sqlx::Error> {
  sqlx::query(
    "INSERT INTO scopes (name, description, enabled, created_at, updated_at) \
     VALUES ($1, '', $2, now(), now())",
  )
  .bind(name)
  .bind(enabled)
  .execute(pool)
  .await
  .map(|_| ())
}

/// Insert + find by both keys round-trips the full metadata projection.
#[tokio::test]
async fn client_repo_insert_and_find_round_trip() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let mut new = confidential("client-round-trip");
  new.client_secret_hash = Some(hashed("s3cret")?);
  new.jwks = Some(json!({"keys": []}));
  new.jwks_uri = Some("https://app.example.test/jwks".to_owned());
  new.contacts = Some(json!(["ops@example.test"]));
  new.software_id = Some("sw-1".to_owned());
  new.request_uris = Some(json!(["https://app.example.test/request"]));
  new.tls_client_auth_subject_dn = Some("CN=round-trip, O=Example".to_owned());
  new.tls_client_auth_cert_thumbprint = Some("round-trip-thumb".to_owned());

  let created = insert(&pool, &keys, &new).await?;
  assert_eq!(created.client_id, "client-round-trip");
  assert_eq!(created.client_name, "Test Client");
  assert!(created.active);
  assert_eq!(created.grant_types, vec!["authorization_code".to_owned()]);
  assert_eq!(created.scope, "api:read api:write");
  assert_eq!(created.jwks, Some(json!({"keys": []})));
  assert_eq!(
    created.jwks_uri.as_deref(),
    Some("https://app.example.test/jwks")
  );
  assert_eq!(created.contacts, Some(json!(["ops@example.test"])));
  assert_eq!(
    created.request_uris,
    Some(json!(["https://app.example.test/request"]))
  );
  assert_eq!(created.software_id.as_deref(), Some("sw-1"));
  assert_eq!(
    created.tls_client_auth_subject_dn.as_deref(),
    Some("CN=round-trip, O=Example")
  );
  assert_eq!(
    created.tls_client_auth_cert_thumbprint.as_deref(),
    Some("round-trip-thumb")
  );

  // Encrypt-only: ciphertext + blind indexes set (legacy plaintext columns
  // are dropped by the contract migration).
  let at_rest = sqlx::query(
    "SELECT client_name_enc, contacts_enc, jwks_uri_enc, \
       tls_client_auth_subject_dn_enc, tls_client_auth_subject_dn_index, \
       tls_client_auth_cert_thumbprint_enc, tls_client_auth_cert_thumbprint_index \
     FROM oauth_clients WHERE client_id = 'client-round-trip'",
  )
  .fetch_one(&pool)
  .await?;
  use sqlx::Row as _;
  let name_enc: Option<Vec<u8>> = at_rest.try_get("client_name_enc")?;
  assert!(name_enc.is_some());
  assert!(
    at_rest
      .try_get::<Option<Vec<u8>>, _>("contacts_enc")?
      .is_some()
  );
  assert!(
    at_rest
      .try_get::<Option<Vec<u8>>, _>("jwks_uri_enc")?
      .is_some()
  );
  assert!(
    at_rest
      .try_get::<Option<Vec<u8>>, _>("tls_client_auth_subject_dn_enc")?
      .is_some()
  );
  assert!(
    at_rest
      .try_get::<Option<String>, _>("tls_client_auth_subject_dn_index")?
      .is_some()
  );
  assert!(
    at_rest
      .try_get::<Option<Vec<u8>>, _>("tls_client_auth_cert_thumbprint_enc")?
      .is_some()
  );
  assert!(
    at_rest
      .try_get::<Option<String>, _>("tls_client_auth_cert_thumbprint_index")?
      .is_some()
  );
  // Ciphertext never embeds the cleartext.
  let enc = name_enc.ok_or("missing client_name_enc")?;
  assert!(
    !enc
      .windows("Test Client".len())
      .any(|window| window == b"Test Client")
  );

  let by_client_id = find_active_by_client_id(&pool, &keys, "client-round-trip").await?;
  assert_eq!(by_client_id, Some(created.clone()));
  let by_id = find_by_id(&pool, &keys, created.id).await?;
  assert_eq!(by_id, Some(created.clone()));

  let listed = list(&pool, &keys, false).await?;
  assert!(listed.iter().any(|client| client.id == created.id));

  // Unknown keys resolve to None, not an error.
  assert_eq!(find_active_by_client_id(&pool, &keys, "nope").await?, None);
  assert_eq!(find_by_id(&pool, &keys, Uuid::new_v4()).await?, None);
  Ok(())
}

/// A deactivated client is hidden from active lookups and the active list but
/// still visible by id / with `include_inactive`.
#[tokio::test]
async fn client_repo_deactivated_client_is_hidden() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let created = insert(&pool, &keys, &confidential("client-gone")).await?;

  assert!(deactivate(&pool, "client-gone").await?);
  // A second deactivate changes nothing.
  assert!(!deactivate(&pool, "client-gone").await?);

  assert_eq!(
    find_active_by_client_id(&pool, &keys, "client-gone").await?,
    None
  );
  let by_id = find_by_id(&pool, &keys, created.id).await?;
  assert!(matches!(&by_id, Some(client) if !client.active));
  assert!(
    !list(&pool, &keys, false)
      .await?
      .iter()
      .any(|client| client.client_id == "client-gone")
  );
  assert!(
    list(&pool, &keys, true)
      .await?
      .iter()
      .any(|client| client.client_id == "client-gone")
  );
  Ok(())
}

/// Secret verification: correct true, wrong false, unknown/public None.
#[tokio::test]
async fn client_repo_verify_secret() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let mut client = confidential("client-secret");
  client.client_secret_hash = Some(hashed("correct-horse")?);
  insert(&pool, &keys, &client).await?;

  assert_eq!(
    verify_secret(&pool, "client-secret", "correct-horse").await?,
    Some(true)
  );
  assert_eq!(
    verify_secret(&pool, "client-secret", "wrong").await?,
    Some(false)
  );
  assert_eq!(verify_secret(&pool, "unknown", "whatever").await?, None);

  // A public client has no stored hash, so it cannot be secret-authenticated.
  let mut public = confidential("client-public");
  public.token_endpoint_auth_method = "none".to_owned();
  insert(&pool, &keys, &public).await?;
  assert_eq!(
    verify_secret(&pool, "client-public", "anything").await?,
    None
  );

  // Rotation invalidates the old secret and accepts the new one.
  assert!(rotate_secret_hash(&pool, "client-secret", &hashed("rotated")?, None).await?);
  assert_eq!(
    verify_secret(&pool, "client-secret", "correct-horse").await?,
    Some(false)
  );
  assert_eq!(
    verify_secret(&pool, "client-secret", "rotated").await?,
    Some(true)
  );

  // A deactivated client is no longer verifiable.
  assert!(deactivate(&pool, "client-secret").await?);
  assert_eq!(
    verify_secret(&pool, "client-secret", "rotated").await?,
    None
  );
  // A lost-race rotation on an inactive row changes nothing.
  assert!(!rotate_secret_hash(&pool, "client-secret", &hashed("late")?, None).await?);

  // A concurrent auth-method switch to a non-secret method refuses the hash.
  let switched = confidential("client-switched");
  insert(&pool, &keys, &switched).await?;
  sqlx::query(
    "UPDATE oauth_clients SET token_endpoint_auth_method = 'private_key_jwt' \
     WHERE client_id = $1",
  )
  .bind("client-switched")
  .execute(&pool)
  .await?;
  assert!(!rotate_secret_hash(&pool, "client-switched", &hashed("late")?, None).await?);
  let stored_hash: Option<String> =
    sqlx::query_scalar("SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1")
      .bind("client-switched")
      .fetch_one(&pool)
      .await?;
  assert!(
    stored_hash.is_none(),
    "a non-secret client must not get a hash"
  );
  Ok(())
}

/// Metadata updates only touch the allowlist and preserve identity/secret.
#[tokio::test]
async fn client_repo_update_metadata_allowlist() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let mut new = confidential("client-update");
  new.client_secret_hash = Some(hashed("keep-me")?);
  let created = insert(&pool, &keys, &new).await?;

  let meta = ClientMetadata {
    client_name: "Renamed".to_owned(),
    grant_types: vec!["client_credentials".to_owned()],
    response_types: vec!["token".to_owned()],
    scope: "api:admin".to_owned(),
    token_endpoint_auth_method: "private_key_jwt".to_owned(),
    jwks: Some(json!({"keys": [{"kty": "EC"}]})),
    jwks_uri: Some("https://app.example.test/jwks".to_owned()),
    tls_client_auth_subject_dn: Some("CN=client-update".to_owned()),
    tls_client_auth_cert_thumbprint: Some("abc123".to_owned()),
    request_uris: Some(json!(["https://app.example.test/r"])),
    contacts: Some(json!(["soc@example.test"])),
    software_id: Some("sw-2".to_owned()),
    dpop_bound_access_tokens: true,
  };
  let updated = update_metadata(&pool, &keys, "client-update", &meta).await?;
  let updated = updated.ok_or("update returned None")?;
  assert_eq!(updated.id, created.id);
  assert_eq!(updated.client_name, "Renamed");
  assert_eq!(updated.scope, "api:admin");
  assert_eq!(updated.contacts, Some(json!(["soc@example.test"])));
  assert_eq!(
    updated.request_uris,
    Some(json!(["https://app.example.test/r"]))
  );
  assert_eq!(updated.software_id.as_deref(), Some("sw-2"));
  assert_eq!(
    updated.tls_client_auth_subject_dn.as_deref(),
    Some("CN=client-update")
  );
  assert_eq!(
    updated.tls_client_auth_cert_thumbprint.as_deref(),
    Some("abc123")
  );
  assert_eq!(
    updated.jwks_uri.as_deref(),
    Some("https://app.example.test/jwks")
  );
  assert_eq!(
    updated.auth_method()?,
    TokenEndpointAuthMethod::PrivateKeyJwt
  );

  // Identity and secret survived the metadata write.
  assert_eq!(
    verify_secret(&pool, "client-update", "keep-me").await?,
    Some(true)
  );
  assert!(
    update_metadata(&pool, &keys, "missing", &meta)
      .await?
      .is_none()
  );
  Ok(())
}

/// Attached+enabled sealed redirect URIs and registered+enabled scopes are
/// allowed.
#[tokio::test]
async fn client_repo_redirect_and_scope_rules() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  insert(&pool, &keys, &confidential("client-rules")).await?;
  insert_scope(&pool, "api:read", true).await?;
  insert_scope(&pool, "api:disabled", false).await?;

  // Encrypt-only catalog row: `uri_enc` + `uri_index`, plaintext `uri` blanked.
  let (sealed, _) = redirect_repo::upsert(
    &pool,
    &keys,
    &redirect_repo::NewRedirectUri {
      id: Uuid::new_v4(),
      uri: "https://app.example.test/cb",
      kind: redirect_repo::RedirectKind::Authorize,
      description: "",
      created_by: None,
    },
  )
  .await?;
  redirect_repo::attach(&pool, "client-rules", sealed.id, None).await?;

  // Only the sealed attached row matches.
  assert!(redirect_uri_allowed(&pool, &keys, "client-rules", "https://app.example.test/cb").await?);

  // An unknown URI, and an enabled-but-unattached catalog URI, do not match.
  let _ = redirect_repo::upsert(
    &pool,
    &keys,
    &redirect_repo::NewRedirectUri {
      id: Uuid::new_v4(),
      uri: "https://unattached.example.test/cb",
      kind: redirect_repo::RedirectKind::Authorize,
      description: "",
      created_by: None,
    },
  )
  .await?;
  assert!(
    !redirect_uri_allowed(&pool, &keys, "client-rules", "https://evil.example.test/cb").await?
  );
  assert!(
    !redirect_uri_allowed(
      &pool,
      &keys,
      "client-rules",
      "https://unattached.example.test/cb"
    )
    .await?
  );

  // Disabling the sealed catalog entry removes it from the effective set.
  redirect_repo::disable(&pool, &keys, sealed.id).await?;
  assert!(
    !redirect_uri_allowed(&pool, &keys, "client-rules", "https://app.example.test/cb").await?
  );

  // Scope must be registered by the client AND enabled in the catalog.
  assert!(scope_allowed(&pool, "client-rules", "api:read").await?);
  assert!(!scope_allowed(&pool, "client-rules", "api:write").await?);
  assert!(!scope_allowed(&pool, "client-rules", "api:disabled").await?);
  assert!(!scope_allowed(&pool, "client-rules", "unknown").await?);
  assert!(!scope_allowed(&pool, "client-absent", "api:read").await?);
  Ok(())
}

/// The registration-access-token hash is stored and rotated, never returned by
/// the metadata projection.
#[tokio::test]
async fn client_repo_registration_token_hash() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let mut new = confidential("client-reg");
  new.registration_access_token_hash = Some("v1.initial".to_owned());
  let created = insert(&pool, &keys, &new).await?;

  assert_eq!(
    registration_token_hash(&pool, "client-reg")
      .await?
      .as_deref(),
    Some("v1.initial")
  );
  assert!(set_registration_token_hash(&pool, "client-reg", "v2.rotated").await?);
  assert_eq!(
    registration_token_hash(&pool, "client-reg")
      .await?
      .as_deref(),
    Some("v2.rotated")
  );
  assert_eq!(registration_token_hash(&pool, "nope").await?, None);

  // The projection type carries no hash field at all; this is compile-time.
  let _: &Client = &created;
  Ok(())
}

/// A duplicate mTLS identity is rejected with the payload-free typed error,
/// which renders `invalid_client_metadata` (400) — never a 500.
#[tokio::test]
async fn client_repo_tls_identity_index_unique() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let mut first = confidential("client-tls-a");
  first.tls_client_auth_subject_dn = Some("CN=alpha, O=Example".to_owned());
  first.tls_client_auth_cert_thumbprint = Some("thumb-alpha".to_owned());
  insert(&pool, &keys, &first).await?;

  // A distinct identity inserts cleanly.
  let mut other = confidential("client-tls-b");
  other.tls_client_auth_subject_dn = Some("CN=beta, O=Example".to_owned());
  other.tls_client_auth_cert_thumbprint = Some("thumb-beta".to_owned());
  insert(&pool, &keys, &other).await?;

  // A duplicate subject DN is rejected without any identity payload.
  let mut dupe_dn = confidential("client-tls-dupe-dn");
  dupe_dn.tls_client_auth_subject_dn = Some("CN=alpha, O=Example".to_owned());
  let error = match insert(&pool, &keys, &dupe_dn).await {
    Ok(_) => return Err("duplicate subject DN accepted".into()),
    Err(error) => error,
  };
  assert!(matches!(error, AppError::DuplicateClientIdentity));
  assert_eq!(error.code(), OAuthErrorCode::InvalidClientMetadata);
  assert_eq!(error.status(), axum::http::StatusCode::BAD_REQUEST);
  assert!(!format!("{error:?}").contains("CN=alpha"));

  // A duplicate thumbprint is rejected the same way.
  let mut dupe_thumb = confidential("client-tls-dupe-thumb");
  dupe_thumb.tls_client_auth_cert_thumbprint = Some("thumb-alpha".to_owned());
  let error = match insert(&pool, &keys, &dupe_thumb).await {
    Ok(_) => return Err("duplicate thumbprint accepted".into()),
    Err(error) => error,
  };
  assert!(matches!(error, AppError::DuplicateClientIdentity));
  assert_eq!(error.code(), OAuthErrorCode::InvalidClientMetadata);
  Ok(())
}

/// Encrypt-only metadata round-trips through `_enc`/`_index`; plaintext
/// columns stay NULL and the indexes match the active PII key.
#[tokio::test]
async fn client_repo_encrypt_only_metadata_round_trip() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let mut new = confidential("client-encrypt-only");
  new.client_name = "Encrypt Only Client".to_owned();
  new.jwks_uri = Some("https://encrypt.example.test/jwks".to_owned());
  new.contacts = Some(json!(["ops@encrypt.example.test"]));
  new.request_uris = Some(json!(["https://encrypt.example.test/request"]));
  new.software_id = Some("sw-encrypt".to_owned());
  new.tls_client_auth_subject_dn = Some("CN=encrypt-only, O=Example".to_owned());
  new.tls_client_auth_cert_thumbprint = Some("encrypt-only-thumb".to_owned());

  let created = insert(&pool, &keys, &new).await?;
  assert_eq!(created.client_name, "Encrypt Only Client");
  assert_eq!(
    created.jwks_uri.as_deref(),
    Some("https://encrypt.example.test/jwks")
  );
  assert_eq!(created.contacts, Some(json!(["ops@encrypt.example.test"])));
  assert_eq!(
    created.request_uris,
    Some(json!(["https://encrypt.example.test/request"]))
  );
  assert_eq!(created.software_id.as_deref(), Some("sw-encrypt"));
  assert_eq!(
    created.tls_client_auth_subject_dn.as_deref(),
    Some("CN=encrypt-only, O=Example")
  );
  assert_eq!(
    created.tls_client_auth_cert_thumbprint.as_deref(),
    Some("encrypt-only-thumb")
  );

  use sqlx::Row as _;

  use crate::crypto::field::blind_index_active;
  let row = sqlx::query(
    "SELECT client_name_enc, contacts_enc, request_uris_enc, jwks_uri_enc, software_id_enc, \
       tls_client_auth_subject_dn_enc, tls_client_auth_subject_dn_index, \
       tls_client_auth_cert_thumbprint_enc, tls_client_auth_cert_thumbprint_index \
     FROM oauth_clients WHERE client_id = 'client-encrypt-only'",
  )
  .fetch_one(&pool)
  .await?;
  for enc in [
    "client_name_enc",
    "contacts_enc",
    "request_uris_enc",
    "jwks_uri_enc",
    "software_id_enc",
    "tls_client_auth_subject_dn_enc",
    "tls_client_auth_cert_thumbprint_enc",
  ] {
    let value: Option<Vec<u8>> = row.try_get(enc)?;
    assert!(value.is_some(), "{enc} must be sealed");
  }
  assert_eq!(
    row.try_get::<Option<String>, _>("tls_client_auth_subject_dn_index")?,
    Some(blind_index_active(&keys, "CN=encrypt-only, O=Example"))
  );
  assert_eq!(
    row.try_get::<Option<String>, _>("tls_client_auth_cert_thumbprint_index")?,
    Some(blind_index_active(&keys, "encrypt-only-thumb"))
  );

  let found = find_active_by_client_id(&pool, &keys, "client-encrypt-only")
    .await?
    .ok_or("encrypted client missing")?;
  assert_eq!(found.id, created.id);
  assert_eq!(found.client_name, "Encrypt Only Client");

  // Rewriting the client's own unchanged DN/thumbprint is allowed
  // (self-exclusion in the duplicate pre-check).
  let same_identity = ClientMetadata {
    client_name: "Encrypt Only Same".to_owned(),
    grant_types: vec!["authorization_code".to_owned()],
    response_types: vec!["code".to_owned()],
    scope: "api:read api:write".to_owned(),
    token_endpoint_auth_method: "tls_client_auth".to_owned(),
    jwks: None,
    jwks_uri: created.jwks_uri.clone(),
    tls_client_auth_subject_dn: created.tls_client_auth_subject_dn.clone(),
    tls_client_auth_cert_thumbprint: created.tls_client_auth_cert_thumbprint.clone(),
    request_uris: created.request_uris.clone(),
    contacts: created.contacts.clone(),
    software_id: created.software_id.clone(),
    dpop_bound_access_tokens: false,
  };
  let kept = update_metadata(&pool, &keys, "client-encrypt-only", &same_identity)
    .await?
    .ok_or("self-update returned None")?;
  assert_eq!(
    kept.tls_client_auth_subject_dn.as_deref(),
    Some("CN=encrypt-only, O=Example")
  );
  assert_eq!(
    kept.tls_client_auth_cert_thumbprint.as_deref(),
    Some("encrypt-only-thumb")
  );

  let meta = ClientMetadata {
    client_name: "Encrypt Only Updated".to_owned(),
    grant_types: vec!["authorization_code".to_owned()],
    response_types: vec!["code".to_owned()],
    scope: "api:read".to_owned(),
    token_endpoint_auth_method: "private_key_jwt".to_owned(),
    jwks: None,
    jwks_uri: Some("https://encrypt.example.test/jwks-v2".to_owned()),
    tls_client_auth_subject_dn: None,
    tls_client_auth_cert_thumbprint: None,
    request_uris: None,
    contacts: None,
    software_id: None,
    dpop_bound_access_tokens: false,
  };
  let updated = update_metadata(&pool, &keys, "client-encrypt-only", &meta)
    .await?
    .ok_or("encrypted update returned None")?;
  assert_eq!(updated.client_name, "Encrypt Only Updated");
  assert_eq!(
    updated.jwks_uri.as_deref(),
    Some("https://encrypt.example.test/jwks-v2")
  );
  assert_eq!(updated.tls_client_auth_subject_dn, None);
  assert_eq!(updated.tls_client_auth_cert_thumbprint, None);
  assert_eq!(updated.request_uris, None);
  assert_eq!(updated.contacts, None);
  assert_eq!(updated.software_id, None);
  let row = sqlx::query(
    "SELECT client_name_enc, jwks_uri_enc, contacts_enc, request_uris_enc, software_id_enc, \
       tls_client_auth_subject_dn_enc, tls_client_auth_cert_thumbprint_enc, \
       tls_client_auth_subject_dn_index, tls_client_auth_cert_thumbprint_index \
     FROM oauth_clients WHERE client_id = 'client-encrypt-only'",
  )
  .fetch_one(&pool)
  .await?;
  assert!(
    row
      .try_get::<Option<Vec<u8>>, _>("client_name_enc")?
      .is_some()
  );
  assert!(row.try_get::<Option<Vec<u8>>, _>("jwks_uri_enc")?.is_some());
  for enc in [
    "contacts_enc",
    "request_uris_enc",
    "software_id_enc",
    "tls_client_auth_subject_dn_enc",
    "tls_client_auth_cert_thumbprint_enc",
    "tls_client_auth_subject_dn_index",
    "tls_client_auth_cert_thumbprint_index",
  ] {
    let value: Option<Vec<u8>> = if enc.ends_with("_index") {
      row
        .try_get::<Option<String>, _>(enc)?
        .map(String::into_bytes)
    } else {
      row.try_get(enc)?
    };
    assert!(value.is_none(), "{enc} must clear when the metadata clears");
  }
  Ok(())
}

/// A corrupt `client_name_enc` fails closed with `PiiDecrypt` (503), never
/// a 500 and never a plaintext fallback.
#[tokio::test]
async fn client_repo_corrupt_ciphertext_fails_closed() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  insert(&pool, &keys, &confidential("client-corrupt")).await?;

  sqlx::query("UPDATE oauth_clients SET client_name_enc = decode('00', 'hex') WHERE client_id = 'client-corrupt'")
    .execute(&pool)
    .await?;
  let error = match find_active_by_client_id(&pool, &keys, "client-corrupt").await {
    Ok(_) => return Err("corrupt ciphertext read succeeded".into()),
    Err(error) => error,
  };
  assert!(matches!(error, AppError::PiiDecrypt));
  assert_eq!(error.code(), OAuthErrorCode::TemporarilyUnavailable);
  assert_eq!(error.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
  Ok(())
}

/// A NULL required ciphertext on a pre-contract/restored schema still fails
/// closed as `PiiDecrypt` (503), never as a SQLx decode 500.
#[tokio::test]
async fn client_repo_null_required_ciphertext_fails_closed_as_pii_decrypt() -> Result<(), TestError>
{
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  sqlx::query("ALTER TABLE oauth_clients ALTER COLUMN client_name_enc DROP NOT NULL")
    .execute(&pool)
    .await?;
  sqlx::query(
    "INSERT INTO oauth_clients (id, client_id, client_id_issued_at, client_name_enc, \
       grant_types, response_types, scope, token_endpoint_auth_method, active, \
       dpop_bound_access_tokens, access_token_format, created_at, updated_at) \
     VALUES ($1, 'null-ciphertext', now(), NULL, ARRAY['authorization_code'], \
       ARRAY['code'], '', 'none', true, false, 'opaque', now(), now())",
  )
  .bind(Uuid::new_v4())
  .execute(&pool)
  .await?;
  let error = match find_active_by_client_id(&pool, &keys, "null-ciphertext").await {
    Ok(_) => return Err("NULL client_name_enc read succeeded".into()),
    Err(error) => error,
  };
  assert!(matches!(error, AppError::PiiDecrypt));
  assert_eq!(error.code(), OAuthErrorCode::TemporarilyUnavailable);
  assert_eq!(error.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
  Ok(())
}

/// `Debug` of a populated projection exposes no PII.
#[tokio::test]
async fn client_repo_debug_redacts_pii() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let mut new = confidential("client-debug");
  new.client_name = "Ada Lovelace".to_owned();
  new.jwks_uri = Some("https://app.example.test/jwks".to_owned());
  new.contacts = Some(json!(["ada@example.test"]));
  new.request_uris = Some(json!(["https://app.example.test/r"]));
  new.software_id = Some("sw-debug".to_owned());
  new.tls_client_auth_subject_dn = Some("CN=debug, O=Example".to_owned());
  new.tls_client_auth_cert_thumbprint = Some("debug-thumb".to_owned());
  let created = insert(&pool, &keys, &new).await?;

  let rendered = format!("{created:?}");
  for secret in [
    "Ada Lovelace",
    "https://app.example.test/jwks",
    "ada@example.test",
    "https://app.example.test/r",
    "sw-debug",
    "CN=debug, O=Example",
    "debug-thumb",
  ] {
    assert!(!rendered.contains(secret), "Debug leaked PII: {secret}");
  }

  let meta = ClientMetadata {
    client_name: "Ada Lovelace".to_owned(),
    grant_types: vec!["authorization_code".to_owned()],
    response_types: vec!["code".to_owned()],
    scope: String::new(),
    token_endpoint_auth_method: "none".to_owned(),
    jwks: None,
    jwks_uri: Some("https://app.example.test/jwks".to_owned()),
    tls_client_auth_subject_dn: Some("CN=debug, O=Example".to_owned()),
    tls_client_auth_cert_thumbprint: Some("debug-thumb".to_owned()),
    request_uris: Some(json!(["https://app.example.test/r"])),
    contacts: Some(json!(["ada@example.test"])),
    software_id: Some("sw-debug".to_owned()),
    dpop_bound_access_tokens: false,
  };
  let rendered = format!("{meta:?}");
  for secret in [
    "Ada Lovelace",
    "https://app.example.test/jwks",
    "ada@example.test",
    "CN=debug, O=Example",
    "debug-thumb",
  ] {
    assert!(!rendered.contains(secret), "Debug leaked PII: {secret}");
  }
  Ok(())
}
