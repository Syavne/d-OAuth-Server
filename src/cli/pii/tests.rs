//! `test(pii_verify_)` / `test(pii_rotate_)` suite: structural checks and
//! key rotation over sealed PII.
//!
//! Every test gets a fresh migrated database from
//! [`crate::db::test_support`]: `pii verify` and `pii rotate` scan whole
//! tables, so the shared CLI harness would race other suites. Only counts are
//! asserted, never values or key material.

use secrecy::SecretString;
use serde_json::json;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use super::ensure_clean;
use super::rotate::rotate_with;
use super::verify::verify_with;
use crate::cli::test_support::TestError;
use crate::crypto::field::{blind_index_active, open_json, open_text, seal_json, seal_text};
use crate::crypto::totp as crypto_totp;
use crate::db::test_support::migrated_pool;
use crate::db::user_repo::normalize_email;
use crate::keys::{KeyId, KeyRing};

/// Fixed TOTP secret plaintext (base32, deterministic across runs).
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

fn key(id: &str, material: &str) -> (KeyId, SecretString) {
  (KeyId::new(id), SecretString::from(material.to_owned()))
}

/// A ring with throwaway pepper, TOTP, and PII chains (newest first).
fn test_keys() -> Result<KeyRing, TestError> {
  KeyRing::from_parts(
    vec![key("p1", "pii-test-pepper-0123456789abcdef")],
    vec![key("t1", "pii-test-totp-key-0123456789abcdef")],
    vec![key("k1", "pii-test-pii-key-0123456789abcdef")],
  )
  .map_err(|error| TestError::Harness(error.to_string()))
}

/// Bind a fresh migrated database: whole-table scans need isolation, so never
/// the shared CLI harness. Keeps the shared container alive via `_db`.
macro_rules! fresh_pool {
  () => {
    migrated_pool()
      .await
      .map_err(|error| TestError::Harness(error.to_string()))
  };
}

/// Seal one `users` row under `keys`: required ciphertext and blind index are
/// present, plaintext columns are never written.
async fn insert_sealed_user(
  pool: &PgPool,
  keys: &KeyRing,
  id: Uuid,
  email: &str,
  totp: Option<&[u8]>,
) -> Result<(), TestError> {
  let canonical = normalize_email(email);
  let sealed =
    seal_text(keys, &canonical).map_err(|error| TestError::Harness(error.to_string()))?;
  let index = blind_index_active(keys, &canonical);
  sqlx::query(
    "INSERT INTO users (id, password_hash, email_enc, email_index, totp_secret_enc, \
       totp_enabled, created_at, updated_at) \
     VALUES ($1, 'x', $2, $3, $4, false, now(), now())",
  )
  .bind(id)
  .bind(&sealed)
  .bind(&index)
  .bind(totp)
  .execute(pool)
  .await?;
  Ok(())
}

/// Seal one `oauth_clients` row with every optional ciphertext populated and
/// paired mTLS indexes. Returns the row's id.
async fn insert_sealed_client(
  pool: &PgPool,
  keys: &KeyRing,
  client_id: &str,
  name: &str,
) -> Result<Uuid, TestError> {
  let id = Uuid::new_v4();
  let seal =
    |plain: &str| seal_text(keys, plain).map_err(|error| TestError::Harness(error.to_string()));
  let name_enc = seal(name)?;
  let contacts_enc = seal_json(keys, &json!({"email": "ops@example.test"}))
    .map_err(|error| TestError::Harness(error.to_string()))?;
  let request_uris_enc = seal_json(keys, &json!(["https://app.example.test/request.jwk"]))
    .map_err(|error| TestError::Harness(error.to_string()))?;
  let jwks_uri_enc = seal("https://app.example.test/jwks")?;
  let software_enc = seal("sw-test")?;
  let dn = "CN=sealed-test";
  let thumb = "THUMB-SEALED";
  let dn_enc = seal(dn)?;
  let thumb_enc = seal(thumb)?;
  let dn_index = blind_index_active(keys, dn);
  let thumb_index = blind_index_active(keys, thumb);
  sqlx::query(
    "INSERT INTO oauth_clients (id, client_id, client_id_issued_at, client_name_enc, \
       contacts_enc, request_uris_enc, jwks_uri_enc, software_id_enc, \
       tls_client_auth_subject_dn_enc, tls_client_auth_cert_thumbprint_enc, \
       tls_client_auth_subject_dn_index, tls_client_auth_cert_thumbprint_index, \
       grant_types, response_types, scope, token_endpoint_auth_method, created_at, updated_at) \
     VALUES ($1, $2, now(), $3, $4, $5, $6, $7, $8, $9, $10, $11, \
       ARRAY['authorization_code'], ARRAY['code'], 'api:read', 'none', now(), now())",
  )
  .bind(id)
  .bind(client_id)
  .bind(&name_enc)
  .bind(&contacts_enc)
  .bind(&request_uris_enc)
  .bind(&jwks_uri_enc)
  .bind(&software_enc)
  .bind(&dn_enc)
  .bind(&thumb_enc)
  .bind(&dn_index)
  .bind(&thumb_index)
  .execute(pool)
  .await?;
  Ok(id)
}

/// Seal one `redirect_uris` row with its ciphertext and blind index.
async fn insert_sealed_redirect(
  pool: &PgPool,
  keys: &KeyRing,
  uri: &str,
) -> Result<Uuid, TestError> {
  let id = Uuid::new_v4();
  let sealed = seal_text(keys, uri).map_err(|error| TestError::Harness(error.to_string()))?;
  let index = blind_index_active(keys, uri);
  sqlx::query(
    "INSERT INTO redirect_uris (id, uri_enc, uri_index, kind, enabled, description, \
       created_at, updated_at) \
     VALUES ($1, $2, $3, 'authorize', true, '', now(), now())",
  )
  .bind(id)
  .bind(&sealed)
  .bind(&index)
  .execute(pool)
  .await?;
  Ok(id)
}

#[tokio::test]
async fn pii_verify_without_plaintext_check() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let keys = test_keys()?;

  insert_sealed_user(&pool, &keys, Uuid::new_v4(), "contract@example.test", None).await?;
  insert_sealed_client(&pool, &keys, "contract-client", "Contract Client").await?;
  insert_sealed_redirect(&pool, &keys, "https://app.example.test/cb").await?;

  let report = verify_with(&pool, &keys)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert!(report.is_clean());
  assert_eq!(
    report.to_string(),
    "pii verify: undecryptable=0 totp_below_v3=0 index_mismatch=0 unpaired_mtls=0",
    "verify reports only the structural counters; plaintext and presence counters are retired"
  );
  ensure_clean(&report).map_err(|error| TestError::Harness(error.to_string()))?;
  Ok(())
}

#[tokio::test]
async fn pii_verify_detects_corrupt_ciphertext() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let keys = test_keys()?;

  let id = Uuid::new_v4();
  insert_sealed_user(&pool, &keys, id, "sealed@example.test", None).await?;
  let corrupt: &[u8] = b"corrupt-blob";
  sqlx::query("UPDATE users SET email_enc = $2 WHERE id = $1")
    .bind(id)
    .bind(corrupt)
    .execute(&pool)
    .await?;

  let report = verify_with(&pool, &keys)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert!(
    report.undecryptable > 0,
    "a corrupt ciphertext must be counted"
  );
  assert!(
    ensure_clean(&report).is_err(),
    "corruption must exit non-zero"
  );
  Ok(())
}

#[tokio::test]
async fn pii_verify_rejects_non_v3_totp() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let keys = test_keys()?;

  let v2 = crypto_totp::encrypt_v2(&keys, TOTP_SECRET)
    .map_err(|error| TestError::Harness(error.to_string()))?;
  insert_sealed_user(&pool, &keys, Uuid::new_v4(), "v2@example.test", Some(&v2)).await?;
  let report = verify_with(&pool, &keys)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert_eq!(report.totp_below_v3, 1);
  assert_eq!(
    report.undecryptable, 0,
    "a v2 blob still opens under a retained key"
  );
  assert!(
    ensure_clean(&report).is_err(),
    "a pre-v3 blob must exit non-zero"
  );
  Ok(())
}

#[tokio::test]
async fn pii_verify_detects_inconsistent_index() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let keys = test_keys()?;

  let id = Uuid::new_v4();
  insert_sealed_user(&pool, &keys, id, "indexed@example.test", None).await?;
  sqlx::query("UPDATE users SET email_index = 'k1:00' WHERE id = $1")
    .bind(id)
    .execute(&pool)
    .await?;
  let report = verify_with(&pool, &keys)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert!(
    report.index_mismatch > 0,
    "a mismatched blind index must be counted"
  );
  assert_eq!(report.undecryptable, 0, "the ciphertext itself still opens");
  assert!(
    ensure_clean(&report).is_err(),
    "an index mismatch must exit non-zero"
  );
  Ok(())
}

#[tokio::test]
async fn pii_verify_detects_inconsistent_redirect_and_mtls_index() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let keys = test_keys()?;

  let redirect_id = insert_sealed_redirect(&pool, &keys, "https://indexed.example.test/cb").await?;
  sqlx::query("UPDATE redirect_uris SET uri_index = 'k1:00' WHERE id = $1")
    .bind(redirect_id)
    .execute(&pool)
    .await?;
  let client_id =
    insert_sealed_client(&pool, &keys, "indexed-mtls-client", "Indexed Client").await?;
  sqlx::query("UPDATE oauth_clients SET tls_client_auth_subject_dn_index = 'k1:00' WHERE id = $1")
    .bind(client_id)
    .execute(&pool)
    .await?;

  let report = verify_with(&pool, &keys)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert_eq!(
    report.index_mismatch, 2,
    "one mismatched redirect index and one mismatched mTLS index must be counted"
  );
  assert_eq!(report.undecryptable, 0);
  assert!(ensure_clean(&report).is_err());
  Ok(())
}

#[tokio::test]
async fn pii_verify_detects_unpaired_mtls_fields() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let keys = test_keys()?;
  let name =
    seal_text(&keys, "Unpaired Client").map_err(|error| TestError::Harness(error.to_string()))?;
  let dn = seal_text(&keys, "CN=unpaired, O=Example")
    .map_err(|error| TestError::Harness(error.to_string()))?;
  let thumb_index = blind_index_active(&keys, "UNPAIRED-THUMB");
  sqlx::query(
    "INSERT INTO oauth_clients (id, client_id, client_id_issued_at, client_name_enc, grant_types, \
       response_types, scope, token_endpoint_auth_method, tls_client_auth_subject_dn_enc, \
       tls_client_auth_cert_thumbprint_index, created_at, updated_at) \
     VALUES ($1, 'unpaired-mtls-client', now(), $2, ARRAY['authorization_code'], ARRAY['code'], \
       'api:read', 'tls_client_auth', $3, $4, now(), now())",
  )
  .bind(Uuid::new_v4())
  .bind(&name)
  .bind(&dn)
  .bind(&thumb_index)
  .execute(&pool)
  .await?;
  let report = verify_with(&pool, &keys)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert_eq!(report.unpaired_mtls, 2);
  assert_eq!(report.undecryptable, 0);
  assert!(ensure_clean(&report).is_err());
  Ok(())
}

/// A ring whose active PII key is `k2` with `k1` retained (post-rotation shape).
fn rotated_keys() -> Result<KeyRing, TestError> {
  KeyRing::from_parts(
    vec![key("p1", "pii-test-pepper-0123456789abcdef")],
    vec![key("t1", "pii-test-totp-key-0123456789abcdef")],
    vec![
      key("k2", "pii-test-pii-next-0123456789abcdef"),
      key("k1", "pii-test-pii-key-0123456789abcdef"),
    ],
  )
  .map_err(|error| TestError::Harness(error.to_string()))
}

/// A ring holding ONLY the new PII key (the retired-previous shape).
fn new_key_only() -> Result<KeyRing, TestError> {
  KeyRing::from_parts(
    vec![key("p1", "pii-test-pepper-0123456789abcdef")],
    vec![key("t1", "pii-test-totp-key-0123456789abcdef")],
    vec![key("k2", "pii-test-pii-next-0123456789abcdef")],
  )
  .map_err(|error| TestError::Harness(error.to_string()))
}

#[tokio::test]
async fn pii_rotate_reencrypts_and_reindexes() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let old = test_keys()?;
  let rotated = rotated_keys()?;

  // Seed every table under the old key with contract-valid sealed rows.
  let user_id = Uuid::new_v4();
  insert_sealed_user(&pool, &old, user_id, "Rotate-Me@Example.Test", None).await?;
  let client_id = insert_sealed_client(&pool, &old, "rotate-client", "Rotate Client").await?;
  let redirect_id = insert_sealed_redirect(&pool, &old, "https://app.example.test/rotated").await?;

  let report = rotate_with(&pool, &rotated)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert_eq!(report.users_rotated, 1);
  assert_eq!(report.clients_rotated, 1);
  assert_eq!(report.redirects_rotated, 1);

  // After the old key is retired, every `_enc` opens under the new key alone
  // and every blind index names the active key.
  let fresh = new_key_only()?;
  let row = sqlx::query("SELECT email_enc, email_index FROM users WHERE id = $1")
    .bind(user_id)
    .fetch_one(&pool)
    .await?;
  let email_enc = row.try_get::<Option<Vec<u8>>, _>("email_enc")?;
  let blob = email_enc.ok_or(TestError::Missing("email_enc"))?;
  assert_eq!(
    open_text(&fresh, &blob).map_err(|error| TestError::Harness(error.to_string()))?,
    "rotate-me@example.test"
  );
  assert_eq!(
    row.try_get::<Option<String>, _>("email_index")?,
    Some(blind_index_active(&fresh, "rotate-me@example.test"))
  );

  let row = sqlx::query(
    "SELECT client_name_enc, contacts_enc, request_uris_enc, jwks_uri_enc, software_id_enc, \
       tls_client_auth_subject_dn_enc, tls_client_auth_subject_dn_index, \
       tls_client_auth_cert_thumbprint_enc, tls_client_auth_cert_thumbprint_index \
     FROM oauth_clients WHERE id = $1",
  )
  .bind(client_id)
  .fetch_one(&pool)
  .await?;
  let name = row.try_get::<Option<Vec<u8>>, _>("client_name_enc")?;
  assert_eq!(
    open_text(&fresh, &name.ok_or(TestError::Missing("client_name_enc"))?)
      .map_err(|error| TestError::Harness(error.to_string()))?,
    "Rotate Client"
  );
  let contacts = row.try_get::<Option<Vec<u8>>, _>("contacts_enc")?;
  let contacts_json =
    open_json::<serde_json::Value>(&fresh, &contacts.ok_or(TestError::Missing("contacts_enc"))?)
      .map_err(|error| TestError::Harness(error.to_string()))?;
  assert_eq!(contacts_json, json!({"email": "ops@example.test"}));
  let dn = row.try_get::<Option<Vec<u8>>, _>("tls_client_auth_subject_dn_enc")?;
  let dn_blob = dn.ok_or(TestError::Missing("tls_client_auth_subject_dn_enc"))?;
  assert_eq!(
    open_text(&fresh, &dn_blob).map_err(|error| TestError::Harness(error.to_string()))?,
    "CN=sealed-test"
  );
  assert_eq!(
    row.try_get::<Option<String>, _>("tls_client_auth_subject_dn_index")?,
    Some(blind_index_active(&fresh, "CN=sealed-test"))
  );
  let thumb = row.try_get::<Option<Vec<u8>>, _>("tls_client_auth_cert_thumbprint_enc")?;
  let thumb_blob = thumb.ok_or(TestError::Missing("tls_client_auth_cert_thumbprint_enc"))?;
  assert_eq!(
    open_text(&fresh, &thumb_blob).map_err(|error| TestError::Harness(error.to_string()))?,
    "THUMB-SEALED"
  );
  assert_eq!(
    row.try_get::<Option<String>, _>("tls_client_auth_cert_thumbprint_index")?,
    Some(blind_index_active(&fresh, "THUMB-SEALED"))
  );

  let row = sqlx::query("SELECT uri_enc, uri_index FROM redirect_uris WHERE id = $1")
    .bind(redirect_id)
    .fetch_one(&pool)
    .await?;
  let uri_enc = row.try_get::<Option<Vec<u8>>, _>("uri_enc")?;
  let uri_blob = uri_enc.ok_or(TestError::Missing("uri_enc"))?;
  assert_eq!(
    open_text(&fresh, &uri_blob).map_err(|error| TestError::Harness(error.to_string()))?,
    "https://app.example.test/rotated"
  );
  assert_eq!(
    row.try_get::<Option<String>, _>("uri_index")?,
    Some(blind_index_active(
      &fresh,
      "https://app.example.test/rotated"
    ))
  );

  // The new-key lookup resolves the rotated user.
  let found = crate::db::user_repo::find_by_email(&pool, &fresh, "rotate-me@example.test").await?;
  assert_eq!(found.map(|record| record.id), Some(user_id));
  Ok(())
}

#[tokio::test]
async fn pii_rotate_is_idempotent() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let old = test_keys()?;
  let rotated = rotated_keys()?;

  let user_id = Uuid::new_v4();
  insert_sealed_user(&pool, &old, user_id, "idem-rotate@example.test", None).await?;
  let first = rotate_with(&pool, &rotated)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert_eq!(first.users_rotated, 1);
  let sealed: Vec<u8> = sqlx::query_scalar("SELECT email_enc FROM users WHERE id = $1")
    .bind(user_id)
    .fetch_one(&pool)
    .await?;

  let second = rotate_with(&pool, &rotated)
    .await
    .map_err(|error| TestError::Harness(error.to_string()))?;
  assert_eq!(second.users_rotated, 0, "a re-run must rotate zero users");
  assert_eq!(
    second.clients_rotated, 0,
    "a re-run must rotate zero clients"
  );
  assert_eq!(
    second.redirects_rotated, 0,
    "a re-run must rotate zero redirects"
  );
  let again: Vec<u8> = sqlx::query_scalar("SELECT email_enc FROM users WHERE id = $1")
    .bind(user_id)
    .fetch_one(&pool)
    .await?;
  assert_eq!(sealed, again, "a re-run must not touch rotated bytes");
  Ok(())
}

#[tokio::test]
async fn pii_rotate_aborts_batch_on_collision() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let old = test_keys()?;
  let rotated = rotated_keys()?;

  // Two rows for the same canonical email, both sealed under the old key. The
  // second carries a non-conflicting stale index (from another address), so
  // both inserts succeed; rotating them in one batch must collide on the new
  // index for the shared email.
  let first_id = Uuid::new_v4();
  insert_sealed_user(&pool, &old, first_id, "dupe@example.test", None).await?;
  let second_id = Uuid::new_v4();
  let sealed =
    seal_text(&old, "dupe@example.test").map_err(|error| TestError::Harness(error.to_string()))?;
  let stale_index = blind_index_active(&old, "other@example.test");
  sqlx::query(
    "INSERT INTO users (id, password_hash, email_enc, email_index, totp_enabled, created_at, updated_at) \
     VALUES ($1, 'x', $2, $3, false, now(), now())",
  )
  .bind(second_id)
  .bind(&sealed)
  .bind(&stale_index)
  .execute(&pool)
  .await?;

  let failed = rotate_with(&pool, &rotated).await;
  assert!(
    failed.is_err(),
    "a cross-generation duplicate must abort the batch"
  );

  // The batch rolled back: neither row was re-encrypted under the new key.
  let fresh = new_key_only()?;
  for id in [first_id, second_id] {
    let blob: Option<Vec<u8>> = sqlx::query_scalar("SELECT email_enc FROM users WHERE id = $1")
      .bind(id)
      .fetch_one(&pool)
      .await?;
    let blob = blob.ok_or(TestError::Missing("email_enc"))?;
    assert!(
      open_text(&fresh, &blob).is_err(),
      "a rolled-back row must not open under the new key alone"
    );
  }
  Ok(())
}

#[tokio::test]
async fn pii_rotate_aborts_on_malformed_ciphertext() -> Result<(), TestError> {
  let (_db, pool) = fresh_pool!()?;
  let old = test_keys()?;
  let rotated = rotated_keys()?;

  let id = Uuid::new_v4();
  insert_sealed_user(&pool, &old, id, "malformed@example.test", None).await?;
  let corrupt: &[u8] = b"corrupt-blob";
  sqlx::query("UPDATE users SET email_enc = $2 WHERE id = $1")
    .bind(id)
    .bind(corrupt)
    .execute(&pool)
    .await?;

  let failed = rotate_with(&pool, &rotated).await;
  assert!(
    failed.is_err(),
    "a malformed ciphertext must abort the batch"
  );
  let stored: Option<Vec<u8>> = sqlx::query_scalar("SELECT email_enc FROM users WHERE id = $1")
    .bind(id)
    .fetch_one(&pool)
    .await?;
  assert_eq!(
    stored.as_deref(),
    Some(corrupt),
    "the aborted batch must leave the malformed blob intact"
  );
  Ok(())
}
