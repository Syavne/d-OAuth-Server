//! `test(user_repo_subject_status)` — use-time disabled-user lookup.
//!
//! Covers the fail-closed helper behind token introspection and the
//! refresh-token grant: an email subject (any casing) or a UUID subject that
//! resolves to a disabled user reports `Disabled`; enabled users report
//! `Enabled`; empty, unknown, and synthetic subjects report `Unmapped` and
//! must never fail a live token. Every test gets a fresh migrated database
//! from [`crate::db::test_support`].

use secrecy::SecretString;
use sqlx::PgPool;
use uuid::Uuid;

use super::{
  NewUser, SubjectAccountStatus, create_user, disable_user, find_by_email, find_by_id,
  subject_account_status, verify_password,
};
use crate::crypto::field::blind_index_active;
use crate::crypto::secret::{Argon2Params, hash_secret};
use crate::db::test_support::{TestError, migrated_pool};
use crate::db::user_repo::normalize_email;
use crate::error::AppError;
use crate::keys::{KeyId, KeyRing};

/// Test PII key ring (the blind-index candidates must derive from it).
fn test_keys() -> Result<KeyRing, TestError> {
  Ok(KeyRing::from_parts(
    vec![(
      KeyId::new("v1"),
      SecretString::from("user-repo-test-pepper"),
    )],
    vec![(KeyId::new("v1"), SecretString::from("user-repo-test-totp"))],
    vec![(KeyId::new("v1"), SecretString::from("user-repo-test-pii"))],
  )?)
}

/// Provision one enabled user; returns its id.
async fn provision(pool: &PgPool, keys: &KeyRing, email: &str) -> Result<Uuid, TestError> {
  let params = Argon2Params::new(8, 1, 1, 32)?;
  let record = create_user(
    pool,
    keys,
    &NewUser {
      email: email.to_owned(),
      password_hash: hash_secret("correct-horse-01", &params)?,
      is_admin: false,
      must_change_password: false,
    },
  )
  .await?;
  Ok(record.id)
}

#[tokio::test]
async fn user_repo_subject_status_empty_is_unmapped() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  for subject in ["", "   "] {
    let status = subject_account_status(&pool, &keys, subject).await?;
    assert_eq!(
      status,
      SubjectAccountStatus::Unmapped,
      "an empty subject is a client-credentials token and must never resolve"
    );
  }
  Ok(())
}

#[tokio::test]
async fn user_repo_subject_status_email_enabled_then_disabled() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let id = provision(&pool, &keys, "status-user@example.test").await?;
  // Any casing normalizes to the same blind-index candidates.
  let status = subject_account_status(&pool, &keys, "  Status-User@Example.Test ").await?;
  assert_eq!(status, SubjectAccountStatus::Enabled);
  assert!(disable_user(&pool, id).await?);
  let status = subject_account_status(&pool, &keys, "status-user@example.test").await?;
  assert_eq!(status, SubjectAccountStatus::Disabled);
  Ok(())
}

#[tokio::test]
async fn user_repo_subject_status_uuid_enabled_then_disabled() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let id = provision(&pool, &keys, "uuid-user@example.test").await?;
  let subject = id.to_string();
  let status = subject_account_status(&pool, &keys, &subject).await?;
  assert_eq!(status, SubjectAccountStatus::Enabled);
  assert!(disable_user(&pool, id).await?);
  let status = subject_account_status(&pool, &keys, &subject).await?;
  assert_eq!(status, SubjectAccountStatus::Disabled);
  Ok(())
}

/// A NULL required `email_enc` on a pre-contract/restored schema fails closed
/// as `PiiDecrypt` (503) on both lookup and password verification.
#[tokio::test]
async fn user_repo_null_required_ciphertext_fails_closed_as_pii_decrypt() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let email = "null-enc@example.test";
  sqlx::query("ALTER TABLE users ALTER COLUMN email_enc DROP NOT NULL")
    .execute(&pool)
    .await?;
  let index = blind_index_active(&keys, &normalize_email(email));
  sqlx::query(
    "INSERT INTO users (id, password_hash, email_enc, email_index, totp_enabled, \
       created_at, updated_at) \
     VALUES ($1, 'x', NULL, $2, false, now(), now())",
  )
  .bind(Uuid::new_v4())
  .bind(&index)
  .execute(&pool)
  .await?;

  let error = match find_by_email(&pool, &keys, email).await {
    Ok(_) => return Err("NULL email_enc read succeeded".into()),
    Err(error) => error,
  };
  assert!(matches!(error, AppError::PiiDecrypt));
  let error = match verify_password(&pool, &keys, email, "pw").await {
    Ok(verdict) => return Err(format!("NULL email_enc verify returned {verdict:?}").into()),
    Err(error) => error,
  };
  assert!(matches!(error, AppError::PiiDecrypt));
  Ok(())
}

#[tokio::test]
async fn user_repo_subject_status_unknown_is_unmapped() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  // Synthetic subjects (never provisioned) must stay live.
  let status = subject_account_status(&pool, &keys, "synthetic-subject-1").await?;
  assert_eq!(status, SubjectAccountStatus::Unmapped);
  let status = subject_account_status(&pool, &keys, &Uuid::new_v4().to_string()).await?;
  assert_eq!(status, SubjectAccountStatus::Unmapped);
  let status = subject_account_status(&pool, &keys, "ghost@example.test").await?;
  assert_eq!(status, SubjectAccountStatus::Unmapped);
  Ok(())
}

/// `create_user` reads the migration defaults (`version = 1`,
/// `tombstone = false`), every update bumps `version` via the trigger and
/// advances `updated_at`, and `find_by_id` round-trips both new fields with
/// the same encrypted-email decoding as `find_by_email`.
#[tokio::test]
async fn user_repo_record_version_and_tombstone_round_trip() -> Result<(), TestError> {
  let (_db, pool) = migrated_pool().await?;
  let keys = test_keys()?;
  let email = "version-tombstone@example.test";
  let created = create_user(
    &pool,
    &keys,
    &NewUser {
      email: email.to_owned(),
      password_hash: hash_secret("correct-horse-01", &Argon2Params::new(8, 1, 1, 32)?)?,
      is_admin: false,
      must_change_password: false,
    },
  )
  .await?;
  assert!(!created.tombstone, "a new user starts tombstone = false");
  assert_eq!(created.version, 1, "a new user starts at version 1");

  let created_updated_at: time::OffsetDateTime =
    sqlx::query_scalar("SELECT updated_at FROM users WHERE id = $1")
      .bind(created.id)
      .fetch_one(&pool)
      .await?;

  tokio::time::sleep(std::time::Duration::from_millis(2)).await;
  assert!(disable_user(&pool, created.id).await?);
  let found = find_by_id(&pool, &keys, created.id)
    .await?
    .ok_or("find_by_id must round-trip the created user")?;
  assert_eq!(found.id, created.id);
  assert_eq!(found.email, email);
  assert!(found.disabled, "disable_user sets disabled");
  assert!(!found.tombstone, "disable_user does not tombstone");
  assert_eq!(found.version, 2, "disable_user bumps version");
  let updated_at: time::OffsetDateTime =
    sqlx::query_scalar("SELECT updated_at FROM users WHERE id = $1")
      .bind(created.id)
      .fetch_one(&pool)
      .await?;
  assert!(
    updated_at > created_updated_at,
    "an update must advance updated_at through the trigger"
  );

  tokio::time::sleep(std::time::Duration::from_millis(2)).await;
  sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
    .bind(created.id)
    .execute(&pool)
    .await?;
  let found = find_by_email(&pool, &keys, email)
    .await?
    .ok_or("find_by_email must round-trip the updated user")?;
  assert!(found.is_admin);
  assert_eq!(found.version, 3, "is_admin update bumps version");

  tokio::time::sleep(std::time::Duration::from_millis(2)).await;
  sqlx::query("UPDATE users SET tombstone = true WHERE id = $1")
    .bind(created.id)
    .execute(&pool)
    .await?;
  let found = find_by_id(&pool, &keys, created.id)
    .await?
    .ok_or("find_by_id must return the tombstoned user")?;
  assert!(found.tombstone, "find_by_id round-trips tombstone");
  assert_eq!(found.version, 4, "raw update bumps version");

  assert!(
    find_by_id(&pool, &keys, Uuid::new_v4()).await?.is_none(),
    "find_by_id returns None for an unknown id"
  );
  Ok(())
}
