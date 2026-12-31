//! `test(migration_users_tombstone_version_*)` — real-Postgres tests for
//! `migrations/1791676800_users_tombstone_version.sql`.
//!
//! Verifies the forward-only `users.tombstone` / `users.version` columns,
//! their defaults, the single `users_bump_version` `BEFORE UPDATE` trigger
//! that bumps `version` and stamps `updated_at` on every update path, the
//! zero-row seed contract, a clean second migration run, and that the
//! migration is embedded in the crate's migrator.
//!
//! Compose-first: connect to the shared Postgres from `compose.test.yaml`
//! (`docker compose -f compose.test.yaml up -d`).

mod common;

use std::time::Duration;

use common::{TestError, fresh_migrated_db};
use sqlx::PgPool;
use uuid::Uuid;

/// The tombstone/version migration version under test.
const TOMBSTONE_VERSION: i64 = 1_791_676_800;

/// Insert one contract-valid user (encrypted email + blind index, defaults
/// for the new columns); returns the generated id.
async fn insert_user(pool: &PgPool, email_index: &str) -> Result<Uuid, TestError> {
  let id = Uuid::new_v4();
  sqlx::query(
    "INSERT INTO users (id, password_hash, email_enc, email_index, created_at, updated_at) \
     VALUES ($1, $2, $3, $4, now(), now())",
  )
  .bind(id)
  .bind("$argon2id$v=19$m=19456,t=2,p=1$placeholder")
  .bind(b"sealed-email".to_vec())
  .bind(email_index)
  .execute(pool)
  .await?;
  Ok(id)
}

/// Read `(version, updated_at)` for one user.
async fn version_and_updated_at(
  pool: &PgPool,
  id: Uuid,
) -> Result<(i64, time::OffsetDateTime), TestError> {
  let row: (i64, time::OffsetDateTime) =
    sqlx::query_as("SELECT version, updated_at FROM users WHERE id = $1")
      .bind(id)
      .fetch_one(pool)
      .await?;
  Ok(row)
}

/// The migration adds the two columns with the pinned defaults, creates the
/// trigger/function, seeds no rows, and a freshly inserted user reads
/// `tombstone = false`, `version = 1`.
#[tokio::test]
async fn migration_users_tombstone_version_schema_defaults_no_seed() -> Result<(), TestError> {
  let pool = fresh_migrated_db().await?;

  let (tombstone_type, tombstone_nullable, tombstone_default): (String, String, Option<String>) =
    sqlx::query_as(
      "SELECT udt_name::text, is_nullable::text, column_default \
       FROM information_schema.columns \
      WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'tombstone'",
    )
    .fetch_one(&pool)
    .await?;
  assert_eq!(tombstone_type, "bool", "users.tombstone type");
  assert_eq!(tombstone_nullable, "NO", "users.tombstone NOT NULL");
  assert!(
    tombstone_default
      .as_deref()
      .is_some_and(|value| value.contains("false")),
    "users.tombstone default false: {tombstone_default:?}"
  );

  let (version_type, version_nullable, version_default): (String, String, Option<String>) =
    sqlx::query_as(
      "SELECT udt_name::text, is_nullable::text, column_default \
         FROM information_schema.columns \
        WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'version'",
    )
    .fetch_one(&pool)
    .await?;
  assert_eq!(version_type, "int8", "users.version bigint type");
  assert_eq!(version_nullable, "NO", "users.version NOT NULL");
  assert!(
    version_default
      .as_deref()
      .is_some_and(|value| value.contains('1')),
    "users.version default 1: {version_default:?}"
  );

  let function_exists: bool =
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_proc WHERE proname = 'users_bump_version')")
      .fetch_one(&pool)
      .await?;
  assert!(function_exists, "users_bump_version function exists");

  let trigger_def: Option<String> = sqlx::query_scalar(
    "SELECT pg_get_triggerdef(t.oid) \
       FROM pg_trigger t \
       JOIN pg_class c ON c.oid = t.tgrelid \
       JOIN pg_namespace n ON n.oid = c.relnamespace \
      WHERE n.nspname = 'public' AND c.relname = 'users' \
        AND t.tgname = 'users_bump_version' AND NOT t.tgisinternal",
  )
  .fetch_optional(&pool)
  .await?;
  let trigger_def =
    trigger_def.ok_or_else(|| TestError::Setup("users_bump_version trigger missing".to_owned()))?;
  assert!(
    trigger_def.contains("BEFORE UPDATE ON") && trigger_def.contains("users"),
    "trigger must be BEFORE UPDATE ON users: {trigger_def}"
  );
  assert!(
    trigger_def.contains("FOR EACH ROW"),
    "trigger must fire per row: {trigger_def}"
  );

  for (table, sql) in [
    ("users", "SELECT COUNT(*) FROM users"),
    ("scopes", "SELECT COUNT(*) FROM scopes"),
    ("user_scopes", "SELECT COUNT(*) FROM user_scopes"),
  ] {
    let count: i64 = sqlx::query_scalar(sql).fetch_one(&pool).await?;
    assert_eq!(count, 0, "{table} must have zero seeded rows");
  }

  let id = insert_user(&pool, "tombstone-defaults-user").await?;
  let (tombstone, version): (bool, i64) =
    sqlx::query_as("SELECT tombstone, version FROM users WHERE id = $1")
      .bind(id)
      .fetch_one(&pool)
      .await?;
  assert!(!tombstone, "a fresh user is not tombstoned");
  assert_eq!(version, 1, "a fresh user starts at version 1");
  Ok(())
}

/// Assert the trigger bumped `version` by one and advanced `updated_at`,
/// sleeping briefly so the next `now()` transaction timestamp is strictly
/// later.
async fn expect_bumped(
  pool: &PgPool,
  id: Uuid,
  previous_version: i64,
  previous_updated_at: time::OffsetDateTime,
  label: &str,
) -> Result<(i64, time::OffsetDateTime), TestError> {
  let (version, updated_at) = version_and_updated_at(pool, id).await?;
  assert_eq!(
    version,
    previous_version + 1,
    "{label} must bump version by exactly one"
  );
  assert!(
    updated_at > previous_updated_at,
    "{label} must advance updated_at"
  );
  tokio::time::sleep(Duration::from_millis(2)).await;
  Ok((version, updated_at))
}

/// Every supported `users` UPDATE path bumps `version` and advances
/// `updated_at` via the trigger: disable, set_totp_enabled, set_password,
/// set_totp_secret, and a raw UPDATE.
#[tokio::test]
async fn migration_users_tombstone_version_trigger_bumps_on_every_update() -> Result<(), TestError>
{
  let pool = fresh_migrated_db().await?;
  let id = insert_user(&pool, "tombstone-trigger-user").await?;

  // Move updated_at into the past (this raw update itself bumps version to 2)
  // so every later update must advance it to a newer timestamp.
  sqlx::query("UPDATE users SET updated_at = now() - interval '1 hour' WHERE id = $1")
    .bind(id)
    .execute(&pool)
    .await?;
  let (version, updated_at) = version_and_updated_at(&pool, id).await?;
  let disabled = sqlx::query("UPDATE users SET disabled = true WHERE id = $1")
    .bind(id)
    .execute(&pool)
    .await?
    .rows_affected()
    == 1;
  assert!(disabled, "disable update touches the row");
  let (version, updated_at) = expect_bumped(&pool, id, version, updated_at, "disable").await?;

  assert!(
    d_oauth::db::user_repo::set_totp_enabled(&pool, id, false)
      .await
      .map_err(|error| TestError::Setup(format!("set_totp_enabled failed: {error}")))?,
    "set_totp_enabled updates the row"
  );
  let (version, updated_at) =
    expect_bumped(&pool, id, version, updated_at, "set_totp_enabled").await?;

  assert!(
    d_oauth::db::user_repo::set_password(&pool, id, "$argon2id$v=19$m=8,t=1,p=1$newhash")
      .await
      .map_err(|error| TestError::Setup(format!("set_password failed: {error}")))?,
    "set_password updates the row"
  );
  let (version, updated_at) = expect_bumped(&pool, id, version, updated_at, "set_password").await?;

  assert!(
    d_oauth::db::user_repo::set_totp_secret(&pool, id, b"sealed-totp")
      .await
      .map_err(|error| TestError::Setup(format!("set_totp_secret failed: {error}")))?,
    "set_totp_secret updates the row"
  );
  let (version, updated_at) =
    expect_bumped(&pool, id, version, updated_at, "set_totp_secret").await?;

  sqlx::query("UPDATE users SET must_change_password = true WHERE id = $1")
    .bind(id)
    .execute(&pool)
    .await?;
  let (version, updated_at) = expect_bumped(&pool, id, version, updated_at, "raw UPDATE").await?;
  let _ = (version, updated_at);
  Ok(())
}

/// Re-running the embedded migrator after a full apply is a clean no-op.
#[tokio::test]
async fn migration_users_tombstone_version_second_run_is_noop() -> Result<(), TestError> {
  let pool = fresh_migrated_db().await?;

  let applied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
    .fetch_one(&pool)
    .await?;
  let embedded = i64::try_from(d_oauth::state::MIGRATOR.iter().count())
    .map_err(|error| TestError::Setup(format!("migration count overflow: {error}")))?;
  assert_eq!(applied, embedded, "every embedded migration is applied");

  let recorded: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = $1 AND success")
      .bind(TOMBSTONE_VERSION)
      .fetch_one(&pool)
      .await?;
  assert_eq!(recorded, 1, "tombstone/version migration is recorded");

  d_oauth::state::MIGRATOR
    .run(&pool)
    .await
    .map_err(|error| TestError::Setup(format!("second migration run failed: {error}")))?;
  let applied_again: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
    .fetch_one(&pool)
    .await?;
  assert_eq!(applied_again, applied, "second migration run is a no-op");
  Ok(())
}

/// The tombstone/version migration is compiled into the embedded migrator.
#[test]
fn migration_users_tombstone_version_is_embedded_in_migrator() {
  assert!(
    d_oauth::state::MIGRATOR
      .iter()
      .any(|migration| migration.version == TOMBSTONE_VERSION),
    "tombstone/version migration ({TOMBSTONE_VERSION}) is not embedded in MIGRATOR"
  );
}
