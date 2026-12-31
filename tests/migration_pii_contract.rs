//! Contract-migration tests for the PII encrypt-only release.
//!
//! Refusal tests run the contract migration SQL against a pre-contract
//! database fixture (the six pre-contract migrations, before the destructive
//! drop), so each dirty case is exercised on the exact upgrade shape. The
//! final-schema test proves the legacy plaintext columns/constraints/indexes
//! are gone while `_enc`/`_index`, `citext`, and the new tables remain.
//!
//! Compose-first: connect to the shared Postgres from `compose.test.yaml`
//! (`docker compose -f compose.test.yaml up -d`).

mod common;

use common::{PII_CONTRACT_VERSION, TestError, pre_contract_db};
use sqlx::PgPool;
use uuid::Uuid;

/// The contract migration under test, embedded byte-for-byte from the repo.
const CONTRACT_SQL: &str = include_str!("../migrations/1791590400_pii_contract.sql");

/// Apply the contract migration inside one transaction, matching sqlx's
/// default per-migration transaction (refusal rolls the whole batch back).
async fn apply_contract(pool: &PgPool) -> Result<(), sqlx::Error> {
  let mut tx = pool.begin().await?;
  let result = sqlx::raw_sql(CONTRACT_SQL).execute(&mut *tx).await;
  match result {
    Ok(_) => {
      tx.commit().await?;
      Ok(())
    }
    Err(error) => {
      tx.rollback().await?;
      Err(error)
    }
  }
}

/// Assert the contract migration refused with a preflight message containing
/// `needle`.
fn expect_preflight_error(result: Result<(), sqlx::Error>, needle: &str) -> Result<(), TestError> {
  match result {
    Ok(()) => Err(TestError::Setup(format!(
      "contract migration succeeded; expected refusal {needle:?}"
    ))),
    Err(sqlx::Error::Database(db)) => {
      let message = db.message();
      if !message.contains(needle) {
        return Err(TestError::Setup(format!(
          "expected error containing {needle:?}, got: {message}"
        )));
      }
      Ok(())
    }
    Err(other) => Err(TestError::Setup(format!(
      "expected a database error {needle:?}, got: {other:?}"
    ))),
  }
}

/// Whether `column` exists on `table` in the `public` schema.
async fn column_exists(pool: &PgPool, table: &str, column: &str) -> Result<bool, TestError> {
  Ok(
    sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM information_schema.columns \
       WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2)",
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await?,
  )
}

/// `(udt_name, is_nullable)` of an existing column, or `None` when absent.
async fn column_meta(
  pool: &PgPool,
  table: &str,
  column: &str,
) -> Result<Option<(String, String)>, TestError> {
  let row: Option<(String, String)> = sqlx::query_as(
    "SELECT udt_name::text, is_nullable::text FROM information_schema.columns \
     WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2",
  )
  .bind(table)
  .bind(column)
  .fetch_optional(pool)
  .await?;
  Ok(row)
}

/// Assert a table has `column` with the given `udt_name`.
async fn assert_column(
  pool: &PgPool,
  table: &str,
  column: &str,
  udt: &str,
) -> Result<(), TestError> {
  let (actual_udt, _) = column_meta(pool, table, column)
    .await?
    .ok_or_else(|| TestError::Setup(format!("column {table}.{column} missing")))?;
  assert_eq!(actual_udt, udt, "{table}.{column} type");
  Ok(())
}

/// Assert a table has `column` and its nullability string (`YES`/`NO`).
async fn assert_nullable(
  pool: &PgPool,
  table: &str,
  column: &str,
  expected: &str,
) -> Result<(), TestError> {
  let (_, nullable) = column_meta(pool, table, column)
    .await?
    .ok_or_else(|| TestError::Setup(format!("column {table}.{column} missing")))?;
  assert_eq!(nullable, expected, "{table}.{column} nullability");
  Ok(())
}

/// Whether an index exists on `table`.
async fn index_exists(pool: &PgPool, table: &str, index: &str) -> Result<bool, TestError> {
  Ok(
    sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM pg_indexes \
       WHERE schemaname = 'public' AND tablename = $1 AND indexname = $2)",
    )
    .bind(table)
    .bind(index)
    .fetch_one(pool)
    .await?,
  )
}

/// Whether a named constraint exists on `table`.
async fn constraint_exists(
  pool: &PgPool,
  table: &str,
  constraint: &str,
) -> Result<bool, TestError> {
  Ok(
    sqlx::query_scalar(
      "SELECT EXISTS (SELECT 1 FROM pg_constraint c \
         JOIN pg_class t ON t.oid = c.conrelid \
         JOIN pg_namespace n ON n.oid = t.relnamespace \
        WHERE n.nspname = 'public' AND t.relname = $1 AND c.conname = $2)",
    )
    .bind(table)
    .bind(constraint)
    .fetch_one(pool)
    .await?,
  )
}

/// Whether an error is a NOT NULL violation (SQLSTATE 23502).
fn is_not_null_violation(error: &sqlx::Error) -> bool {
  matches!(error, sqlx::Error::Database(db) if db.code().as_deref() == Some("23502"))
}

/// Insert a pre-contract `users` row with explicit plaintext/ciphertext/null
/// combinations.
async fn insert_pre_user(
  pool: &PgPool,
  email: Option<&str>,
  email_enc: Option<&[u8]>,
  email_index: Option<&str>,
  totp: Option<&[u8]>,
) -> Result<(), sqlx::Error> {
  sqlx::query(
    "INSERT INTO users (id, email, password_hash, email_enc, email_index, \
       totp_secret_enc, totp_enabled, created_at, updated_at) \
     VALUES ($1, $2::text::citext, 'x', $3, $4, $5, false, now(), now())",
  )
  .bind(Uuid::new_v4())
  .bind(email)
  .bind(email_enc.map(<[u8]>::to_vec))
  .bind(email_index)
  .bind(totp.map(<[u8]>::to_vec))
  .execute(pool)
  .await
  .map(|_| ())
}

/// Insert a pre-contract `oauth_clients` row with explicit legacy and mTLS
/// ciphertext/index/null combinations.
#[allow(clippy::too_many_arguments)]
async fn insert_pre_client(
  pool: &PgPool,
  client_id: &str,
  client_name: Option<&str>,
  client_name_enc: Option<&[u8]>,
  dn_enc: Option<&[u8]>,
  dn_index: Option<&str>,
  thumb_enc: Option<&[u8]>,
  thumb_index: Option<&str>,
) -> Result<(), sqlx::Error> {
  sqlx::query(
    "INSERT INTO oauth_clients (id, client_id, client_id_issued_at, client_name, client_name_enc, \
       grant_types, response_types, scope, token_endpoint_auth_method, \
       tls_client_auth_subject_dn_enc, tls_client_auth_subject_dn_index, \
       tls_client_auth_cert_thumbprint_enc, tls_client_auth_cert_thumbprint_index, \
       created_at, updated_at) \
     VALUES ($1, $2, now(), $3, $4, ARRAY['client_credentials'], ARRAY['token'], \
       'api:read', 'client_secret_basic', $5, $6, $7, $8, now(), now())",
  )
  .bind(Uuid::new_v4())
  .bind(client_id)
  .bind(client_name)
  .bind(client_name_enc.map(<[u8]>::to_vec))
  .bind(dn_enc.map(<[u8]>::to_vec))
  .bind(dn_index)
  .bind(thumb_enc.map(<[u8]>::to_vec))
  .bind(thumb_index)
  .execute(pool)
  .await
  .map(|_| ())
}

/// Insert a pre-contract `redirect_uris` row with explicit legacy/ciphertext/
/// index/null combinations.
async fn insert_pre_redirect(
  pool: &PgPool,
  uri: Option<&str>,
  uri_enc: Option<&[u8]>,
  uri_index: Option<&str>,
) -> Result<(), sqlx::Error> {
  sqlx::query(
    "INSERT INTO redirect_uris (id, uri, uri_enc, uri_index, kind, enabled, description, \
       created_at, updated_at) \
     VALUES ($1, $2, $3, $4, 'authorize', true, '', now(), now())",
  )
  .bind(Uuid::new_v4())
  .bind(uri)
  .bind(uri_enc.map(<[u8]>::to_vec))
  .bind(uri_index)
  .execute(pool)
  .await
  .map(|_| ())
}

/// Snapshot the schema surfaces the contract must leave untouched on refusal.
async fn schema_snapshot(pool: &PgPool) -> Result<String, TestError> {
  let columns: Vec<(String, String, String)> = sqlx::query_as(
    "SELECT table_name::text, column_name::text, is_nullable::text \
     FROM information_schema.columns \
     WHERE table_schema = 'public' AND table_name IN ('users', 'oauth_clients', 'redirect_uris') \
     ORDER BY table_name, column_name",
  )
  .fetch_all(pool)
  .await?;
  let indexes: Vec<(String, String, String)> = sqlx::query_as(
    "SELECT tablename::text, indexname::text, indexdef::text FROM pg_indexes \
     WHERE schemaname = 'public' AND tablename IN ('users', 'oauth_clients', 'redirect_uris') \
     ORDER BY tablename, indexname",
  )
  .fetch_all(pool)
  .await?;
  let constraints: Vec<(String, String)> = sqlx::query_as(
    "SELECT t.relname::text, c.conname::text FROM pg_constraint c \
     JOIN pg_class t ON t.oid = c.conrelid \
     JOIN pg_namespace n ON n.oid = t.relnamespace \
     WHERE n.nspname = 'public' AND t.relname IN ('users', 'oauth_clients', 'redirect_uris') \
     ORDER BY t.relname, c.conname",
  )
  .fetch_all(pool)
  .await?;
  Ok(format!("{columns:?}|{indexes:?}|{constraints:?}"))
}

/// The pre-contract fixture stops at release N: the expansion columns exist,
/// the legacy plaintext columns still exist and are nullable, and the contract
/// migration version is not applied.
#[tokio::test]
async fn pre_contract_db_schema_fixture() -> Result<(), TestError> {
  let pool = pre_contract_db().await?;

  // Release-N expansion shape is present on all three PII tables.
  for (table, column) in [
    ("users", "email"),
    ("users", "email_enc"),
    ("users", "email_index"),
    ("oauth_clients", "client_name"),
    ("oauth_clients", "client_name_enc"),
    ("oauth_clients", "contacts"),
    ("oauth_clients", "contacts_enc"),
    ("oauth_clients", "request_uris"),
    ("oauth_clients", "request_uris_enc"),
    ("oauth_clients", "jwks_uri"),
    ("oauth_clients", "jwks_uri_enc"),
    ("oauth_clients", "software_id"),
    ("oauth_clients", "software_id_enc"),
    ("oauth_clients", "tls_client_auth_subject_dn"),
    ("oauth_clients", "tls_client_auth_subject_dn_enc"),
    ("oauth_clients", "tls_client_auth_subject_dn_index"),
    ("oauth_clients", "tls_client_auth_cert_thumbprint"),
    ("oauth_clients", "tls_client_auth_cert_thumbprint_enc"),
    ("oauth_clients", "tls_client_auth_cert_thumbprint_index"),
    ("redirect_uris", "uri"),
    ("redirect_uris", "uri_enc"),
    ("redirect_uris", "uri_index"),
  ] {
    assert!(
      column_exists(&pool, table, column).await?,
      "{table}.{column} must exist on the pre-contract fixture"
    );
  }

  // Contract drops have not happened: the plaintext columns are still nullable
  // (the expansion migration made them nullable; the contract drops them).
  assert_nullable(&pool, "users", "email", "YES").await?;
  assert_nullable(&pool, "users", "email_index", "YES").await?;

  // Every pre-contract migration effect is present in order.
  for (table, column) in [
    ("oauth_clients", "dpop_bound_access_tokens"),
    ("oauth_clients", "access_token_format"),
    ("redirect_uris", "kind"),
  ] {
    assert!(
      column_exists(&pool, table, column).await?,
      "{table}.{column} must exist on the pre-contract fixture"
    );
  }
  let resource_servers: bool =
    sqlx::query_scalar("SELECT to_regclass('public.resource_servers') IS NOT NULL")
      .fetch_one(&pool)
      .await?;
  assert!(resource_servers, "resource_servers table is present");
  let citext: bool =
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'citext')")
      .fetch_one(&pool)
      .await?;
  assert!(citext, "citext extension is present");

  // The contract migration version is not applied. Raw SQL fixture setup does
  // not create `_sqlx_migrations`, so absence of the row is the check.
  let has_migrations_table: bool =
    sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
      .fetch_one(&pool)
      .await?;
  if has_migrations_table {
    let applied: bool =
      sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version = $1)")
        .bind(PII_CONTRACT_VERSION)
        .fetch_one(&pool)
        .await?;
    assert!(
      !applied,
      "the contract migration version must not be applied on the pre-contract fixture"
    );
  }
  Ok(())
}

/// Legacy plaintext rows on any of the three tables refuse the contract.
#[tokio::test]
async fn migration_pii_contract_refuses_plaintext() -> Result<(), TestError> {
  // users.email still non-NULL.
  let pool = pre_contract_db().await?;
  insert_pre_user(
    &pool,
    Some("dirty@example.test"),
    Some(b"sealed-email"),
    Some("idx-dirty-user"),
    None,
  )
  .await?;
  expect_preflight_error(apply_contract(&pool).await, "legacy plaintext rows remain")?;

  // One of the seven legacy oauth_clients columns still non-NULL.
  let pool = pre_contract_db().await?;
  insert_pre_client(
    &pool,
    "dirty-client",
    Some("Dirty Client"),
    Some(b"sealed-name"),
    None,
    None,
    None,
    None,
  )
  .await?;
  expect_preflight_error(apply_contract(&pool).await, "legacy plaintext rows remain")?;

  // redirect_uris.uri still non-NULL.
  let pool = pre_contract_db().await?;
  insert_pre_redirect(
    &pool,
    Some("https://dirty.example.test/cb"),
    Some(b"sealed-uri"),
    Some("idx-dirty-redirect"),
  )
  .await?;
  expect_preflight_error(apply_contract(&pool).await, "legacy plaintext rows remain")?;
  Ok(())
}

/// A required encrypted value missing on any table refuses the contract.
#[tokio::test]
async fn migration_pii_contract_refuses_missing_required_encrypted() -> Result<(), TestError> {
  // users.email_enc missing while the blind index exists.
  let pool = pre_contract_db().await?;
  insert_pre_user(&pool, None, None, Some("idx-missing-enc"), None).await?;
  expect_preflight_error(
    apply_contract(&pool).await,
    "required encrypted value missing",
  )?;

  // redirect_uris.uri_enc missing.
  let pool = pre_contract_db().await?;
  insert_pre_redirect(&pool, None, None, Some("idx-missing-uri-enc")).await?;
  expect_preflight_error(
    apply_contract(&pool).await,
    "required encrypted value missing",
  )?;

  // oauth_clients.client_name_enc missing.
  let pool = pre_contract_db().await?;
  insert_pre_client(
    &pool,
    "missing-name-enc",
    None,
    None,
    None,
    None,
    None,
    None,
  )
  .await?;
  expect_preflight_error(
    apply_contract(&pool).await,
    "required encrypted value missing",
  )?;
  Ok(())
}

/// A required blind index missing on any table refuses the contract.
#[tokio::test]
async fn migration_pii_contract_refuses_missing_required_index() -> Result<(), TestError> {
  // users.email_index missing while the ciphertext exists.
  let pool = pre_contract_db().await?;
  insert_pre_user(&pool, None, Some(b"sealed-email"), None, None).await?;
  expect_preflight_error(apply_contract(&pool).await, "required blind index missing")?;

  // redirect_uris.uri_index missing while the ciphertext exists.
  let pool = pre_contract_db().await?;
  insert_pre_redirect(&pool, None, Some(b"sealed-uri"), None).await?;
  expect_preflight_error(apply_contract(&pool).await, "required blind index missing")?;
  Ok(())
}

/// An unpaired mTLS `_enc`/`_index` pair refuses the contract in either
/// direction for both identities.
#[tokio::test]
async fn migration_pii_contract_refuses_unpaired_mtls_index() -> Result<(), TestError> {
  // Subject DN ciphertext without its index.
  let pool = pre_contract_db().await?;
  insert_pre_client(
    &pool,
    "unpaired-dn-enc",
    None,
    Some(b"sealed-name"),
    Some(b"sealed-dn"),
    None,
    None,
    None,
  )
  .await?;
  expect_preflight_error(
    apply_contract(&pool).await,
    "unpaired mTLS ciphertext/index",
  )?;

  // Subject DN index without its ciphertext.
  let pool = pre_contract_db().await?;
  insert_pre_client(
    &pool,
    "unpaired-dn-index",
    None,
    Some(b"sealed-name"),
    None,
    Some("idx-dn-only"),
    None,
    None,
  )
  .await?;
  expect_preflight_error(
    apply_contract(&pool).await,
    "unpaired mTLS ciphertext/index",
  )?;

  // Certificate thumbprint ciphertext without its index.
  let pool = pre_contract_db().await?;
  insert_pre_client(
    &pool,
    "unpaired-thumb-enc",
    None,
    Some(b"sealed-name"),
    None,
    None,
    Some(b"sealed-thumb"),
    None,
  )
  .await?;
  expect_preflight_error(
    apply_contract(&pool).await,
    "unpaired mTLS ciphertext/index",
  )?;

  // Certificate thumbprint index without its ciphertext.
  let pool = pre_contract_db().await?;
  insert_pre_client(
    &pool,
    "unpaired-thumb-index",
    None,
    Some(b"sealed-name"),
    None,
    None,
    None,
    Some("idx-thumb-only"),
  )
  .await?;
  expect_preflight_error(
    apply_contract(&pool).await,
    "unpaired mTLS ciphertext/index",
  )?;
  Ok(())
}

/// A TOTP blob below the v3 envelope format refuses the contract.
#[tokio::test]
async fn migration_pii_contract_refuses_below_v3_totp() -> Result<(), TestError> {
  // v2 blob (version byte 2).
  let pool = pre_contract_db().await?;
  insert_pre_user(
    &pool,
    None,
    Some(b"sealed-email"),
    Some("idx-v2-totp"),
    Some(&[2u8, 1, 2, 3]),
  )
  .await?;
  expect_preflight_error(apply_contract(&pool).await, "TOTP blob below v3")?;

  // Truncated blob shorter than the v3 header (fail-closed below-v3).
  let pool = pre_contract_db().await?;
  insert_pre_user(
    &pool,
    None,
    Some(b"sealed-email"),
    Some("idx-short-totp"),
    Some(&[3u8]),
  )
  .await?;
  expect_preflight_error(apply_contract(&pool).await, "TOTP blob below v3")?;
  Ok(())
}

/// A refused contract migration leaves every column, index, constraint, and
/// row byte-for-byte unchanged.
#[tokio::test]
async fn migration_pii_contract_refusal_leaves_schema_unchanged() -> Result<(), TestError> {
  let pool = pre_contract_db().await?;
  insert_pre_user(
    &pool,
    Some("refusal@example.test"),
    Some(b"sealed-email"),
    Some("idx-refusal"),
    None,
  )
  .await?;
  let before = schema_snapshot(&pool).await?;

  expect_preflight_error(apply_contract(&pool).await, "legacy plaintext rows remain")?;

  let after = schema_snapshot(&pool).await?;
  assert_eq!(after, before, "refusal must not alter the schema");
  assert!(
    column_exists(&pool, "users", "email").await?,
    "users.email must survive a refusal"
  );
  assert_nullable(&pool, "users", "email_index", "YES").await?;
  let stored: Option<String> =
    sqlx::query_scalar("SELECT email::text FROM users WHERE email_index = 'idx-refusal'")
      .fetch_one(&pool)
      .await?;
  assert_eq!(
    stored.as_deref(),
    Some("refusal@example.test"),
    "refusal must leave the dirty row in place"
  );
  for (table, column) in [("oauth_clients", "client_name"), ("redirect_uris", "uri")] {
    assert!(
      column_exists(&pool, table, column).await?,
      "{table}.{column} must survive a refusal"
    );
  }
  Ok(())
}

/// The contract drops exactly the legacy plaintext columns/constraints/indexes,
/// makes the five required encrypted/indexed columns NOT NULL, and leaves
/// `_enc`/`_index`, their unique indexes, `citext`, and the new tables intact.
#[tokio::test]
async fn migration_pii_contract_drops_legacy_schema_and_enforces_encrypted_not_null()
-> Result<(), TestError> {
  let pool = pre_contract_db().await?;

  // Seed one contract-ready row per table; they must survive the migration.
  insert_pre_user(
    &pool,
    None,
    Some(b"sealed-email"),
    Some("idx-contract-user"),
    None,
  )
  .await?;
  insert_pre_client(
    &pool,
    "contract-client",
    None,
    Some(b"sealed-name"),
    Some(b"sealed-dn"),
    Some("idx-contract-dn"),
    None,
    None,
  )
  .await?;
  insert_pre_redirect(&pool, None, Some(b"sealed-uri"), Some("idx-contract-uri")).await?;

  apply_contract(&pool).await?;

  // Legacy plaintext columns are gone.
  for (table, column) in [
    ("users", "email"),
    ("oauth_clients", "client_name"),
    ("oauth_clients", "contacts"),
    ("oauth_clients", "request_uris"),
    ("oauth_clients", "jwks_uri"),
    ("oauth_clients", "software_id"),
    ("oauth_clients", "tls_client_auth_subject_dn"),
    ("oauth_clients", "tls_client_auth_cert_thumbprint"),
    ("redirect_uris", "uri"),
  ] {
    assert!(
      !column_exists(&pool, table, column).await?,
      "{table}.{column} must be dropped by the contract"
    );
  }

  // Legacy constraints/indexes are gone.
  assert!(
    !constraint_exists(&pool, "users", "ux_users_email").await?,
    "legacy ux_users_email constraint dropped"
  );
  assert!(
    !constraint_exists(&pool, "redirect_uris", "ux_redirect_uris_uri_kind").await?,
    "legacy ux_redirect_uris_uri_kind constraint dropped"
  );
  for index in [
    "ux_oauth_clients_tls_subject_dn",
    "ux_oauth_clients_tls_cert_thumbprint",
  ] {
    assert!(
      !index_exists(&pool, "oauth_clients", index).await?,
      "legacy {index} dropped"
    );
  }

  // Required encrypted/indexed columns survive and are NOT NULL.
  for (table, column) in [
    ("users", "email_enc"),
    ("users", "email_index"),
    ("redirect_uris", "uri_enc"),
    ("redirect_uris", "uri_index"),
    ("oauth_clients", "client_name_enc"),
  ] {
    assert_column(
      &pool,
      table,
      column,
      if column.ends_with("_index") {
        "text"
      } else {
        "bytea"
      },
    )
    .await?;
    assert_nullable(&pool, table, column, "NO").await?;
  }

  // Optional ciphertext and mTLS index columns stay present and nullable.
  for column in [
    "contacts_enc",
    "request_uris_enc",
    "jwks_uri_enc",
    "software_id_enc",
    "tls_client_auth_subject_dn_enc",
    "tls_client_auth_cert_thumbprint_enc",
  ] {
    assert_column(&pool, "oauth_clients", column, "bytea").await?;
    assert_nullable(&pool, "oauth_clients", column, "YES").await?;
  }
  for column in [
    "tls_client_auth_subject_dn_index",
    "tls_client_auth_cert_thumbprint_index",
  ] {
    assert_column(&pool, "oauth_clients", column, "text").await?;
    assert_nullable(&pool, "oauth_clients", column, "YES").await?;
  }

  // The `_index` unique indexes remain.
  for (table, index) in [
    ("users", "ux_users_email_index"),
    ("oauth_clients", "ux_oauth_clients_tls_subject_dn_index"),
    (
      "oauth_clients",
      "ux_oauth_clients_tls_cert_thumbprint_index",
    ),
    ("redirect_uris", "ux_redirect_uris_uri_index_kind"),
  ] {
    assert!(
      index_exists(&pool, table, index).await?,
      "{index} must remain after the contract"
    );
  }

  // citext and the new tables/extensions remain.
  let citext: bool =
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'citext')")
      .fetch_one(&pool)
      .await?;
  assert!(citext, "citext extension remains");
  for table in [
    "resource_servers",
    "scopes",
    "user_scopes",
    "client_redirect_uris",
  ] {
    let exists: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM information_schema.tables \
       WHERE table_schema = 'public' AND table_name = $1)",
    )
    .bind(table)
    .fetch_one(&pool)
    .await?;
    assert!(exists, "table {table} remains");
  }

  // The contract-ready row survived with its ciphertext unchanged.
  let stored: (Vec<u8>, String) = sqlx::query_as(
    "SELECT email_enc, email_index FROM users WHERE email_index = 'idx-contract-user'",
  )
  .fetch_one(&pool)
  .await?;
  assert_eq!(stored.0, b"sealed-email".to_vec());
  assert_eq!(stored.1, "idx-contract-user");
  let client_name_enc: Vec<u8> = sqlx::query_scalar(
    "SELECT client_name_enc FROM oauth_clients WHERE client_id = 'contract-client'",
  )
  .fetch_one(&pool)
  .await?;
  assert_eq!(client_name_enc, b"sealed-name".to_vec());
  let redirect_enc: Vec<u8> =
    sqlx::query_scalar("SELECT uri_enc FROM redirect_uris WHERE uri_index = 'idx-contract-uri'")
      .fetch_one(&pool)
      .await?;
  assert_eq!(redirect_enc, b"sealed-uri".to_vec());

  // NOT NULL is enforced on every required encrypted/indexed column.
  let missing_user_enc = match sqlx::query(
    "INSERT INTO users (id, password_hash, email_enc, email_index, totp_enabled, created_at, updated_at) \
     VALUES ($1, 'x', NULL, 'idx-new-user', false, now(), now())",
  )
  .bind(Uuid::new_v4())
  .execute(&pool)
  .await
  {
    Ok(_) => return Err(TestError::Setup("email_enc NULL must be rejected".to_owned())),
    Err(error) => error,
  };
  assert!(
    is_not_null_violation(&missing_user_enc),
    "expected NOT NULL violation for users.email_enc, got {missing_user_enc:?}"
  );

  let missing_user_index = match sqlx::query(
    "INSERT INTO users (id, password_hash, email_enc, email_index, totp_enabled, created_at, updated_at) \
     VALUES ($1, 'x', $2, NULL, false, now(), now())",
  )
  .bind(Uuid::new_v4())
  .bind(b"sealed-new".to_vec())
  .execute(&pool)
  .await
  {
    Ok(_) => return Err(TestError::Setup("email_index NULL must be rejected".to_owned())),
    Err(error) => error,
  };
  assert!(
    is_not_null_violation(&missing_user_index),
    "expected NOT NULL violation for users.email_index, got {missing_user_index:?}"
  );

  let missing_uri_enc = match sqlx::query(
    "INSERT INTO redirect_uris (id, uri_enc, uri_index, kind, enabled, description, created_at, updated_at) \
     VALUES ($1, NULL, 'idx-new-uri', 'authorize', true, '', now(), now())",
  )
  .bind(Uuid::new_v4())
  .execute(&pool)
  .await
  {
    Ok(_) => return Err(TestError::Setup("uri_enc NULL must be rejected".to_owned())),
    Err(error) => error,
  };
  assert!(
    is_not_null_violation(&missing_uri_enc),
    "expected NOT NULL violation for redirect_uris.uri_enc, got {missing_uri_enc:?}"
  );

  let missing_uri_index = match sqlx::query(
    "INSERT INTO redirect_uris (id, uri_enc, uri_index, kind, enabled, description, created_at, updated_at) \
     VALUES ($1, $2, NULL, 'authorize', true, '', now(), now())",
  )
  .bind(Uuid::new_v4())
  .bind(b"sealed-new-uri".to_vec())
  .execute(&pool)
  .await
  {
    Ok(_) => return Err(TestError::Setup("uri_index NULL must be rejected".to_owned())),
    Err(error) => error,
  };
  assert!(
    is_not_null_violation(&missing_uri_index),
    "expected NOT NULL violation for redirect_uris.uri_index, got {missing_uri_index:?}"
  );

  let missing_client_name_enc = match sqlx::query(
    "INSERT INTO oauth_clients (id, client_id, client_id_issued_at, client_name_enc, \
       grant_types, response_types, scope, token_endpoint_auth_method, created_at, updated_at) \
     VALUES ($1, 'not-null-client', now(), NULL, ARRAY['client_credentials'], ARRAY['token'], \
       'api:read', 'client_secret_basic', now(), now())",
  )
  .bind(Uuid::new_v4())
  .execute(&pool)
  .await
  {
    Ok(_) => {
      return Err(TestError::Setup(
        "client_name_enc NULL must be rejected".to_owned(),
      ));
    }
    Err(error) => error,
  };
  assert!(
    is_not_null_violation(&missing_client_name_enc),
    "expected NOT NULL violation for oauth_clients.client_name_enc, got {missing_client_name_enc:?}"
  );
  Ok(())
}

/// The contract migration is compiled into the binary's embedded migrator.
#[test]
fn migration_pii_contract_is_embedded_in_migrator() {
  use d_oauth::state::MIGRATOR;
  assert!(
    MIGRATOR
      .migrations
      .iter()
      .any(|migration| migration.version == PII_CONTRACT_VERSION),
    "contract migration ({PII_CONTRACT_VERSION}) is not embedded in MIGRATOR"
  );
}
