//! Service tests for the shared admin user-mutation service.
//!
//! Each test gets a fresh migrated Postgres database from the shared compose
//! server and unique Redis key prefixes, so parallel `cargo nextest` processes
//! never observe each other's rows or keys.

use std::sync::Arc;

use secrecy::ExposeSecret as _;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use super::{ServiceDeps, ServiceError, create_user, enable_user, enroll_totp};
use crate::{
  admin::service,
  config::Config,
  db::{scope_repo, user_repo, user_scope_repo},
  protocol::token::{ClientKind, MintRequest, SenderProof, TokenFormat, TokenService},
  state::RedisConn,
  store::Store,
};

/// Boxed test error (no `unwrap`/`expect` under the crate deny lints).
type TestError = Box<dyn std::error::Error + Send + Sync>;

/// Live handles for one service test.
struct Harness {
  _db: crate::test_guard::Lease<crate::db::test_support::Db>,
  pool: PgPool,
  conn: RedisConn,
  store: Store,
  config: Arc<Config>,
}

async fn harness() -> Result<Harness, TestError> {
  let (db, pool) = crate::db::test_support::migrated_pool().await?;
  let redis_url = crate::test_support::test_redis_url();
  let manager = crate::test_support::redis_manager().await?;
  let (token_prefix, ratelimit_prefix) = crate::test_support::unique_prefixes();
  let fixture = json!({
    "issuer": "https://auth.example.test",
    "environment": "development",
    "tls": {"cert_path": "/tmp/admin-service-test-cert.pem", "key_path": "/tmp/admin-service-test-key.pem"},
    "database": {"url": "postgres://127.0.0.1:1/admin-service"},
    "redis": {
      "url": redis_url,
      "durability": "waitaof",
      "response_timeout_secs": 8,
      "token_key_prefix": token_prefix,
      "ratelimit_key_prefix": ratelimit_prefix,
    },
    "token_pepper": "admin-service-test-pepper-0123456789abcdef",
    "totp_encryption_key": "admin-service-test-totp-key-0123456789abcdef",
    "pii_encryption_key": "admin-service-test-pii-key-0123456789abcdef",
    "argon2": {"memory_kib": 8192, "iterations": 1, "parallelism": 1},
  });
  let source = ::config::Config::try_from(&fixture)?;
  let config = Arc::new(Config::from_source(source)?);
  let store = Store::from_config(&config.redis);
  Ok(Harness {
    _db: db,
    pool,
    conn: RedisConn::Single(manager),
    store,
    config,
  })
}

fn deps(harness: &Harness) -> ServiceDeps<'_> {
  ServiceDeps {
    pool: &harness.pool,
    keys: &harness.config.keys,
    config: &harness.config,
  }
}

fn unique_email(prefix: &str) -> String {
  format!("{prefix}-{}@example.test", Uuid::new_v4().simple())
}

async fn create_admin(harness: &Harness, email: &str) -> Result<Uuid, TestError> {
  let deps = deps(harness);
  Ok(
    create_user(&deps, email, "correct-horse-admin-01", true)
      .await?
      .id,
  )
}

async fn create_plain(harness: &Harness, email: &str) -> Result<Uuid, TestError> {
  let deps = deps(harness);
  Ok(
    create_user(&deps, email, "correct-horse-user-01", false)
      .await?
      .id,
  )
}

async fn seed_scope(harness: &Harness, name: &str) -> Result<(), TestError> {
  scope_repo::upsert(&harness.pool, name, "service test scope").await?;
  Ok(())
}

/// A lazy Redis connection that is never actually dialed (fails on use).
fn dead_conn() -> Result<RedisConn, TestError> {
  let client = redis::Client::open("redis://127.0.0.1:1")?;
  let manager = redis::aio::ConnectionManager::new_lazy_with_config(
    client,
    redis::aio::ConnectionManagerConfig::new()
      .set_number_of_retries(0)
      .set_response_timeout(Some(std::time::Duration::from_millis(200)))
      .set_connection_timeout(Some(std::time::Duration::from_millis(200))),
  )?;
  Ok(RedisConn::Single(manager))
}

async fn key_exists(conn: &mut RedisConn, key: &str) -> Result<bool, TestError> {
  let count: i64 = redis::cmd("EXISTS").arg(key).query_async(conn).await?;
  Ok(count > 0)
}

/// Mint one opaque pair whose subject is the user's id, matching what
/// `purge_subject(email, id)` sweeps.
async fn mint_subject_pair(
  harness: &Harness,
  conn: &mut RedisConn,
  user_id: Uuid,
) -> Result<(String, String), TestError> {
  let token_service = TokenService::new(&harness.config.ttl, &harness.config.keys)?;
  let minted = token_service
    .mint(
      conn,
      &harness.store,
      &MintRequest {
        client_id: "service-test-client".to_owned(),
        client_kind: ClientKind::Confidential,
        dpop_required: false,
        subject: user_id.to_string(),
        scope: "service:read".to_owned(),
        access_scope: "service:read".to_owned(),
        grant_id: Uuid::new_v4().to_string(),
        proof: SenderProof {
          dpop_jkt: None,
          mtls_x5t_s256: None,
        },
        aud: Vec::new(),
        refresh_aud: Vec::new(),
        format: TokenFormat::Opaque,
      },
      time::OffsetDateTime::now_utc().unix_timestamp(),
    )
    .await?;
  Ok((minted.access_hash, minted.refresh_hash))
}

async fn flags(pool: &PgPool, user_id: Uuid) -> Result<(bool, bool, i64), TestError> {
  let row: (bool, bool, i64) =
    sqlx::query_as("SELECT disabled, tombstone, version FROM users WHERE id = $1")
      .bind(user_id)
      .fetch_one(pool)
      .await?;
  Ok(row)
}

#[tokio::test]
async fn service_create_user_hashes_password() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-create");
  let deps = deps(&harness);
  let record = create_user(&deps, &email, "correct-horse-01", false).await?;
  assert_eq!(record.email, email);
  assert!(record.must_change_password);
  assert!(!record.tombstone);
  assert_eq!(record.version, 1);

  let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
    .bind(record.id)
    .fetch_one(&harness.pool)
    .await?;
  assert!(hash.starts_with("$argon2id$"));
  assert!(!hash.contains("correct-horse-01"));
  assert_eq!(
    user_repo::verify_password(
      &harness.pool,
      &harness.config.keys,
      &email,
      "correct-horse-01"
    )
    .await?,
    user_repo::PasswordVerdict::Matched
  );
  Ok(())
}

#[tokio::test]
async fn service_create_user_duplicate_is_payload_free() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-duplicate");
  let deps = deps(&harness);
  create_user(&deps, &email, "correct-horse-01", false).await?;
  let error = match create_user(&deps, &email.to_uppercase(), "correct-horse-02", false).await {
    Err(error) => error,
    Ok(_) => return Err("duplicate email must be rejected".into()),
  };
  assert!(matches!(error, ServiceError::DuplicateEmail));
  let rendered = format!("{error}");
  let debugged = format!("{error:?}");
  assert!(!rendered.contains(&email) && !rendered.contains('@'));
  assert!(!debugged.contains(&email) && !debugged.contains('@'));
  Ok(())
}

#[tokio::test]
async fn service_enroll_totp_returns_once() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-totp");
  let user_id = create_plain(&harness, &email).await?;
  let deps = deps(&harness);
  let enrollment = enroll_totp(&deps, user_id).await?;
  assert!(!enrollment.secret.is_empty());
  assert!(enrollment.uri.starts_with("otpauth://totp/"));

  let debugged = format!("{enrollment:?}");
  assert!(debugged.contains("[REDACTED]"), "{debugged}");
  assert!(!debugged.contains(enrollment.secret.as_str()));
  assert!(!debugged.contains(enrollment.uri.as_str()));

  let (blob, enabled): (Option<Vec<u8>>, bool) =
    sqlx::query_as("SELECT totp_secret_enc, totp_enabled FROM users WHERE id = $1")
      .bind(user_id)
      .fetch_one(&harness.pool)
      .await?;
  let blob = blob.ok_or("totp_secret_enc must be stored")?;
  assert!(enabled, "enrollment enables TOTP");
  assert!(
    !blob
      .windows(enrollment.secret.len())
      .any(|window| window == enrollment.secret.as_bytes()),
    "plaintext TOTP secret must never be stored"
  );
  assert_eq!(
    crate::crypto::totp::decrypt_secret(&harness.config.keys, &blob)?,
    enrollment.secret.as_str()
  );

  let missing = match enroll_totp(&deps, Uuid::new_v4()).await {
    Err(ServiceError::NotFound) => true,
    Err(other) => return Err(format!("expected NotFound, got {other:?}").into()),
    Ok(_) => false,
  };
  assert!(missing, "unknown user enrollment must be NotFound");
  Ok(())
}

#[tokio::test]
async fn service_enable_user_rejects_tombstoned() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-enable-tombstone");
  let user_id = create_plain(&harness, &email).await?;
  sqlx::query("UPDATE users SET disabled = true, tombstone = true WHERE id = $1")
    .bind(user_id)
    .execute(&harness.pool)
    .await?;
  let deps = deps(&harness);
  let error = match enable_user(&deps, user_id).await {
    Err(error) => error,
    Ok(()) => return Err("enabling a tombstoned user must fail".into()),
  };
  assert!(matches!(error, ServiceError::Tombstoned));
  let (disabled, tombstone, _version) = flags(&harness.pool, user_id).await?;
  assert!(disabled && tombstone, "a tombstoned user stays dead");
  Ok(())
}

#[tokio::test]
async fn service_grant_entitlement_requires_catalog_scope() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-grant");
  let user_id = create_plain(&harness, &email).await?;
  let deps = deps(&harness);
  let missing_scope = format!("service:missing-{}", Uuid::new_v4().simple());
  let error = match service::grant_entitlement(&deps, user_id, &missing_scope, None).await {
    Err(error) => error,
    Ok(()) => return Err("granting an unknown catalog scope must fail".into()),
  };
  assert!(matches!(error, ServiceError::ScopeNotFound));
  assert!(
    user_scope_repo::list_for_user(&harness.pool, user_id)
      .await?
      .is_empty()
  );

  let scope = format!("service:read-{}", Uuid::new_v4().simple());
  seed_scope(&harness, &scope).await?;
  service::grant_entitlement(&deps, user_id, &scope, Some(user_id)).await?;
  assert_eq!(
    service::list_entitlements(&deps, user_id).await?,
    vec![scope]
  );
  Ok(())
}

#[tokio::test]
async fn service_find_user_by_email_and_id() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-find");
  let user_id = create_plain(&harness, &email).await?;
  let deps = deps(&harness);
  let by_email = service::find_user_by_email(&deps, &email.to_uppercase())
    .await?
    .ok_or("find_user_by_email must resolve a case variant")?;
  let by_id = service::find_user_by_id(&deps, user_id)
    .await?
    .ok_or("find_user_by_id must resolve the created user")?;
  assert_eq!(by_email.id, user_id);
  assert_eq!(by_id, by_email);
  assert_eq!(by_email.email, email);
  assert!(
    service::find_user_by_email(&deps, &unique_email("missing"))
      .await?
      .is_none()
  );
  assert!(
    service::find_user_by_id(&deps, Uuid::new_v4())
      .await?
      .is_none()
  );
  Ok(())
}

#[tokio::test]
async fn service_disable_purges_before_flag() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-disable");
  let user_id = create_plain(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let (access_hash, refresh_hash) = mint_subject_pair(&harness, &mut conn, user_id).await?;
  let access_key = harness.store.access_key(&access_hash);
  let refresh_key = harness.store.refresh_key(&refresh_hash);
  assert!(key_exists(&mut conn, &access_key).await?);
  assert!(key_exists(&mut conn, &refresh_key).await?);

  let deps = deps(&harness);
  service::disable_user(&deps, &mut conn, &harness.store, user_id).await?;
  assert!(!key_exists(&mut conn, &access_key).await?);
  assert!(!key_exists(&mut conn, &refresh_key).await?);
  let (disabled, tombstone, version) = flags(&harness.pool, user_id).await?;
  assert!(disabled, "disable flips users.disabled");
  assert!(!tombstone, "disable does not tombstone");
  assert_eq!(version, 2, "the trigger bumps the version");
  Ok(())
}

#[tokio::test]
async fn service_disable_redis_down_leaves_row_unchanged() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-disable-outage");
  let user_id = create_plain(&harness, &email).await?;
  let mut live = harness.conn.clone();
  let (access_hash, refresh_hash) = mint_subject_pair(&harness, &mut live, user_id).await?;
  let access_key = harness.store.access_key(&access_hash);
  let refresh_key = harness.store.refresh_key(&refresh_hash);

  let mut dead = dead_conn()?;
  let deps = deps(&harness);
  let outcome = service::disable_user(&deps, &mut dead, &harness.store, user_id).await;
  match outcome {
    Err(ServiceError::App(_) | ServiceError::Store(_)) => {}
    Err(other) => return Err(format!("expected a store failure, got {other:?}").into()),
    Ok(_) => return Err("disable must fail closed when Redis is down".into()),
  }
  let (disabled, tombstone, version) = flags(&harness.pool, user_id).await?;
  assert!(!disabled, "a failed purge leaves disabled false");
  assert!(!tombstone);
  assert_eq!(version, 1, "a failed purge leaves the row unchanged");
  assert!(key_exists(&mut live, &access_key).await?);
  assert!(key_exists(&mut live, &refresh_key).await?);
  Ok(())
}

#[tokio::test]
async fn service_disable_tombstoned_keeps_tombstone() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-disable-tombstoned");
  let user_id = create_plain(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let deps = deps(&harness);
  service::tombstone_user(&deps, &mut conn, &harness.store, user_id).await?;
  let (disabled, tombstone, version) = flags(&harness.pool, user_id).await?;
  assert!(disabled && tombstone, "tombstone flips both flags");

  assert_eq!(
    service::disable_user(&deps, &mut conn, &harness.store, user_id).await?,
    service::DisableOutcome::AlreadyTombstoned,
    "disabling a tombstoned user must report the no-op"
  );
  let (disabled, tombstone, after_version) = flags(&harness.pool, user_id).await?;
  assert!(
    disabled && tombstone,
    "disabling a tombstoned user must not clear the tombstone"
  );
  assert_eq!(
    after_version, version,
    "disabling a tombstoned user is a no-op"
  );
  let error = match enable_user(&deps, user_id).await {
    Err(error) => error,
    Ok(()) => return Err("a tombstoned user must never be re-enabled".into()),
  };
  assert!(matches!(error, ServiceError::Tombstoned));
  Ok(())
}

#[tokio::test]
async fn service_tombstone_purges_before_flag() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-tombstone");
  let user_id = create_plain(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let (access_hash, refresh_hash) = mint_subject_pair(&harness, &mut conn, user_id).await?;
  let access_key = harness.store.access_key(&access_hash);
  let refresh_key = harness.store.refresh_key(&refresh_hash);

  let deps = deps(&harness);
  service::tombstone_user(&deps, &mut conn, &harness.store, user_id).await?;
  assert!(!key_exists(&mut conn, &access_key).await?);
  assert!(!key_exists(&mut conn, &refresh_key).await?);
  let (disabled, tombstone, version) = flags(&harness.pool, user_id).await?;
  assert!(disabled && tombstone, "tombstone flips both flags");
  assert_eq!(version, 2, "the trigger bumps the version");
  Ok(())
}

#[tokio::test]
async fn service_tombstone_redis_down_leaves_row_unchanged() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-tombstone-outage");
  let user_id = create_plain(&harness, &email).await?;
  let mut dead = dead_conn()?;
  let deps = deps(&harness);
  let outcome = service::tombstone_user(&deps, &mut dead, &harness.store, user_id).await;
  match outcome {
    Err(ServiceError::App(_) | ServiceError::Store(_)) => {}
    Err(other) => return Err(format!("expected a store failure, got {other:?}").into()),
    Ok(()) => return Err("tombstone must fail closed when Redis is down".into()),
  }
  let (disabled, tombstone, version) = flags(&harness.pool, user_id).await?;
  assert!(
    !disabled && !tombstone,
    "a failed purge leaves both flags false"
  );
  assert_eq!(version, 1, "a failed purge leaves the row unchanged");
  Ok(())
}

#[tokio::test]
async fn service_revoke_sessions_keeps_user_enabled() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-revoke-sessions");
  let user_id = create_plain(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let (access_hash, refresh_hash) = mint_subject_pair(&harness, &mut conn, user_id).await?;
  let access_key = harness.store.access_key(&access_hash);
  let refresh_key = harness.store.refresh_key(&refresh_hash);

  let deps = deps(&harness);
  let summary = service::revoke_sessions(&deps, &mut conn, &harness.store, user_id).await?;
  assert_eq!(
    summary.grants, 1,
    "the minted grant family is cascade-revoked"
  );
  assert!(!key_exists(&mut conn, &access_key).await?);
  assert!(!key_exists(&mut conn, &refresh_key).await?);
  let (disabled, tombstone, version) = flags(&harness.pool, user_id).await?;
  assert!(
    !disabled && !tombstone,
    "revoke_sessions leaves the user enabled"
  );
  assert_eq!(version, 1, "revoke_sessions writes no Postgres row");
  Ok(())
}

#[tokio::test]
async fn service_last_admin_disable_refused_before_purge() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-last-admin-disable");
  let admin = create_admin(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let (access_hash, refresh_hash) = mint_subject_pair(&harness, &mut conn, admin).await?;
  let access_key = harness.store.access_key(&access_hash);
  let refresh_key = harness.store.refresh_key(&refresh_hash);

  let deps = deps(&harness);
  let error = match service::disable_user(&deps, &mut conn, &harness.store, admin).await {
    Err(error) => error,
    Ok(_) => return Err("disabling the last admin must be refused".into()),
  };
  assert!(matches!(error, ServiceError::LastAdmin));
  assert_eq!(format!("{error}"), "last enabled administrator");
  let (disabled, tombstone, version) = flags(&harness.pool, admin).await?;
  assert!(!disabled && !tombstone, "the refused admin stays enabled");
  assert_eq!(version, 1, "refusal mutates no row");
  assert!(key_exists(&mut conn, &access_key).await?);
  assert!(key_exists(&mut conn, &refresh_key).await?);
  Ok(())
}

#[tokio::test]
async fn service_last_admin_tombstone_refused_before_purge() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-last-admin-tombstone");
  let admin = create_admin(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let (access_hash, refresh_hash) = mint_subject_pair(&harness, &mut conn, admin).await?;
  let access_key = harness.store.access_key(&access_hash);
  let refresh_key = harness.store.refresh_key(&refresh_hash);

  let deps = deps(&harness);
  let error = match service::tombstone_user(&deps, &mut conn, &harness.store, admin).await {
    Err(error) => error,
    Ok(()) => return Err("tombstoning the last admin must be refused".into()),
  };
  assert!(matches!(error, ServiceError::LastAdmin));
  let (disabled, tombstone, version) = flags(&harness.pool, admin).await?;
  assert!(!disabled && !tombstone, "the refused admin stays enabled");
  assert_eq!(version, 1, "refusal mutates no row");
  assert!(key_exists(&mut conn, &access_key).await?);
  assert!(key_exists(&mut conn, &refresh_key).await?);
  Ok(())
}

#[tokio::test]
async fn service_last_admin_entitlement_revoke_refused() -> Result<(), TestError> {
  let harness = harness().await?;
  let scope = format!("admin:users:read-{}", Uuid::new_v4().simple());
  seed_scope(&harness, &scope).await?;
  let email = unique_email("service-last-admin-entitlement");
  let user_id = create_plain(&harness, &email).await?;
  let deps = deps(&harness);
  service::grant_entitlement(&deps, user_id, &scope, None).await?;

  let error = match service::revoke_entitlement(&deps, user_id, &scope).await {
    Err(error) => error,
    Ok(_) => return Err("revoking the only admin entitlement must be refused".into()),
  };
  assert!(matches!(error, ServiceError::LastAdmin));
  assert_eq!(
    service::list_entitlements(&deps, user_id).await?,
    vec![scope.clone()]
  );

  // With a second protected admin the revocation is allowed.
  let second_email = unique_email("service-second-admin");
  create_admin(&harness, &second_email).await?;
  assert!(service::revoke_entitlement(&deps, user_id, &scope).await?);
  assert!(service::list_entitlements(&deps, user_id).await?.is_empty());
  Ok(())
}

#[tokio::test]
async fn service_last_admin_concurrent_one_wins() -> Result<(), TestError> {
  let harness = harness().await?;
  let admin_a = create_admin(&harness, &unique_email("service-concurrent-a")).await?;
  let admin_b = create_admin(&harness, &unique_email("service-concurrent-b")).await?;
  let deps = deps(&harness);
  let store = &harness.store;
  let mut conn_a = harness.conn.clone();
  let mut conn_b = harness.conn.clone();
  let (result_a, result_b) = tokio::join!(
    service::disable_user(&deps, &mut conn_a, store, admin_a),
    service::disable_user(&deps, &mut conn_b, store, admin_b),
  );
  let successes = usize::from(result_a.is_ok()) + usize::from(result_b.is_ok());
  let last_admin_refusals = usize::from(matches!(result_a, Err(ServiceError::LastAdmin)))
    + usize::from(matches!(result_b, Err(ServiceError::LastAdmin)));
  assert_eq!(successes, 1, "exactly one concurrent disable succeeds");
  assert_eq!(last_admin_refusals, 1, "exactly one gets LastAdmin");
  let (disabled_a, _, _) = flags(&harness.pool, admin_a).await?;
  let (disabled_b, _, _) = flags(&harness.pool, admin_b).await?;
  assert_ne!(disabled_a, disabled_b, "exactly one admin is disabled");
  Ok(())
}

#[tokio::test]
async fn service_two_admins_disable_one_ok() -> Result<(), TestError> {
  let harness = harness().await?;
  let admin_a = create_admin(&harness, &unique_email("service-two-a")).await?;
  let admin_b = create_admin(&harness, &unique_email("service-two-b")).await?;
  let deps = deps(&harness);
  let mut conn = harness.conn.clone();
  service::disable_user(&deps, &mut conn, &harness.store, admin_a).await?;
  let (disabled_a, _, _) = flags(&harness.pool, admin_a).await?;
  let (disabled_b, _, _) = flags(&harness.pool, admin_b).await?;
  assert!(disabled_a, "the target admin is disabled");
  assert!(!disabled_b, "the remaining admin stays enabled");
  Ok(())
}

#[tokio::test]
async fn service_enable_after_disable_no_resurrected_sessions() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-enable");
  let user_id = create_plain(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let (access_hash, refresh_hash) = mint_subject_pair(&harness, &mut conn, user_id).await?;
  let access_key = harness.store.access_key(&access_hash);
  let refresh_key = harness.store.refresh_key(&refresh_hash);
  let session_key = harness.store.session_key("service-enable-session");
  let _: () = redis::cmd("HSET")
    .arg(&session_key)
    .arg("subject")
    .arg(&email)
    .arg("mfa_verified")
    .arg("true")
    .query_async(&mut conn)
    .await?;
  let _: () = redis::cmd("PEXPIRE")
    .arg(&session_key)
    .arg(60_000)
    .query_async(&mut conn)
    .await?;

  let deps = deps(&harness);
  service::disable_user(&deps, &mut conn, &harness.store, user_id).await?;
  assert!(!key_exists(&mut conn, &access_key).await?);
  assert!(!key_exists(&mut conn, &refresh_key).await?);
  assert!(!key_exists(&mut conn, &session_key).await?);

  service::enable_user(&deps, user_id).await?;
  let (disabled, tombstone, version) = flags(&harness.pool, user_id).await?;
  assert!(!disabled, "enable flips disabled false");
  assert!(!tombstone, "enable does not tombstone");
  assert_eq!(version, 3, "disable + enable each bump the version");
  assert!(
    !key_exists(&mut conn, &access_key).await?,
    "access token must not be resurrected"
  );
  assert!(
    !key_exists(&mut conn, &refresh_key).await?,
    "refresh token must not be resurrected"
  );
  assert!(
    !key_exists(&mut conn, &session_key).await?,
    "session must not be resurrected"
  );
  Ok(())
}

#[tokio::test]
async fn service_unlock_account_clears_lockout() -> Result<(), TestError> {
  let harness = harness().await?;
  let email = unique_email("service-unlock");
  let user_id = create_plain(&harness, &email).await?;
  let mut conn = harness.conn.clone();
  let policy = user_repo::LockoutPolicy::new(5, 20, std::time::Duration::from_secs(900))
    .ok_or("lockout policy must be valid")?;
  for _ in 0..5 {
    user_repo::register_login_failure(&mut conn, &harness.store, policy, &email, None).await?;
  }
  let deps = deps(&harness);
  let removed = service::unlock_account(&deps, &mut conn, &harness.store, user_id).await?;
  assert_eq!(removed, 1, "the account lockout counter is cleared");
  assert!(
    !user_repo::is_locked_out(&mut conn, &harness.store, policy, &email, None).await?,
    "the account is unlocked"
  );
  let missing =
    match service::unlock_account(&deps, &mut conn, &harness.store, Uuid::new_v4()).await {
      Err(ServiceError::NotFound) => true,
      Err(other) => return Err(format!("expected NotFound, got {other:?}").into()),
      Ok(_) => false,
    };
  assert!(missing);
  Ok(())
}

#[tokio::test]
async fn service_create_user_rejects_empty_credentials() -> Result<(), TestError> {
  let harness = harness().await?;
  let deps = deps(&harness);
  for (email, password) in [
    ("   ", "correct-horse-01"),
    ("empty-password@example.test", "   "),
  ] {
    let error = match create_user(&deps, email, password, false).await {
      Err(error) => error,
      Ok(_) => return Err("empty credentials must be rejected".into()),
    };
    assert!(matches!(error, ServiceError::InvalidInput));
    let rendered = format!("{error}");
    let debugged = format!("{error:?}");
    assert!(!rendered.contains('@') && !debugged.contains('@'));
    assert!(!rendered.contains(password) && !debugged.contains(password));
  }
  let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
    .fetch_one(&harness.pool)
    .await?;
  assert_eq!(users, 0, "invalid input writes no user row");
  Ok(())
}

#[tokio::test]
async fn service_set_admin_demotion_guards_last_admin() -> Result<(), TestError> {
  let harness = harness().await?;
  let admin_a = create_admin(&harness, &unique_email("service-demote-a")).await?;
  let deps = deps(&harness);
  let error = match service::set_admin(&deps, admin_a, false).await {
    Err(error) => error,
    Ok(()) => return Err("demoting the last admin must be refused".into()),
  };
  assert!(matches!(error, ServiceError::LastAdmin));
  let still_admin: bool = sqlx::query_scalar("SELECT is_admin FROM users WHERE id = $1")
    .bind(admin_a)
    .fetch_one(&harness.pool)
    .await?;
  assert!(still_admin, "a refused demotion leaves is_admin true");

  let admin_b = create_admin(&harness, &unique_email("service-demote-b")).await?;
  service::set_admin(&deps, admin_a, false).await?;
  let demoted: bool = sqlx::query_scalar("SELECT is_admin FROM users WHERE id = $1")
    .bind(admin_a)
    .fetch_one(&harness.pool)
    .await?;
  assert!(!demoted, "demotion with a second admin succeeds");
  let error = match service::set_admin(&deps, admin_b, false).await {
    Err(error) => error,
    Ok(()) => return Err("demoting the remaining admin must be refused".into()),
  };
  assert!(matches!(error, ServiceError::LastAdmin));
  Ok(())
}

#[tokio::test]
async fn service_scope_disable_guards_last_admin() -> Result<(), TestError> {
  let harness = harness().await?;
  let scope = format!("admin:users:read-{}", Uuid::new_v4().simple());
  seed_scope(&harness, &scope).await?;
  let deps = deps(&harness);
  let user_id = create_plain(&harness, &unique_email("service-scope-guard")).await?;
  service::grant_entitlement(&deps, user_id, &scope, None).await?;

  let refused = |result: Result<(), ServiceError>| -> Result<(), TestError> {
    match result {
      Err(ServiceError::LastAdmin) => Ok(()),
      Err(other) => Err(format!("expected LastAdmin, got {other:?}").into()),
      Ok(()) => Err("the last protected admin must be guarded".into()),
    }
  };
  refused(service::set_scope_enabled(&deps, &scope, false).await)?;
  match service::delete_scope(&deps, &scope).await {
    Err(ServiceError::LastAdmin) => {}
    Err(other) => return Err(format!("expected LastAdmin, got {other:?}").into()),
    Ok(outcome) => return Err(format!("delete must be refused, got {outcome:?}").into()),
  }
  match service::upsert_scope(&deps, &scope, "desc", false).await {
    Err(ServiceError::LastAdmin) => {}
    Err(other) => return Err(format!("expected LastAdmin, got {other:?}").into()),
    Ok(outcome) => return Err(format!("upsert disable must be refused, got {outcome:?}").into()),
  }
  let scope_record = scope_repo::get(&harness.pool, &scope)
    .await?
    .ok_or("scope must still exist")?;
  assert!(
    scope_record.enabled,
    "refused mutations leave the scope enabled"
  );

  // With another protected admin the same scope disable is allowed.
  create_admin(&harness, &unique_email("service-scope-guard-second")).await?;
  service::set_scope_enabled(&deps, &scope, false).await?;
  assert!(
    !scope_repo::get(&harness.pool, &scope)
      .await?
      .ok_or("scope missing")?
      .enabled
  );
  service::set_scope_enabled(&deps, &scope, true).await?;
  assert_eq!(
    service::delete_scope(&deps, &scope).await?,
    service::ScopeDeleteOutcome::Disabled,
    "a referenced scope is disabled, not deleted"
  );
  Ok(())
}

/// Covers the guarded-error and non-found branches of the shared service that
/// the client-lifecycle integration gate found uncovered on the integrated
/// tree (admin module floor): unknown users and scopes, the unreferenced
/// delete path, the upsert-updated outcome, and the `sqlx` error conversion.
#[tokio::test]
async fn service_admin_error_branches_fail_closed() -> Result<(), TestError> {
  let harness = harness().await?;
  let deps = deps(&harness);
  let missing_user = Uuid::new_v4();

  let error = match service::set_admin(&deps, missing_user, true).await {
    Err(error) => error,
    Ok(()) => return Err("set_admin must reject an unknown user".into()),
  };
  assert!(matches!(error, ServiceError::NotFound));

  let error = match service::revoke_entitlement(&deps, missing_user, "api:read").await {
    Err(error) => error,
    Ok(_) => return Err("revoke_entitlement must reject an unknown user".into()),
  };
  assert!(matches!(error, ServiceError::NotFound));

  let mut conn = harness.conn.clone();
  let error = match service::disable_user(&deps, &mut conn, &harness.store, missing_user).await {
    Err(error) => error,
    Ok(_) => return Err("disable_user must reject an unknown user".into()),
  };
  assert!(matches!(error, ServiceError::NotFound));

  let missing_scope = format!("missing:{}", Uuid::new_v4().simple());
  let error = match service::set_scope_enabled(&deps, &missing_scope, true).await {
    Err(error) => error,
    Ok(()) => return Err("enabling an unknown scope must fail".into()),
  };
  assert!(matches!(error, ServiceError::ScopeNotFound));
  let error = match service::set_scope_enabled(&deps, &missing_scope, false).await {
    Err(error) => error,
    Ok(()) => return Err("disabling an unknown scope must fail".into()),
  };
  assert!(matches!(error, ServiceError::ScopeNotFound));
  let error = match service::delete_scope(&deps, &missing_scope).await {
    Err(error) => error,
    Ok(outcome) => {
      return Err(format!("deleting an unknown scope must fail, got {outcome:?}").into());
    }
  };
  assert!(matches!(error, ServiceError::ScopeNotFound));

  let unreferenced = format!("free:{}", Uuid::new_v4().simple());
  seed_scope(&harness, &unreferenced).await?;
  assert_eq!(
    service::delete_scope(&deps, &unreferenced).await?,
    service::ScopeDeleteOutcome::Deleted,
  );

  let updated = format!("update:{}", Uuid::new_v4().simple());
  seed_scope(&harness, &updated).await?;
  assert_eq!(
    service::upsert_scope(&deps, &updated, "changed description", true).await?,
    service::ScopeUpsertOutcome::Updated,
  );

  // A closed pool maps sqlx errors through `ServiceError::from`.
  let closed = sqlx::postgres::PgPoolOptions::new()
    .max_connections(1)
    .connect_lazy(harness.config.database.url.expose_secret())?;
  closed.close().await;
  let closed_deps = ServiceDeps {
    pool: &closed,
    keys: &harness.config.keys,
    config: &harness.config,
  };
  let error = match service::set_admin(&closed_deps, Uuid::new_v4(), true).await {
    Err(error) => error,
    Ok(()) => return Err("a closed pool must fail".into()),
  };
  assert!(matches!(error, ServiceError::App(_)));
  Ok(())
}

/// A corrupt sealed email must fail closed before any row mutation.
#[tokio::test]
async fn service_admin_corrupt_email_fails_closed() -> Result<(), TestError> {
  let harness = harness().await?;
  let user_id = create_plain(&harness, &unique_email("service-corrupt-email")).await?;
  sqlx::query("UPDATE users SET email_enc = $2 WHERE id = $1")
    .bind(user_id)
    .bind(vec![0u8; 32])
    .execute(&harness.pool)
    .await?;
  let deps = deps(&harness);
  let mut conn = harness.conn.clone();
  let error = match service::disable_user(&deps, &mut conn, &harness.store, user_id).await {
    Err(error) => error,
    Ok(_) => return Err("a corrupt email ciphertext must fail closed".into()),
  };
  assert!(matches!(
    error,
    ServiceError::App(crate::error::AppError::PiiDecrypt)
  ));
  Ok(())
}
