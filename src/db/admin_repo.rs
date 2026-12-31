//! Transactional queries for the shared admin user-mutation service and the
//! catalog-scope guard.
//!
//! Every query that checks or mutates the protected-administrator set lives
//! here as a `query!`/`query_as!`/`query_scalar!` macro so the offline `.sqlx`
//! cache verifies it at compile time. The service owns the transaction
//! boundary, the advisory lock, and the purge-before-flag ordering; these
//! helpers only read/write rows on the caller's connection/transaction.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::AppError;

/// Prefix of catalog scopes that grant admin-user privileges.
pub const ADMIN_SCOPE_PREFIX: &str = "admin:users:";

/// The locked user-row fields the service needs inside a guard transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedUserRow {
  /// Sealed canonical email.
  pub email_enc: Vec<u8>,
  /// Whether the account is disabled.
  pub disabled: bool,
  /// Whether the account is tombstoned.
  pub tombstone: bool,
  /// Whether the account carries the `is_admin` flag.
  pub is_admin: bool,
}

/// Take the transaction-scoped admin guard lock shared with bootstrap.
///
/// The advisory lock key is deliberately the same `hashtext` value
/// `admin bootstrap` holds in its transaction.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn lock_admin_guard(tx: &mut Transaction<'_, Postgres>) -> Result<(), AppError> {
  sqlx::query("SELECT pg_advisory_xact_lock(hashtext('d_oauth_admin_bootstrap'))")
    .execute(&mut **tx)
    .await?;
  Ok(())
}

/// Lock one user row (`FOR UPDATE`) and return its guard-relevant fields.
///
/// # Errors
/// Returns [`AppError::PiiDecrypt`] when a pre-contract NULL `email_enc` is
/// present, or a masked database failure.
pub async fn lock_user_row(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
) -> Result<Option<LockedUserRow>, AppError> {
  let row = sqlx::query_as!(
    LockedUserRow,
    r#"SELECT email_enc, disabled, tombstone, is_admin
         FROM users
        WHERE id = $1
        FOR UPDATE"#,
    user_id,
  )
  .fetch_optional(&mut **tx)
  .await
  .map_err(crate::db::map_pii_decode)?;
  Ok(row)
}

/// Whether `user_id` belongs to the protected set: an enabled user that is
/// `is_admin` or holds an enabled `admin:users:*` catalog entitlement.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn user_is_protected(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
) -> Result<bool, AppError> {
  let protected = sqlx::query_scalar!(
    r#"SELECT EXISTS(
         SELECT 1 FROM users u
          WHERE u.id = $1
            AND NOT u.disabled
            AND (
              u.is_admin
              OR EXISTS (
                SELECT 1 FROM user_scopes us
                  JOIN scopes s ON s.name = us.scope_name
                 WHERE us.user_id = u.id
                   AND s.enabled
                   AND us.scope_name LIKE 'admin:users:%'
              )
            )
       ) AS "protected!""#,
    user_id,
  )
  .fetch_one(&mut **tx)
  .await?;
  Ok(protected)
}

/// Whether `user_id` stays protected once `scope` is removed.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn user_is_protected_without_scope(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
  scope: &str,
) -> Result<bool, AppError> {
  let protected = sqlx::query_scalar!(
    r#"SELECT EXISTS(
         SELECT 1 FROM users u
          WHERE u.id = $1
            AND NOT u.disabled
            AND (
              u.is_admin
              OR EXISTS (
                SELECT 1 FROM user_scopes us
                  JOIN scopes s ON s.name = us.scope_name
                 WHERE us.user_id = u.id
                   AND s.enabled
                   AND us.scope_name LIKE 'admin:users:%'
                   AND us.scope_name <> $2
              )
            )
       ) AS "protected!""#,
    user_id,
    scope,
  )
  .fetch_one(&mut **tx)
  .await?;
  Ok(protected)
}

/// Whether `user_id` stays protected after losing the `is_admin` flag (the
/// enabled `admin:users:*` entitlement alternative remains).
///
/// # Errors
/// Returns an error on any database failure.
pub async fn user_is_protected_without_is_admin(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
) -> Result<bool, AppError> {
  let protected = sqlx::query_scalar!(
    r#"SELECT EXISTS(
         SELECT 1 FROM users u
          WHERE u.id = $1
            AND NOT u.disabled
            AND EXISTS (
              SELECT 1 FROM user_scopes us
                JOIN scopes s ON s.name = us.scope_name
               WHERE us.user_id = u.id
                 AND s.enabled
                 AND us.scope_name LIKE 'admin:users:%'
            )
       ) AS "protected!""#,
    user_id,
  )
  .fetch_one(&mut **tx)
  .await?;
  Ok(protected)
}

/// Count protected administrators other than `user_id`.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn other_protected_count(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
) -> Result<i64, AppError> {
  let count = sqlx::query_scalar!(
    r#"SELECT COUNT(*) AS "count!"
         FROM users u
        WHERE NOT u.disabled
          AND u.id <> $1
          AND (
            u.is_admin
            OR EXISTS (
              SELECT 1 FROM user_scopes us
                JOIN scopes s ON s.name = us.scope_name
               WHERE us.user_id = u.id
                 AND s.enabled
                 AND us.scope_name LIKE 'admin:users:%'
            )
          )"#,
    user_id,
  )
  .fetch_one(&mut **tx)
  .await?;
  Ok(count)
}

/// Count the whole protected administrator set (bootstrap gate and audit).
///
/// # Errors
/// Returns an error on any database failure.
pub async fn protected_admin_count(pool: &PgPool) -> Result<i64, AppError> {
  protected_admin_count_on(pool).await
}

/// Count the protected administrator set inside the caller's transaction.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn protected_admin_count_tx(tx: &mut Transaction<'_, Postgres>) -> Result<i64, AppError> {
  protected_admin_count_on(&mut **tx).await
}

async fn protected_admin_count_on<'e, E>(executor: E) -> Result<i64, AppError>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  let count = sqlx::query_scalar!(
    r#"SELECT COUNT(*) AS "count!"
         FROM users u
        WHERE NOT u.disabled
          AND (
            u.is_admin
            OR EXISTS (
              SELECT 1 FROM user_scopes us
                JOIN scopes s ON s.name = us.scope_name
               WHERE us.user_id = u.id
                 AND s.enabled
                 AND us.scope_name LIKE 'admin:users:%'
            )
          )"#,
  )
  .fetch_one(executor)
  .await?;
  Ok(count)
}

/// Whether disabling the catalog scope `scope` would leave zero protected
/// administrators.
///
/// Only `admin:users:*` scopes participate in the protected set; any other
/// scope name returns `false`. The caller must hold the admin guard lock in
/// the same transaction.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn scope_disable_leaves_no_admins(
  tx: &mut Transaction<'_, Postgres>,
  scope: &str,
) -> Result<bool, AppError> {
  if !scope.starts_with(ADMIN_SCOPE_PREFIX) {
    return Ok(false);
  }
  let leaves_zero = sqlx::query_scalar!(
    r#"SELECT (
         EXISTS(
           SELECT 1 FROM users u
            WHERE NOT u.disabled
              AND (
                u.is_admin
                OR EXISTS (
                  SELECT 1 FROM user_scopes us
                    JOIN scopes s ON s.name = us.scope_name
                   WHERE us.user_id = u.id
                     AND s.enabled
                     AND us.scope_name LIKE 'admin:users:%'
                )
              )
         )
         AND NOT EXISTS(
           SELECT 1 FROM users u
            WHERE NOT u.disabled
              AND (
                u.is_admin
                OR EXISTS (
                  SELECT 1 FROM user_scopes us
                    JOIN scopes s ON s.name = us.scope_name
                   WHERE us.user_id = u.id
                     AND s.enabled
                     AND s.name <> $1
                     AND us.scope_name LIKE 'admin:users:%'
                )
              )
         )
       ) AS "leaves_zero!""#,
    scope,
  )
  .fetch_one(&mut **tx)
  .await?;
  Ok(leaves_zero)
}

/// Re-enable a non-tombstoned user row. Returns whether a row was updated.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn enable_user_row(pool: &PgPool, user_id: Uuid) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"UPDATE users SET disabled = false WHERE id = $1 AND tombstone = false"#,
    user_id,
  )
  .execute(pool)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Disable a user row and optionally set `tombstone = true`. An existing
/// tombstone is never cleared, so the assignment is monotonic.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn disable_user_row(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
  tombstone: bool,
) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"UPDATE users SET disabled = true, tombstone = tombstone OR $2 WHERE id = $1"#,
    user_id,
    tombstone,
  )
  .execute(&mut **tx)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Delete one user-scope entitlement row. Returns whether a row was deleted.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn delete_entitlement_row(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
  scope: &str,
) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"DELETE FROM user_scopes WHERE user_id = $1 AND scope_name = $2"#,
    user_id,
    scope,
  )
  .execute(&mut **tx)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Set or clear the `is_admin` flag inside a guard transaction.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn set_admin_row(
  tx: &mut Transaction<'_, Postgres>,
  user_id: Uuid,
  is_admin: bool,
) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"UPDATE users SET is_admin = $2 WHERE id = $1"#,
    user_id,
    is_admin,
  )
  .execute(&mut **tx)
  .await?;
  Ok(result.rows_affected() == 1)
}
