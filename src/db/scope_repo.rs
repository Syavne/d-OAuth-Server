//! `scopes` catalog repository (runtime-managed, starts empty).
//!
//! Single source of truth for `scopes_supported`; populated only via
//! `config sync` / `scope create`, never by migrations. A scope row may only be
//! deleted while no `user_scopes` entitlement references it, so the catalog
//! cannot silently strip an entitlement's target.

use sqlx::{Postgres, Transaction};

use crate::error::AppError;

/// Outcome of an idempotent catalog upsert inside a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeUpsertState {
  /// A new scope row was inserted.
  Created,
  /// An existing row's description or enabled state changed.
  Updated,
  /// The existing row already matched the input.
  Unchanged,
}

/// A catalog scope entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeRecord {
  /// Scope token (primary key).
  pub name: String,
  /// Human-readable description.
  pub description: String,
  /// Whether the scope is offered in discovery and may be requested.
  pub enabled: bool,
}

/// Insert a scope or update its description, preserving its `enabled` state.
///
/// Idempotent, so `config sync` may run repeatedly: a scope disabled by an
/// operator is not silently re-enabled by a later sync.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn upsert(
  pool: &sqlx::PgPool,
  name: &str,
  description: &str,
) -> Result<ScopeRecord, AppError> {
  let record = sqlx::query_as!(
    ScopeRecord,
    r#"INSERT INTO scopes (name, description, enabled, created_at, updated_at)
       VALUES ($1, $2, true, now(), now())
       ON CONFLICT (name) DO UPDATE
         SET description = EXCLUDED.description, updated_at = now()
       RETURNING name, description, enabled"#,
    name,
    description,
  )
  .fetch_one(pool)
  .await?;
  Ok(record)
}

/// Look up a scope by name; `None` when absent.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn get(pool: &sqlx::PgPool, name: &str) -> Result<Option<ScopeRecord>, AppError> {
  let record = sqlx::query_as!(
    ScopeRecord,
    r#"SELECT name, description, enabled FROM scopes WHERE name = $1"#,
    name,
  )
  .fetch_optional(pool)
  .await?;
  Ok(record)
}

/// List every enabled scope, ordered by name.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn list_enabled(pool: &sqlx::PgPool) -> Result<Vec<ScopeRecord>, AppError> {
  let records = sqlx::query_as!(
    ScopeRecord,
    r#"SELECT name, description, enabled FROM scopes
        WHERE enabled ORDER BY name"#,
  )
  .fetch_all(pool)
  .await?;
  Ok(records)
}

/// List every scope (enabled and disabled), ordered by name.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn list_all(pool: &sqlx::PgPool) -> Result<Vec<ScopeRecord>, AppError> {
  let records = sqlx::query_as!(
    ScopeRecord,
    r#"SELECT name, description, enabled FROM scopes ORDER BY name"#,
  )
  .fetch_all(pool)
  .await?;
  Ok(records)
}

/// Enable or disable a scope. Returns whether a row was updated.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn set_enabled(pool: &sqlx::PgPool, name: &str, enabled: bool) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"UPDATE scopes SET enabled = $2, updated_at = now() WHERE name = $1"#,
    name,
    enabled,
  )
  .execute(pool)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Delete a scope only when no `user_scopes` entitlement references it.
///
/// Returns `true` when a row was deleted. Deleting a referenced scope would
/// either cascade away entitlements or violate the foreign key, so this is a
/// guarded no-op instead.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn delete_if_unreferenced(pool: &sqlx::PgPool, name: &str) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"DELETE FROM scopes
        WHERE name = $1
          AND NOT EXISTS (SELECT 1 FROM user_scopes WHERE scope_name = $1)"#,
    name,
  )
  .execute(pool)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Transaction-scoped enable/disable. Returns whether a row was updated.
///
/// # Errors
/// Returns an error on any database failure.
pub(crate) async fn set_enabled_tx(
  tx: &mut Transaction<'_, Postgres>,
  name: &str,
  enabled: bool,
) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"UPDATE scopes SET enabled = $2, updated_at = now() WHERE name = $1"#,
    name,
    enabled,
  )
  .execute(&mut **tx)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Whether any `user_scopes` entitlement references the scope.
///
/// # Errors
/// Returns an error on any database failure.
pub(crate) async fn is_referenced_tx(
  tx: &mut Transaction<'_, Postgres>,
  name: &str,
) -> Result<bool, AppError> {
  let referenced = sqlx::query_scalar!(
    r#"SELECT EXISTS(
         SELECT 1 FROM user_scopes WHERE scope_name = $1
       ) AS "referenced!""#,
    name,
  )
  .fetch_one(&mut **tx)
  .await?;
  Ok(referenced)
}

/// Transaction-scoped deletion only when unreferenced.
///
/// # Errors
/// Returns an error on any database failure.
pub(crate) async fn delete_if_unreferenced_tx(
  tx: &mut Transaction<'_, Postgres>,
  name: &str,
) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"DELETE FROM scopes
        WHERE name = $1
          AND NOT EXISTS (SELECT 1 FROM user_scopes WHERE scope_name = $1)"#,
    name,
  )
  .execute(&mut **tx)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Transaction-scoped idempotent upsert that also applies the desired
/// `enabled` state (used by `scope create` and `config sync`).
///
/// # Errors
/// Returns an error on any database failure.
pub(crate) async fn upsert_with_enabled_tx(
  tx: &mut Transaction<'_, Postgres>,
  name: &str,
  description: &str,
  enabled: bool,
) -> Result<ScopeUpsertState, AppError> {
  let inserted = sqlx::query_scalar!(
    r#"INSERT INTO scopes (name, description, enabled, created_at, updated_at)
       VALUES ($1, $2, $3, now(), now())
       ON CONFLICT (name) DO UPDATE
         SET description = EXCLUDED.description,
             enabled = EXCLUDED.enabled,
             updated_at = now()
         WHERE scopes.description IS DISTINCT FROM EXCLUDED.description
            OR scopes.enabled IS DISTINCT FROM EXCLUDED.enabled
       RETURNING (xmax = 0) AS "inserted!""#,
    name,
    description,
    enabled,
  )
  .fetch_optional(&mut **tx)
  .await?;
  Ok(match inserted {
    Some(true) => ScopeUpsertState::Created,
    Some(false) => ScopeUpsertState::Updated,
    None => ScopeUpsertState::Unchanged,
  })
}
