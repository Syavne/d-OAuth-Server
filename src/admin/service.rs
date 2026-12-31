//! Shared user-mutation service used by the CLI today and the admin API next.
//!
//! Owns every user mutation (`create_user`, `enroll_totp`, `disable_user`,
//! `tombstone_user`, `enable_user`, `set_admin`, `revoke_sessions`,
//! `unlock_account`, `grant_entitlement`, `revoke_entitlement`) plus the
//! lookups and the guarded catalog-scope mutations (`set_scope_enabled`,
//! `delete_scope`, `upsert_scope`). The CLI keeps its flags, prints, and audit
//! events; this module owns the database and Redis work behind them.
//!
//! Last-admin guard: the protected set is enabled users (`disabled = false`)
//! that either carry `is_admin = true` (`admin bootstrap --force` break-glass
//! marker) or hold an enabled `admin:users:*` catalog entitlement.
//! `disable_user`, `tombstone_user`, `revoke_entitlement` (when it makes the
//! target stop being protected), `set_admin` demotion, and catalog-scope
//! disable/delete/upsert-disable refuse with [`ServiceError::LastAdmin`] when
//! the operation would leave zero protected administrators. The check and the
//! mutation run in one transaction holding
//! `pg_advisory_xact_lock(hashtext('d_oauth_admin_bootstrap'))`, the same key
//! `admin bootstrap` holds in its transaction, so break-glass bootstrap and
//! removals serialize.
//!
//! Purge-before-flag: disable/tombstone abort the transaction (and leave the
//! row untouched) when `purge_subject` fails on a Redis outage; the flag flips
//! only after a successful purge.

use std::fmt;

use base64::Engine as _;
use ring::rand::{SecureRandom as _, SystemRandom};
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
  config::Config,
  crypto::{field::open_text, totp},
  db::{
    admin_repo,
    scope_repo::{self, ScopeUpsertState},
    user_repo::{self, NewUser, UserRecord},
    user_scope_repo,
  },
  error::AppError,
  keys::KeyRing,
  protocol::purge::{PurgedSubject, purge_subject},
  state::RedisConn,
  store::{Store, StoreError},
};

#[cfg(test)]
mod tests;

/// Bytes of entropy in a generated password (256-bit).
const GENERATED_BYTES: usize = 32;

/// Narrow dependencies a service call needs.
///
/// Database-only operations take this and never open Redis; Redis-touching
/// operations additionally take `conn` and `store`.
#[derive(Clone, Copy)]
pub struct ServiceDeps<'a> {
  /// Postgres pool.
  pub pool: &'a PgPool,
  /// Versioned key ring (PII email decoding, TOTP sealing).
  pub keys: &'a KeyRing,
  /// Validated runtime configuration (issuer, Argon2 parameters).
  pub config: &'a Config,
}

/// Payload-free failures of the shared user-mutation service.
///
/// No variant carries an email, scope name, password, token, or secret:
/// `Display` and `Debug` are safe for logs and HTTP problem bodies.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
  /// The referenced user does not exist.
  #[error("user not found")]
  NotFound,
  /// A user with that email already exists.
  #[error("duplicate email")]
  DuplicateEmail,
  /// The scope is not in the catalog.
  #[error("scope not found")]
  ScopeNotFound,
  /// The mutation would leave no enabled administrator.
  #[error("last enabled administrator")]
  LastAdmin,
  /// The user is tombstoned and cannot be re-enabled.
  #[error("user is tombstoned")]
  Tombstoned,
  /// A required input was empty (email, password, or another mandatory field).
  #[error("invalid input")]
  InvalidInput,
  /// A repository/application failure (client-safe `AppError`).
  #[error(transparent)]
  App(#[from] AppError),
  /// A Redis store failure (fail closed).
  #[error(transparent)]
  Store(#[from] StoreError),
}

impl From<sqlx::Error> for ServiceError {
  fn from(error: sqlx::Error) -> Self {
    Self::App(AppError::from(error))
  }
}

/// One-time TOTP enrollment material.
///
/// `Debug` is redacted: the secret and the `otpauth://` URI (which embeds the
/// secret) print their lengths plus `[REDACTED]` only.
pub struct Enrollment {
  /// Base32 TOTP secret (shown once), wiped on drop.
  pub secret: Zeroizing<String>,
  /// `otpauth://` URI for authenticator apps (embeds the secret).
  pub uri: Zeroizing<String>,
}

impl fmt::Debug for Enrollment {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Enrollment")
      .field("secret", &"[REDACTED]")
      .field("secret_len", &self.secret.len())
      .field("uri", &"[REDACTED]")
      .field("uri_len", &self.uri.len())
      .finish()
  }
}

/// Generate a fresh 256-bit password, base64url-encoded (43 characters).
///
/// The password is held in [`Zeroizing`] so it is wiped on drop.
///
/// # Errors
/// Returns [`ServiceError::App`] (fail-closed `temporarily_unavailable`) when
/// OS randomness is unavailable.
pub fn generate_password() -> Result<Zeroizing<String>, ServiceError> {
  let mut bytes = Zeroizing::new([0u8; GENERATED_BYTES]);
  SystemRandom::new()
    .fill(&mut bytes[..])
    .map_err(|_| ServiceError::App(AppError::temporarily_unavailable()))?;
  Ok(Zeroizing::new(
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes[..]),
  ))
}

/// Create an admin-provisioned user, validating the required fields and
/// hashing the password with the configured Argon2id parameters. New users
/// always start with `must_change_password`.
///
/// # Errors
/// Returns [`ServiceError::InvalidInput`] when the email or password is
/// empty/whitespace, [`ServiceError::DuplicateEmail`] on a duplicate email,
/// or [`ServiceError::App`] on a hashing/database failure.
pub async fn create_user(
  deps: &ServiceDeps<'_>,
  email: &str,
  password: &str,
  is_admin: bool,
) -> Result<UserRecord, ServiceError> {
  if email.trim().is_empty() || password.trim().is_empty() {
    return Err(ServiceError::InvalidInput);
  }
  let password_hash = crate::protocol::dcr::hash_secret(deps.config, password)
    .await
    .map_err(ServiceError::App)?;
  user_repo::create_user(
    deps.pool,
    deps.keys,
    &NewUser {
      email: email.to_owned(),
      password_hash,
      is_admin,
      must_change_password: true,
    },
  )
  .await
  .map_err(|error| match error {
    AppError::DuplicateEmail => ServiceError::DuplicateEmail,
    other => ServiceError::App(other),
  })
}

/// Look up a user by email (case-insensitive blind-index lookup).
///
/// # Errors
/// Returns a masked repository/decoding failure.
pub async fn find_user_by_email(
  deps: &ServiceDeps<'_>,
  email: &str,
) -> Result<Option<UserRecord>, ServiceError> {
  Ok(user_repo::find_by_email(deps.pool, deps.keys, email).await?)
}

/// Look up a user by primary key.
///
/// # Errors
/// Returns a masked repository/decoding failure.
pub async fn find_user_by_id(
  deps: &ServiceDeps<'_>,
  user_id: Uuid,
) -> Result<Option<UserRecord>, ServiceError> {
  Ok(user_repo::find_by_id(deps.pool, deps.keys, user_id).await?)
}

/// Enroll (or re-enroll) TOTP for a user: generate a fresh secret, seal it,
/// store it, and return the one-time material.
///
/// # Errors
/// Returns [`ServiceError::NotFound`] for an unknown user, or a masked
/// crypto/store failure.
pub async fn enroll_totp(
  deps: &ServiceDeps<'_>,
  user_id: Uuid,
) -> Result<Enrollment, ServiceError> {
  let record = find_user_by_id(deps, user_id)
    .await?
    .ok_or(ServiceError::NotFound)?;
  let secret = totp::generate_secret().map_err(|error| ServiceError::App(AppError::from(error)))?;
  let blob = totp::encrypt_secret(deps.keys, secret.as_str())
    .map_err(|error| ServiceError::App(AppError::from(error)))?;
  let updated = user_repo::set_totp_secret(deps.pool, user_id, &blob)
    .await
    .map_err(ServiceError::from)?;
  if !updated {
    return Err(ServiceError::NotFound);
  }
  let uri = Zeroizing::new(totp::otpauth_uri(
    &deps.config.issuer,
    &record.email,
    secret.as_str(),
  ));
  Ok(Enrollment { secret, uri })
}

/// Grant a catalog scope entitlement to a user. Idempotent; the scope must
/// exist in the catalog.
///
/// # Errors
/// Returns [`ServiceError::NotFound`] for an unknown user,
/// [`ServiceError::ScopeNotFound`] when the catalog has no such scope, or a
/// masked database failure.
pub async fn grant_entitlement(
  deps: &ServiceDeps<'_>,
  user_id: Uuid,
  scope: &str,
  granted_by: Option<Uuid>,
) -> Result<(), ServiceError> {
  find_user_by_id(deps, user_id)
    .await?
    .ok_or(ServiceError::NotFound)?;
  if scope_repo::get(deps.pool, scope).await?.is_none() {
    return Err(ServiceError::ScopeNotFound);
  }
  user_scope_repo::entitle(deps.pool, user_id, scope, granted_by).await?;
  Ok(())
}

/// List a user's entitled scope names, ordered by name.
///
/// # Errors
/// Returns [`ServiceError::NotFound`] for an unknown user or a masked
/// database failure.
pub async fn list_entitlements(
  deps: &ServiceDeps<'_>,
  user_id: Uuid,
) -> Result<Vec<String>, ServiceError> {
  find_user_by_id(deps, user_id)
    .await?
    .ok_or(ServiceError::NotFound)?;
  Ok(user_scope_repo::list_for_user(deps.pool, user_id).await?)
}

/// Re-enable a disabled user; a tombstoned user is never resurrected.
///
/// # Errors
/// Returns [`ServiceError::NotFound`] for an unknown user,
/// [`ServiceError::Tombstoned`] for a tombstoned row, or a masked database
/// failure.
pub async fn enable_user(deps: &ServiceDeps<'_>, user_id: Uuid) -> Result<(), ServiceError> {
  let record = find_user_by_id(deps, user_id)
    .await?
    .ok_or(ServiceError::NotFound)?;
  if record.tombstone {
    return Err(ServiceError::Tombstoned);
  }
  if admin_repo::enable_user_row(deps.pool, user_id).await? {
    return Ok(());
  }
  // The row changed between the read and the update: distinguish a missing
  // row from a concurrent tombstone instead of silently reporting success.
  let current = find_user_by_id(deps, user_id)
    .await?
    .ok_or(ServiceError::NotFound)?;
  if current.tombstone {
    return Err(ServiceError::Tombstoned);
  }
  Ok(())
}

/// Promote or demote an administrator under the admin guard.
///
/// Demotion refuses with [`ServiceError::LastAdmin`] when clearing
/// `is_admin` would leave zero protected administrators.
///
/// # Errors
/// Returns [`ServiceError::LastAdmin`] on the guard refusal,
/// [`ServiceError::NotFound`] for an unknown user, or a masked database
/// failure.
pub async fn set_admin(
  deps: &ServiceDeps<'_>,
  user_id: Uuid,
  is_admin: bool,
) -> Result<(), ServiceError> {
  let mut tx = deps.pool.begin().await?;
  admin_repo::lock_admin_guard(&mut tx).await?;
  if admin_repo::lock_user_row(&mut tx, user_id).await?.is_none() {
    tx.rollback().await?;
    return Err(ServiceError::NotFound);
  }
  if !is_admin {
    let currently_protected = admin_repo::user_is_protected(&mut tx, user_id).await?;
    let stays_protected = admin_repo::user_is_protected_without_is_admin(&mut tx, user_id).await?;
    if currently_protected && !stays_protected {
      let others = admin_repo::other_protected_count(&mut tx, user_id).await?;
      if others == 0 {
        tx.rollback().await?;
        return Err(ServiceError::LastAdmin);
      }
    }
  }
  admin_repo::set_admin_row(&mut tx, user_id, is_admin).await?;
  tx.commit().await?;
  Ok(())
}

/// Outcome of a guarded catalog-scope deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeDeleteOutcome {
  /// The unreferenced scope row was deleted.
  Deleted,
  /// The referenced scope row was disabled instead of deleted.
  Disabled,
}

/// Outcome of an idempotent catalog-scope upsert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeUpsertOutcome {
  /// A new scope row was inserted.
  Created,
  /// An existing row's description or enabled state changed.
  Updated,
  /// The existing row already matched the input.
  Unchanged,
}

/// Enable or disable a catalog scope under the admin guard.
///
/// Disabling an `admin:users:*` scope that would leave zero protected
/// administrators is refused with [`ServiceError::LastAdmin`] before the row
/// changes. Enabling never removes protection and is not refused.
///
/// # Errors
/// Returns [`ServiceError::ScopeNotFound`] for an unknown scope,
/// [`ServiceError::LastAdmin`] on the guard refusal, or a masked database
/// failure.
pub async fn set_scope_enabled(
  deps: &ServiceDeps<'_>,
  name: &str,
  enabled: bool,
) -> Result<(), ServiceError> {
  if enabled {
    if !scope_repo::set_enabled(deps.pool, name, true).await? {
      return Err(ServiceError::ScopeNotFound);
    }
    return Ok(());
  }
  let mut tx = deps.pool.begin().await?;
  admin_repo::lock_admin_guard(&mut tx).await?;
  if admin_repo::scope_disable_leaves_no_admins(&mut tx, name).await? {
    tx.rollback().await?;
    return Err(ServiceError::LastAdmin);
  }
  if !scope_repo::set_enabled_tx(&mut tx, name, false).await? {
    tx.rollback().await?;
    return Err(ServiceError::ScopeNotFound);
  }
  tx.commit().await?;
  Ok(())
}

/// Delete a catalog scope, or disable it when entitlements reference it.
///
/// Disabling a referenced `admin:users:*` scope that would leave zero
/// protected administrators is refused with [`ServiceError::LastAdmin`].
///
/// # Errors
/// Returns [`ServiceError::ScopeNotFound`] for an unknown scope,
/// [`ServiceError::LastAdmin`] on the guard refusal, or a masked database
/// failure.
pub async fn delete_scope(
  deps: &ServiceDeps<'_>,
  name: &str,
) -> Result<ScopeDeleteOutcome, ServiceError> {
  let mut tx = deps.pool.begin().await?;
  admin_repo::lock_admin_guard(&mut tx).await?;
  if scope_repo::is_referenced_tx(&mut tx, name).await? {
    if admin_repo::scope_disable_leaves_no_admins(&mut tx, name).await? {
      tx.rollback().await?;
      return Err(ServiceError::LastAdmin);
    }
    if !scope_repo::set_enabled_tx(&mut tx, name, false).await? {
      tx.rollback().await?;
      return Err(ServiceError::ScopeNotFound);
    }
    tx.commit().await?;
    return Ok(ScopeDeleteOutcome::Disabled);
  }
  if !scope_repo::delete_if_unreferenced_tx(&mut tx, name).await? {
    tx.rollback().await?;
    return Err(ServiceError::ScopeNotFound);
  }
  tx.commit().await?;
  Ok(ScopeDeleteOutcome::Deleted)
}

/// Idempotently create/update a catalog scope, guarding a disable that would
/// leave zero protected administrators.
///
/// # Errors
/// Returns [`ServiceError::LastAdmin`] on the guard refusal, or a masked
/// database failure.
pub async fn upsert_scope(
  deps: &ServiceDeps<'_>,
  name: &str,
  description: &str,
  enabled: bool,
) -> Result<ScopeUpsertOutcome, ServiceError> {
  let mut tx = deps.pool.begin().await?;
  admin_repo::lock_admin_guard(&mut tx).await?;
  if !enabled && admin_repo::scope_disable_leaves_no_admins(&mut tx, name).await? {
    tx.rollback().await?;
    return Err(ServiceError::LastAdmin);
  }
  let outcome = scope_repo::upsert_with_enabled_tx(&mut tx, name, description, enabled).await?;
  tx.commit().await?;
  Ok(match outcome {
    ScopeUpsertState::Created => ScopeUpsertOutcome::Created,
    ScopeUpsertState::Updated => ScopeUpsertOutcome::Updated,
    ScopeUpsertState::Unchanged => ScopeUpsertOutcome::Unchanged,
  })
}

/// Outcome of a disable mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisableOutcome {
  /// The row was marked disabled and the subject's Redis state was purged.
  Disabled,
  /// The target was already tombstoned; no row or Redis state changed.
  AlreadyTombstoned,
}

/// Disable a user under the admin guard: refuse the last protected
/// administrator before any Redis purge, purge the subject's ephemeral state
/// fail-closed, then flip `disabled = true`. Disabling an already-tombstoned
/// user is a no-op that leaves the tombstone intact and reports
/// [`DisableOutcome::AlreadyTombstoned`].
///
/// # Errors
/// Returns [`ServiceError::LastAdmin`] when the protected set would become
/// empty, [`ServiceError::NotFound`] for an unknown user, or a fail-closed
/// store/database failure (the row stays enabled on error).
pub async fn disable_user(
  deps: &ServiceDeps<'_>,
  conn: &mut RedisConn,
  store: &Store,
  user_id: Uuid,
) -> Result<DisableOutcome, ServiceError> {
  remove_user_guarded(deps, conn, store, user_id, false).await
}

/// Tombstone a user under the admin guard: same last-admin refusal and
/// purge-before-flag ordering as [`disable_user`], plus `tombstone = true`
/// so [`enable_user`] can never resurrect the account. Tombstoning an
/// already-tombstoned user is a no-op.
///
/// # Errors
/// Returns [`ServiceError::LastAdmin`] when the protected set would become
/// empty, [`ServiceError::NotFound`] for an unknown user, or a fail-closed
/// store/database failure (the row stays untouched on error).
pub async fn tombstone_user(
  deps: &ServiceDeps<'_>,
  conn: &mut RedisConn,
  store: &Store,
  user_id: Uuid,
) -> Result<(), ServiceError> {
  remove_user_guarded(deps, conn, store, user_id, true)
    .await
    .map(|_| ())
}

/// Purge a user's Redis ephemeral state without changing the Postgres row.
/// The user stays enabled; returns the per-kind purge counts.
///
/// # Errors
/// Returns [`ServiceError::NotFound`] for an unknown user or a fail-closed
/// store failure.
pub async fn revoke_sessions(
  deps: &ServiceDeps<'_>,
  conn: &mut RedisConn,
  store: &Store,
  user_id: Uuid,
) -> Result<PurgedSubject, ServiceError> {
  let record = find_user_by_id(deps, user_id)
    .await?
    .ok_or(ServiceError::NotFound)?;
  let summary = purge_subject(conn, store, &record.email, &record.id.to_string())
    .await
    .map_err(ServiceError::App)?;
  Ok(summary)
}

/// Clear a user's login lockout counters (account + every per-IP composite
/// bucket) without touching the account row.
///
/// # Errors
/// Returns [`ServiceError::NotFound`] for an unknown user or
/// [`ServiceError::Store`] when Redis is unavailable.
pub async fn unlock_account(
  deps: &ServiceDeps<'_>,
  conn: &mut RedisConn,
  store: &Store,
  user_id: Uuid,
) -> Result<u64, ServiceError> {
  let record = find_user_by_id(deps, user_id)
    .await?
    .ok_or(ServiceError::NotFound)?;
  Ok(user_repo::unlock_login(conn, store, &record.email).await?)
}

/// Revoke a scope entitlement from a user (idempotent), under the shared
/// admin guard when the scope is an `admin:users:*` entitlement.
///
/// Refuses with [`ServiceError::LastAdmin`] when the target stops being
/// protected and no other protected administrator remains. Returns whether an
/// entitlement row was deleted.
///
/// # Errors
/// Returns [`ServiceError::NotFound`] for an unknown user,
/// [`ServiceError::LastAdmin`] on the guard refusal, or a masked database
/// failure.
pub async fn revoke_entitlement(
  deps: &ServiceDeps<'_>,
  user_id: Uuid,
  scope: &str,
) -> Result<bool, ServiceError> {
  let mut tx = deps.pool.begin().await?;
  admin_repo::lock_admin_guard(&mut tx).await?;
  if admin_repo::lock_user_row(&mut tx, user_id).await?.is_none() {
    tx.rollback().await?;
    return Err(ServiceError::NotFound);
  }
  if scope.starts_with(admin_repo::ADMIN_SCOPE_PREFIX) {
    let currently_protected = admin_repo::user_is_protected(&mut tx, user_id).await?;
    let stays_protected =
      admin_repo::user_is_protected_without_scope(&mut tx, user_id, scope).await?;
    if currently_protected && !stays_protected {
      let others = admin_repo::other_protected_count(&mut tx, user_id).await?;
      if others == 0 {
        tx.rollback().await?;
        return Err(ServiceError::LastAdmin);
      }
    }
  }
  let removed = admin_repo::delete_entitlement_row(&mut tx, user_id, scope).await?;
  tx.commit().await?;
  Ok(removed)
}

/// Shared guarded implementation for disable and tombstone.
async fn remove_user_guarded(
  deps: &ServiceDeps<'_>,
  conn: &mut RedisConn,
  store: &Store,
  user_id: Uuid,
  tombstone: bool,
) -> Result<DisableOutcome, ServiceError> {
  let mut tx = deps.pool.begin().await?;
  admin_repo::lock_admin_guard(&mut tx).await?;
  let Some(target) = admin_repo::lock_user_row(&mut tx, user_id).await? else {
    tx.rollback().await?;
    return Err(ServiceError::NotFound);
  };
  if target.tombstone {
    // A tombstoned user is already disabled and purged; never rewrite the
    // row (which would clear the tombstone and allow a later enable).
    tx.rollback().await?;
    return Ok(DisableOutcome::AlreadyTombstoned);
  }
  let email = open_text(deps.keys, &target.email_enc)
    .map_err(|error| ServiceError::App(AppError::from(error)))?;
  let protected = admin_repo::user_is_protected(&mut tx, user_id).await?;
  if protected {
    let others = admin_repo::other_protected_count(&mut tx, user_id).await?;
    if others == 0 {
      tx.rollback().await?;
      return Err(ServiceError::LastAdmin);
    }
  }

  if let Err(error) = purge_subject(conn, store, &email, &user_id.to_string()).await {
    tx.rollback().await?;
    return Err(ServiceError::App(error));
  }

  admin_repo::disable_user_row(&mut tx, user_id, tombstone).await?;
  tx.commit().await?;
  Ok(DisableOutcome::Disabled)
}
