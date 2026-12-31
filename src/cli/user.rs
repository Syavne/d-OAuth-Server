//! `user` subcommands: create, enroll TOTP, disable, and scope entitlements.
//!
//! Thin wrappers over [`crate::admin::service`]: the service owns every user
//! mutation and the last-admin guard, while this module keeps the CLI flags,
//! prints, audit events, and error mapping unchanged.

use uuid::Uuid;

use super::context::{CliError, Context, audit, require_nonempty};
pub use crate::admin::service::Enrollment;
use crate::{
  admin::service::{self, ServiceDeps, ServiceError},
  db::user_repo::UserRecord,
  error::AppError,
};

pub(super) fn service_deps(context: &Context) -> ServiceDeps<'_> {
  let config = context.config();
  ServiceDeps {
    pool: context.pool(),
    keys: &config.keys,
    config: config.as_ref(),
  }
}

/// Map a service failure onto the CLI error surface, keeping the
/// payload-free duplicate/not-found semantics and adding `Conflict` for the
/// last-admin refusal.
impl From<ServiceError> for CliError {
  fn from(error: ServiceError) -> Self {
    match error {
      ServiceError::NotFound => CliError::NotFound("user not found".to_owned()),
      ServiceError::DuplicateEmail => {
        CliError::AlreadyExists("user email already exists".to_owned())
      }
      ServiceError::ScopeNotFound => CliError::NotFound("scope not found".to_owned()),
      ServiceError::LastAdmin => CliError::Conflict("last enabled administrator".to_owned()),
      ServiceError::Tombstoned => CliError::Conflict("user is tombstoned".to_owned()),
      ServiceError::InvalidInput => CliError::Input("required user field is empty".to_owned()),
      ServiceError::App(error) => CliError::App(error),
      ServiceError::Store(error) => CliError::Store(error),
    }
  }
}

/// Create an admin-provisioned user.
///
/// The password is hashed with the configured Argon2id parameters. New users
/// must change their password on first login.
///
/// # Errors
/// Returns [`CliError`] for invalid input, a duplicate email, or a database
/// failure.
pub async fn create(
  context: &Context,
  email: &str,
  admin: bool,
  password: &str,
) -> Result<(), CliError> {
  let email = normalized_email(email)?;
  require_nonempty(password, "password")?;
  let deps = service_deps(context);
  let record = service::create_user(&deps, &email, password, admin).await?;
  audit("user.create", &email);
  println!("created user {email} (id {})", record.id);
  Ok(())
}

/// Enroll TOTP for a user, returning the one-time secret to print.
///
/// # Errors
/// Returns [`CliError`] when the user is missing or the write fails.
pub async fn enroll_totp(context: &Context, email: &str) -> Result<Enrollment, CliError> {
  let email = normalized_email(email)?;
  let record = find_user_record(context, &email).await?;
  let deps = service_deps(context);
  let enrollment = service::enroll_totp(&deps, record.id).await?;
  audit("user.enroll_totp", &email);
  Ok(enrollment)
}

/// Disable a user account.
///
/// The user's Redis ephemeral state (sessions, tokens, grants, codes, device
/// records, and the lockout counter) is purged BEFORE the Postgres `disabled`
/// flag flips, mirroring the DCR `DELETE` ordering. A Redis or connect failure
/// fails closed: the command errors and the user stays enabled. The last
/// enabled administrator cannot be disabled.
///
/// # Errors
/// Returns [`CliError`] when the user is missing, when Redis is unavailable,
/// when the request is refused as last-admin (`Conflict`), or when a write
/// fails.
pub async fn disable(context: &Context, email: &str) -> Result<(), CliError> {
  let email = email.trim();
  require_nonempty(email, "email")?;
  let record = find_user_record(context, email).await?;
  let state = crate::state::AppState::connect(context.config().clone()).await?;
  let store = crate::store::Store::from_config(&context.config().redis);
  let mut conn = state.redis.clone();
  let deps = service_deps(context);
  match service::disable_user(&deps, &mut conn, &store, record.id).await? {
    service::DisableOutcome::Disabled => {
      audit("user.disable", &record.email);
      println!("disabled user {}", record.email);
    }
    service::DisableOutcome::AlreadyTombstoned => {
      println!(
        "user {} is already tombstoned; nothing changed",
        record.email
      );
    }
  }
  Ok(())
}

/// Clear a user's login lockout counters without touching the account.
///
/// The per-account counter and every per-IP composite bucket for the
/// canonical email are deleted, so a lockout tripped by another source's
/// failures (or a legitimate burst) releases immediately instead of waiting
/// out the window.
/// The unknown-label buckets carry no account label and are never touched.
/// The user must exist; a Redis or connect failure fails closed and clears
/// nothing.
///
/// # Errors
/// Returns [`CliError`] when the user is missing or when Redis is
/// unavailable.
pub async fn unlock(context: &Context, email: &str) -> Result<u64, CliError> {
  let email = email.trim();
  require_nonempty(email, "email")?;
  let record = find_user_record(context, email).await?;
  let state = crate::state::AppState::connect(context.config().clone()).await?;
  let store = crate::store::Store::from_config(&context.config().redis);
  let mut conn = state.redis.clone();
  let deps = service_deps(context);
  let removed = service::unlock_account(&deps, &mut conn, &store, record.id).await?;
  audit("user.unlock", &record.email);
  Ok(removed)
}

/// Grant a catalog scope entitlement to a user.
///
/// # Errors
/// Returns [`CliError`] when the user or scope is missing, or on a write
/// failure.
pub async fn grant_scope(context: &Context, email: &str, scope: &str) -> Result<(), CliError> {
  let email = normalized_email(email)?;
  let record = find_user_record(context, &email).await?;
  let deps = service_deps(context);
  service::grant_entitlement(&deps, record.id, scope, Some(record.id)).await?;
  audit("user.grant_scope", &format!("{email}:{scope}"));
  println!("granted scope {scope} to {email}");
  Ok(())
}

/// Revoke a catalog scope entitlement from a user (idempotent). Revoking an
/// `admin:users:*` entitlement that would leave no enabled administrator is
/// refused.
///
/// # Errors
/// Returns [`CliError`] when the user is missing, the revocation is refused
/// as last-admin (`Conflict`), or the delete fails.
pub async fn revoke_scope(context: &Context, email: &str, scope: &str) -> Result<(), CliError> {
  let email = normalized_email(email)?;
  let record = find_user_record(context, &email).await?;
  let deps = service_deps(context);
  service::revoke_entitlement(&deps, record.id, scope).await?;
  audit("user.revoke_scope", &format!("{email}:{scope}"));
  println!("revoked scope {scope} from {email}");
  Ok(())
}

/// List a user's scope entitlements.
///
/// # Errors
/// Returns [`CliError`] when the user is missing or the read fails.
pub async fn list_scopes(context: &Context, email: &str) -> Result<Vec<String>, CliError> {
  let email = normalized_email(email)?;
  let record = find_user_record(context, &email).await?;
  let deps = service_deps(context);
  Ok(service::list_entitlements(&deps, record.id).await?)
}

/// Resolve a user id by email through the service's encrypted lookup (blind
/// index only; there is no plaintext fallback).
///
/// # Errors
/// Returns [`CliError::NotFound`] when no such user exists. The message is
/// payload-free: it never echoes the submitted email.
pub async fn find_user_id(context: &Context, email: &str) -> Result<Uuid, CliError> {
  let record = find_user_record(context, email).await?;
  Ok(record.id)
}

async fn find_user_record(context: &Context, email: &str) -> Result<UserRecord, CliError> {
  let deps = service_deps(context);
  service::find_user_by_email(&deps, email)
    .await?
    .ok_or_else(|| CliError::NotFound("user not found".to_owned()))
}

/// Map a repository failure: the typed payload-free duplicate becomes
/// `AlreadyExists`; anything else converts without carrying PII.
pub(super) fn map_user_repo_error(error: AppError) -> CliError {
  match error {
    AppError::DuplicateEmail => CliError::AlreadyExists("user email already exists".to_owned()),
    other => CliError::App(other),
  }
}

fn normalized_email(email: &str) -> Result<String, CliError> {
  let email = email.trim();
  require_nonempty(email, "email")?;
  Ok(email.to_owned())
}
