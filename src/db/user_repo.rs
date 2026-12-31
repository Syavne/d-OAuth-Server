//! `users` repository (email-as-username, Argon2id, encrypted TOTP).
//!
//! Admin-provisioned users only; no public sign-up path exists. Email is
//! normalized to lowercase before every insert/lookup so the blind index and
//! the failed-login counters agree on one canonical account label.
//!
//! Email is stored sealed (`email_enc`, AES-256-GCM under the PII key chain)
//! and looked up through a keyed blind index (`email_index`, newest-first
//! candidates so retained keys keep matching after a rotation). Reads match
//! only the blind index; the legacy plaintext `email` column was dropped by
//! the contract migration.
//!
//! The repository never returns [`password_hash`]: [`UserRecord`] omits it and
//! [`verify_password`] reads it only long enough to run the constant-time
//! Argon2id comparison. Failed-login/lockout counters are Redis-only (see the
//! `lockout` section); no lockout state is ever written to Postgres, which is
//! what makes the counters safe under horizontal scaling.

#[cfg(test)]
mod tests;

use std::fmt;

use sqlx::{PgConnection, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::map_pii_decode;
use crate::{
  crypto::{
    field::{blind_index_active, blind_index_candidates, open_text, seal_text},
    secret::{Argon2Params, hash_secret, verify_secret},
  },
  error::AppError,
  keys::KeyRing,
};

/// A user to provision. `password_hash` is an Argon2id PHC string produced by
/// [`crate::crypto::secret::hash_secret`]; the plaintext never reaches here.
pub struct NewUser {
  /// Email address (client-supplied casing; normalized on insert).
  pub email: String,
  /// Pre-computed Argon2id PHC hash of the account password.
  pub password_hash: String,
  /// Whether the account is an administrator.
  pub is_admin: bool,
  /// Whether the account must change its password before normal use.
  pub must_change_password: bool,
}

impl fmt::Debug for NewUser {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("NewUser")
      .field("email", &self.email)
      .field("password_hash", &"[REDACTED]")
      .field("is_admin", &self.is_admin)
      .field("must_change_password", &self.must_change_password)
      .finish()
  }
}

/// A stored user, safe to hand to callers: never carries the password hash or
/// the TOTP secret ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
  /// Primary key.
  pub id: Uuid,
  /// Canonical (lowercase) email.
  pub email: String,
  /// Whether the account is an administrator.
  pub is_admin: bool,
  /// Whether the account must change its password before normal use.
  pub must_change_password: bool,
  /// Whether the account is disabled.
  pub disabled: bool,
  /// Whether the account is tombstoned (soft-removed, never re-enabled).
  pub tombstone: bool,
  /// Optimistic-concurrency version, bumped by the `users_bump_version` trigger.
  pub version: i64,
  /// Whether TOTP second-factor is enabled.
  pub totp_enabled: bool,
  /// When the password was last set, if ever.
  pub password_changed_at: Option<OffsetDateTime>,
}

/// Outcome of a password verification. Never carries the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerdict {
  /// The password matched.
  Matched,
  /// The password did not match.
  Mismatched,
  /// No account exists for the supplied email.
  Unknown,
  /// The account exists but is disabled (authentication must be refused).
  Disabled,
}

/// Normalize an email-as-username: trim surrounding whitespace, lowercase.
#[must_use]
pub fn normalize_email(email: &str) -> String {
  email.trim().to_lowercase()
}

/// Provision a user, normalizing the email and stamping timestamps.
///
/// The canonical email is sealed into `email_enc` and indexed in
/// `email_index`; the legacy plaintext `email` column was dropped by the
/// contract migration. An existence check on the blind index runs before
/// INSERT so a duplicate maps to [`AppError::DuplicateEmail`] before the
/// partial unique index fires.
///
/// `password_changed_at` is set when the account is created ready-to-use and
/// left `NULL` when the account must change its password first.
///
/// # Errors
/// Returns [`AppError::DuplicateEmail`] on a duplicate email (including a
/// race lost at INSERT), `temporarily_unavailable` when PII sealing fails,
/// or a masked error on any other database failure.
pub async fn create_user(
  pool: &sqlx::PgPool,
  keys: &KeyRing,
  new_user: &NewUser,
) -> Result<UserRecord, AppError> {
  let mut conn = pool.acquire().await?;
  create_user_on(&mut conn, keys, new_user).await
}

/// Create a user inside the caller's transaction.
///
/// # Errors
/// Same failure contract as [`create_user`].
pub(crate) async fn create_user_tx(
  tx: &mut Transaction<'_, Postgres>,
  keys: &KeyRing,
  new_user: &NewUser,
) -> Result<UserRecord, AppError> {
  create_user_on(&mut *tx, keys, new_user).await
}

async fn create_user_on(
  conn: &mut PgConnection,
  keys: &KeyRing,
  new_user: &NewUser,
) -> Result<UserRecord, AppError> {
  let canonical = normalize_email(&new_user.email);
  let candidates = blind_index_candidates(keys, &canonical);
  let exists = sqlx::query_scalar!(
    r#"SELECT EXISTS(
         SELECT 1 FROM users
          WHERE email_index = ANY($1)
       ) AS "exists!""#,
    &candidates,
  )
  .fetch_one(&mut *conn)
  .await?;
  if exists {
    return Err(AppError::DuplicateEmail);
  }
  let index = blind_index_active(keys, &canonical);
  let enc = seal_text(keys, &canonical).map_err(AppError::from)?;
  let row = sqlx::query!(
    r#"INSERT INTO users
         (id, email_enc, email_index, password_hash, is_admin,
          must_change_password, password_changed_at, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6,
               CASE WHEN $6 THEN NULL ELSE now() END, now(), now())
       RETURNING id, email_enc, is_admin,
                 must_change_password, disabled, tombstone, version,
                 totp_enabled, password_changed_at"#,
    Uuid::new_v4(),
    enc,
    index,
    new_user.password_hash,
    new_user.is_admin,
    new_user.must_change_password,
  )
  .fetch_one(&mut *conn)
  .await
  .map_err(map_pii_decode)?;
  Ok(UserRecord {
    id: row.id,
    email: decrypt_stored_email(keys, &row.email_enc)?,
    is_admin: row.is_admin,
    must_change_password: row.must_change_password,
    disabled: row.disabled,
    tombstone: row.tombstone,
    version: row.version,
    totp_enabled: row.totp_enabled,
    password_changed_at: row.password_changed_at,
  })
}

/// Find a user by email (case-insensitive); `None` when absent.
///
/// Matches only the blind-index candidates; there is no plaintext fallback.
///
/// # Errors
/// Returns [`AppError::PiiDecrypt`] when the matched row's ciphertext fails
/// to open, or a masked error on any database failure.
pub async fn find_by_email(
  pool: &sqlx::PgPool,
  keys: &KeyRing,
  email: &str,
) -> Result<Option<UserRecord>, AppError> {
  let canonical = normalize_email(email);
  let candidates = blind_index_candidates(keys, &canonical);
  let row = sqlx::query!(
    r#"SELECT id, email_enc, is_admin, must_change_password,
              disabled, tombstone, version, totp_enabled, password_changed_at
         FROM users
        WHERE email_index = ANY($1)"#,
    &candidates,
  )
  .fetch_optional(pool)
  .await
  .map_err(map_pii_decode)?;
  row
    .map(|row| {
      decrypt_stored_email(keys, &row.email_enc).map(|email| UserRecord {
        id: row.id,
        email,
        is_admin: row.is_admin,
        must_change_password: row.must_change_password,
        disabled: row.disabled,
        tombstone: row.tombstone,
        version: row.version,
        totp_enabled: row.totp_enabled,
        password_changed_at: row.password_changed_at,
      })
    })
    .transpose()
}

/// Find a user by primary key; `None` when absent.
///
/// Mirrors [`find_by_email`]'s encrypted-email decoding: the stored `email_enc`
/// is always opened and an unopenable/NULL ciphertext fails closed with
/// [`AppError::PiiDecrypt`].
///
/// # Errors
/// Returns [`AppError::PiiDecrypt`] when the matched row's ciphertext fails
/// to open, or a masked error on any database failure.
pub async fn find_by_id(
  pool: &sqlx::PgPool,
  keys: &KeyRing,
  id: Uuid,
) -> Result<Option<UserRecord>, AppError> {
  let row = sqlx::query!(
    r#"SELECT id, email_enc, is_admin, must_change_password,
              disabled, tombstone, version, totp_enabled, password_changed_at
         FROM users
        WHERE id = $1"#,
    id,
  )
  .fetch_optional(pool)
  .await
  .map_err(map_pii_decode)?;
  row
    .map(|row| {
      decrypt_stored_email(keys, &row.email_enc).map(|email| UserRecord {
        id: row.id,
        email,
        is_admin: row.is_admin,
        must_change_password: row.must_change_password,
        disabled: row.disabled,
        tombstone: row.tombstone,
        version: row.version,
        totp_enabled: row.totp_enabled,
        password_changed_at: row.password_changed_at,
      })
    })
    .transpose()
}

/// Use-time account status of a token subject.
///
/// Token subjects are inconsistent by origin: authorization-code and
/// refresh-token records carry the session subject (the user email), while
/// device-code records carry the user UUID string, and client-credentials
/// records carry an empty subject. This enum lets callers treat "resolves to
/// a disabled user" as fatal while leaving unmapped (synthetic or
/// client-credentials) subjects live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectAccountStatus {
  /// The subject maps to no user; the token stays live.
  Unmapped,
  /// The subject maps to an enabled user; the token stays live.
  Enabled,
  /// The subject maps to a disabled user; the token must go inactive.
  Disabled,
}

/// Resolve a token subject to its account status without decrypting PII.
///
/// An empty subject (client-credentials tokens) short-circuits to
/// [`SubjectAccountStatus::Unmapped`]. A subject that parses as a `Uuid` is
/// looked up by primary key; an email-shaped subject is normalized and matched
/// through the email blind index, mirroring [`find_by_email`]. Only the
/// `disabled` flag is read, never the sealed email. A subject that matches no
/// row reports [`SubjectAccountStatus::Unmapped`].
///
/// # Errors
/// Returns a masked error on any database failure; callers must fail closed
/// (treat the token as unusable) rather than defaulting to active.
pub async fn subject_account_status(
  pool: &sqlx::PgPool,
  keys: &KeyRing,
  subject: &str,
) -> Result<SubjectAccountStatus, AppError> {
  const fn map(disabled: bool) -> SubjectAccountStatus {
    if disabled {
      SubjectAccountStatus::Disabled
    } else {
      SubjectAccountStatus::Enabled
    }
  }
  let subject = subject.trim();
  if subject.is_empty() {
    return Ok(SubjectAccountStatus::Unmapped);
  }
  if let Ok(id) = subject.parse::<Uuid>() {
    let row = sqlx::query!(r#"SELECT disabled FROM users WHERE id = $1"#, id)
      .fetch_optional(pool)
      .await?;
    return Ok(row.map_or(SubjectAccountStatus::Unmapped, |row| map(row.disabled)));
  }
  // A user identifier is a UUID or an email; a value that is neither cannot
  // match a row, so skip the query (this keeps synthetic subjects off the
  // database hot path).
  if !subject.contains('@') {
    return Ok(SubjectAccountStatus::Unmapped);
  }
  let canonical = normalize_email(subject);
  let candidates = blind_index_candidates(keys, &canonical);
  let row = sqlx::query!(
    r#"SELECT disabled FROM users
         WHERE email_index = ANY($1)"#,
    &candidates,
  )
  .fetch_optional(pool)
  .await?;
  Ok(row.map_or(SubjectAccountStatus::Unmapped, |row| map(row.disabled)))
}

/// Resolve a token subject to its user id, or `None` when it maps to no user.
///
/// Mirrors [`subject_account_status`] without decrypting PII: an empty subject
/// (client-credentials tokens) and a non-email, non-UUID subject short-circuit
/// to `None`; a UUID subject resolves by primary key; an email-shaped subject
/// is normalized and matched through the email blind index like
/// [`find_by_email`]. Callers treat `None` as "no user term".
///
/// # Errors
/// Returns a masked error on any database failure.
pub async fn subject_user_id(
  pool: &sqlx::PgPool,
  keys: &KeyRing,
  subject: &str,
) -> Result<Option<Uuid>, AppError> {
  let subject = subject.trim();
  if subject.is_empty() {
    return Ok(None);
  }
  if let Ok(id) = subject.parse::<Uuid>() {
    return match subject_account_status(pool, keys, subject).await? {
      SubjectAccountStatus::Unmapped => Ok(None),
      SubjectAccountStatus::Enabled | SubjectAccountStatus::Disabled => Ok(Some(id)),
    };
  }
  if !subject.contains('@') {
    return Ok(None);
  }
  Ok(
    find_by_email(pool, keys, subject)
      .await?
      .map(|user| user.id),
  )
}

/// Verify a password against the stored Argon2id hash.
///
/// Matches only the blind index, like [`find_by_email`]. A missing or tampered
/// `email_enc` on the matched row fails closed with [`AppError::PiiDecrypt`]
/// even though verification only needs the password hash.
///
/// # Errors
/// Returns [`AppError::PiiDecrypt`] on a corrupt row, or a masked error when
/// the stored hash is malformed or the query fails.
pub async fn verify_password(
  pool: &sqlx::PgPool,
  keys: &KeyRing,
  email: &str,
  password: &str,
) -> Result<PasswordVerdict, AppError> {
  let canonical = normalize_email(email);
  let candidates = blind_index_candidates(keys, &canonical);
  let row = sqlx::query!(
    r#"SELECT password_hash, disabled, email_enc
         FROM users
        WHERE email_index = ANY($1)"#,
    &candidates,
  )
  .fetch_optional(pool)
  .await
  .map_err(map_pii_decode)?;
  let Some(row) = row else {
    return Ok(PasswordVerdict::Unknown);
  };
  open_text(keys, &row.email_enc).map_err(|_| AppError::PiiDecrypt)?;
  if row.disabled {
    return Ok(PasswordVerdict::Disabled);
  }
  match verify_secret(password, &row.password_hash).map_err(AppError::internal)? {
    true => Ok(PasswordVerdict::Matched),
    false => Ok(PasswordVerdict::Mismatched),
  }
}

/// Open the stored email ciphertext. An unopenable blob fails closed with
/// [`AppError::PiiDecrypt`]; there is no plaintext fallback. A NULL `email_enc`
/// is mapped to [`AppError::PiiDecrypt`] at the query boundary.
///
/// # Errors
/// Returns [`AppError::PiiDecrypt`] when `email_enc` fails to open.
fn decrypt_stored_email(keys: &KeyRing, enc: &[u8]) -> Result<String, AppError> {
  open_text(keys, enc).map_err(|_| AppError::PiiDecrypt)
}

mod totp;

pub use totp::{
  clear_totp_secret, consume_recovery_code, set_recovery_codes, set_totp_enabled, set_totp_secret,
  totp_secret_blob,
};

/// Test-only raw disable primitive (no purge or last-admin guard).
///
/// Production callers use [`crate::admin::service::disable_user`].
///
/// # Errors
/// Returns an error on any database failure.
#[cfg(test)]
pub(crate) async fn disable_user(pool: &sqlx::PgPool, user_id: Uuid) -> Result<bool, AppError> {
  let result = sqlx::query!(r#"UPDATE users SET disabled = true WHERE id = $1"#, user_id,)
    .execute(pool)
    .await?;
  Ok(result.rows_affected() == 1)
}

/// Whether any protected administrator exists (the shared last-admin guard's
/// protected set: enabled `is_admin` users or enabled `admin:users:*`
/// entitlements).
///
/// # Errors
/// Returns an error on any database failure.
pub async fn has_any_admin(pool: &sqlx::PgPool) -> Result<bool, AppError> {
  Ok(crate::db::admin_repo::protected_admin_count(pool).await? > 0)
}

/// Set a new password hash, clear `must_change_password`, and stamp
/// `password_changed_at`. Returns whether a user row was updated.
///
/// # Errors
/// Returns an error on any database failure.
pub async fn set_password(
  pool: &sqlx::PgPool,
  user_id: Uuid,
  password_hash: &str,
) -> Result<bool, AppError> {
  let result = sqlx::query!(
    r#"UPDATE users
          SET password_hash = $2,
              must_change_password = false,
              password_changed_at = now()
        WHERE id = $1"#,
    user_id,
    password_hash,
  )
  .execute(pool)
  .await?;
  Ok(result.rows_affected() == 1)
}

/// Hash a password with the configured Argon2id parameters.
///
/// Convenience for provisioning flows so callers never hand-roll hashing.
///
/// # Errors
/// Returns an error if the parameters are invalid or hashing fails.
pub fn hash_password(password: &str, params: &Argon2Params) -> Result<String, AppError> {
  hash_secret(password, params).map_err(AppError::internal)
}

// ---------------------------------------------------------------------------
// Redis failed-login / lockout counters (used by the login flow)
// ---------------------------------------------------------------------------

mod lockout;

pub use lockout::{
  LockoutPolicy, clear_login_failures, ip_failure_count, is_locked_out, is_unknown_locked_out,
  lockout_remaining, login_failure_count, register_login_failure, register_unknown_failure,
  unknown_failure_count, unlock_login,
};
