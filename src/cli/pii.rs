//! `pii verify` and `pii rotate`: maintenance tooling for PII envelope encryption.
//!
//! The runtime is encrypt-only and writes only the sealed `_enc`/`_index`
//! columns. `pii verify` reports the structural checks over those columns
//! (decryptability, blind-index match, TOTP envelope version, and mTLS
//! pairing) and exits non-zero when any count is dirty; `pii rotate`
//! re-encrypts every sealed value under the active key. Run rotate under a
//! write freeze with the previous key retained, verify clean, and only then
//! retire the old key.
//!
//! Both commands run against the migration-role DSN (the same
//! [`Context`] pool `migrate` uses) and print COUNTS only: never a value, a
//! blob, or key material.

mod rotate;
mod rotate_clients;
mod verify;

#[cfg(test)]
mod tests;

use std::fmt;

use super::context::{CliError, Context};

/// Counts from one `pii verify` run (counts only, never values or keys).
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct VerifyReport {
  /// Sealed values that fail to open under any retained key.
  pub(super) undecryptable: u64,
  /// TOTP blobs still below the v3 envelope format.
  pub(super) totp_below_v3: u64,
  /// Sealed indexed rows with a mismatched `_index`.
  pub(super) index_mismatch: u64,
  /// Rows whose mTLS `_enc`/`_index` pair is only half present.
  pub(super) unpaired_mtls: u64,
}

impl VerifyReport {
  /// Whether every check is clean (all counts are zero).
  #[must_use]
  pub(super) fn is_clean(&self) -> bool {
    self.undecryptable == 0
      && self.totp_below_v3 == 0
      && self.index_mismatch == 0
      && self.unpaired_mtls == 0
  }
}

impl fmt::Display for VerifyReport {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "pii verify: undecryptable={} totp_below_v3={} index_mismatch={} unpaired_mtls={}",
      self.undecryptable, self.totp_below_v3, self.index_mismatch, self.unpaired_mtls
    )
  }
}

/// Counts from one `pii rotate` run (counts only, never values or keys).
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RotateReport {
  /// `users` rows re-encrypted under the active PII key.
  pub(super) users_rotated: u64,
  /// `oauth_clients` rows re-encrypted under the active PII key.
  pub(super) clients_rotated: u64,
  /// `redirect_uris` rows re-encrypted under the active PII key.
  pub(super) redirects_rotated: u64,
}

impl fmt::Display for RotateReport {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "pii rotate: users_rotated={} clients_rotated={} redirects_rotated={}",
      self.users_rotated, self.clients_rotated, self.redirects_rotated
    )
  }
}

/// `pii rotate`: re-encrypt every stale PII blob under the active key.
///
/// # Errors
/// Returns [`CliError::Crypto`] when no active PII key is configured or a
/// stored blob cannot be opened, and [`CliError::Database`] for PostgreSQL
/// failures (including unique-index collisions, which roll the batch back).
pub(super) async fn rotate(context: &Context) -> Result<RotateReport, CliError> {
  let report = rotate::rotate_with(context.pool(), &context.config().keys).await?;
  println!("{report}");
  Ok(report)
}

/// `pii verify`: report the structural checks and fail when any is dirty.
///
/// The checks are (1) any `_enc` that fails to open under a retained key,
/// (2) any TOTP blob still below v3, (3) any sealed indexed row with a
/// mismatched `_index`, and (4) any unpaired mTLS `_enc`/`_index` pair.
///
/// # Errors
/// Returns [`CliError::Input`] when any check reports a non-zero count and
/// [`CliError::Database`] for PostgreSQL failures.
pub(super) async fn verify(context: &Context) -> Result<VerifyReport, CliError> {
  let report = verify::verify_with(context.pool(), &context.config().keys).await?;
  println!("{report}");
  ensure_clean(&report)?;
  Ok(report)
}

/// Map a dirty [`VerifyReport`] to a non-zero exit (the counts are the message).
///
/// # Errors
/// Returns [`CliError::Input`] carrying the report counts when any is non-zero.
pub(super) fn ensure_clean(report: &VerifyReport) -> Result<(), CliError> {
  if report.is_clean() {
    Ok(())
  } else {
    Err(CliError::Input(format!("pii verify failed: {report}")))
  }
}

/// Build a payload-free abort error: a stored ciphertext that no longer opens
/// rolls the batch back, leaving the row untouched for remediation. The column
/// name is schema, never a value or key material.
pub(super) fn malformed(column: &str) -> CliError {
  CliError::Crypto(format!(
    "PII operation aborted: stored ciphertext for {column} cannot be opened; batch rolled back"
  ))
}

/// Build a payload-free sealing error (never carries key or value material).
pub(super) fn seal_failed() -> CliError {
  CliError::Crypto("PII field sealing failed".to_owned())
}
