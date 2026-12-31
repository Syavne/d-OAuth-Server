//! `scope` subcommands and the shared idempotent scope upsert.

use sqlx::Row as _;

use super::context::{CliError, Context, audit};
use super::user::service_deps;
use crate::admin::service::{self, ScopeDeleteOutcome, ScopeUpsertOutcome};

/// Outcome of an idempotent upsert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upsert {
  /// A new row was inserted.
  Created,
  /// An existing row's mutable fields changed.
  Updated,
  /// The row already matched; nothing changed.
  Unchanged,
}

/// Run a `scope` subcommand.
///
/// # Errors
/// Returns [`CliError`] for invalid names, missing scopes, or database errors.
pub async fn run(context: &Context, command: super::ScopeCommand) -> Result<(), CliError> {
  match command {
    super::ScopeCommand::Create { name, description } => {
      validate(&name)?;
      match upsert(context, &name, description.as_deref(), true).await? {
        Upsert::Created => println!("created scope {name}"),
        Upsert::Updated => println!("updated scope {name}"),
        Upsert::Unchanged => println!("scope {name} unchanged"),
      }
      audit("scope.create", &name);
      Ok(())
    }
    super::ScopeCommand::List => list(context).await,
    super::ScopeCommand::Enable { name } => set_enabled(context, &name, true).await,
    super::ScopeCommand::Disable { name } => set_enabled(context, &name, false).await,
    super::ScopeCommand::Delete { name } => delete(context, &name).await,
  }
}

/// List the scope catalog.
async fn list(context: &Context) -> Result<(), CliError> {
  let rows = sqlx::query("SELECT name, description, enabled FROM scopes ORDER BY name")
    .fetch_all(context.pool())
    .await?;
  if rows.is_empty() {
    println!("scope catalog is empty");
    return Ok(());
  }
  for row in rows {
    let name: String = row.try_get("name")?;
    let description: String = row.try_get("description")?;
    let enabled: bool = row.try_get("enabled")?;
    let state = if enabled { "enabled" } else { "disabled" };
    println!("{name}\t{state}\t{description}");
  }
  Ok(())
}

/// Enable or disable a scope under the shared last-admin guard.
async fn set_enabled(context: &Context, name: &str, enabled: bool) -> Result<(), CliError> {
  let deps = service_deps(context);
  service::set_scope_enabled(&deps, name, enabled).await?;
  let operation = if enabled {
    "scope.enable"
  } else {
    "scope.disable"
  };
  audit(operation, name);
  println!(
    "{} scope {name}",
    if enabled { "enabled" } else { "disabled" }
  );
  Ok(())
}

/// Delete a scope, or disable it when entitlements reference it.
async fn delete(context: &Context, name: &str) -> Result<(), CliError> {
  let deps = service_deps(context);
  match service::delete_scope(&deps, name).await? {
    ScopeDeleteOutcome::Disabled => {
      audit("scope.disable", name);
      println!("scope {name} is referenced; disabled instead of deleted");
    }
    ScopeDeleteOutcome::Deleted => {
      audit("scope.delete", name);
      println!("deleted scope {name}");
    }
  }
  Ok(())
}

/// Validate a scope name against the shared scope-token grammar.
///
/// # Errors
/// Returns [`CliError::Config`] when the name is empty, malformed, or reserved.
pub fn validate(name: &str) -> Result<(), CliError> {
  crate::config::scope::validate_scope_name(name).map_err(CliError::from)
}

/// Idempotently create or update a scope.
///
/// `updated_at` moves only when a mutable field actually changed, so a second
/// identical run is a true no-op.
///
/// # Errors
/// Returns a [`CliError`] on validation, guard refusal, or database failure.
pub async fn upsert(
  context: &Context,
  name: &str,
  description: Option<&str>,
  enabled: bool,
) -> Result<Upsert, CliError> {
  let deps = service_deps(context);
  let outcome =
    service::upsert_scope(&deps, name, description.unwrap_or_default(), enabled).await?;
  Ok(match outcome {
    ScopeUpsertOutcome::Created => Upsert::Created,
    ScopeUpsertOutcome::Updated => Upsert::Updated,
    ScopeUpsertOutcome::Unchanged => Upsert::Unchanged,
  })
}
