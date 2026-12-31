//! `test(cli_client_lifecycle)` — binary-driven cases for the `client`
//! lifecycle commands: clap rejects a `--secret` flag, and secret-printing
//! paths refuse a non-TTY stdout without `--show-secret`.
//!
//! The test drives the shipped `d-oauth-server` binary as a child process
//! (`D_OAUTH_CONFIG` points at a config file generated from the live
//! [`World`]'s validated config), so the real parser, TTY probe, and process
//! exit code are exercised. No shell is involved and no production code is
//! modified.

#[allow(dead_code)]
#[path = "e2e/harness.rs"]
mod harness;

#[path = "e2e/cli_support.rs"]
mod cli_support;

use cli_support::{server_binary, write_cli_config};
use d_oauth::db::{TokenEndpointAuthMethod, client_repo};
use harness::{TestError, World, ensure, fail, open_rate_limit, seed_client};

/// The clap surface has no `--secret` flag: the parser must reject it and
/// name the unknown argument before any config or database access.
#[test]
fn client_create_rejects_secret_flag() -> Result<(), TestError> {
  let output = std::process::Command::new(server_binary()?)
    .args([
      "client",
      "create",
      "--client-id",
      "cli-secret-flag",
      "--name",
      "Secret Flag",
      "--secret",
      "leaked-value",
    ])
    .env_remove("D_OAUTH_CONFIG")
    .output()?;
  ensure(
    !output.status.success(),
    "`client create --secret` must be rejected",
  )?;
  let stderr = String::from_utf8_lossy(&output.stderr);
  ensure(
    stderr.contains("--secret"),
    format!("the parser must name the rejected --secret argument: {stderr}"),
  )?;
  Ok(())
}

/// A secret-based create with a piped (non-TTY) stdout and no `--show-secret`
/// refuses before any write and stores no client row.
#[tokio::test]
async fn client_create_refuses_secret_on_non_tty_without_show_secret() -> Result<(), TestError> {
  let world = World::start(open_rate_limit()).await?;
  let (_config_guard, config_path) = write_cli_config(&world, None)?;
  let client_id = format!("cli-create-nontty-{}", uuid::Uuid::new_v4());
  let output = tokio::process::Command::new(server_binary()?)
    .args([
      "client",
      "create",
      "--client-id",
      &client_id,
      "--name",
      "Non TTY Client",
      "--dpop-bound",
    ])
    .env("D_OAUTH_CONFIG", &config_path)
    .output()
    .await?;
  ensure(
    !output.status.success(),
    format!(
      "a non-TTY secret create must exit non-zero: {} {}",
      output.status,
      String::from_utf8_lossy(&output.stdout)
    ),
  )?;
  let stderr = String::from_utf8_lossy(&output.stderr);
  ensure(
    stderr.contains("non-TTY") && stderr.contains("--show-secret"),
    format!("stderr must explain the non-TTY refusal: {stderr}"),
  )?;
  let found =
    client_repo::find_by_client_id_any_state(&world.pool, &world.state.config.keys, &client_id)
      .await?;
  ensure(
    found.is_none(),
    "a refused create must not store a client row",
  )?;
  Ok(())
}

/// A rotate-secret with a piped (non-TTY) stdout and no `--show-secret`
/// refuses before any lookup/write; the old secret still verifies.
#[tokio::test]
async fn client_rotate_secret_refuses_non_tty_without_show_secret() -> Result<(), TestError> {
  let world = World::start(open_rate_limit()).await?;
  let (_config_guard, config_path) = write_cli_config(&world, None)?;
  let client_id = format!("cli-rotate-nontty-{}", uuid::Uuid::new_v4());
  let old_secret = "old-rotate-secret-value";
  seed_client(
    &world.pool,
    &world.state.config.keys,
    &client_id,
    Some(old_secret),
    &["authorization_code", "refresh_token"],
    "",
    TokenEndpointAuthMethod::ClientSecretBasic,
  )
  .await?;

  let output = tokio::process::Command::new(server_binary()?)
    .args(["client", "rotate-secret", "--client-id", &client_id])
    .env("D_OAUTH_CONFIG", &config_path)
    .output()
    .await?;
  ensure(
    !output.status.success(),
    format!(
      "a non-TTY rotate-secret must exit non-zero: {} {}",
      output.status,
      String::from_utf8_lossy(&output.stdout)
    ),
  )?;
  let stderr = String::from_utf8_lossy(&output.stderr);
  ensure(
    stderr.contains("non-TTY") && stderr.contains("--show-secret"),
    format!("stderr must explain the non-TTY refusal: {stderr}"),
  )?;
  let verified = client_repo::verify_secret(&world.pool, &client_id, old_secret)
    .await
    .map_err(|error| fail(format!("verify failed: {error}")))?;
  ensure(
    verified == Some(true),
    "a refused rotation must leave the old secret valid",
  )?;
  Ok(())
}
