//! `test(cli_client_lifecycle)` in-process suite for the `client` subcommands.
//!
//! Uses the shared migrated database and real Redis from
//! [`super::test_support::context`] with the real parser
//! (`Cli::try_parse_from`), so the lifecycle operations are covered in the
//! global coverage aggregate. Only the parser/non-TTY cases live in
//! `tests/cli_client_lifecycle.rs` as child-process tests.

use clap::Parser as _;

use super::{
  Cli, CliError, ClientCommand, Command,
  client::{self, CreateParams},
  context::Context,
  test_support::{self, TestError},
};
use crate::{
  db::{NewClient, client_repo, scope_repo},
  error::AppError,
  protocol::token::{ClientKind, MintRequest, SenderProof, TokenFormat, TokenService},
  state::AppState,
  store::Store,
};

/// Parse a `client ...` argv (with the binary name prepended) into the
/// [`ClientCommand`] variant.
fn parse_client(args: &[&str]) -> Result<ClientCommand, TestError> {
  let argv = std::iter::once("d-oauth-server").chain(args.iter().copied());
  let cli = Cli::try_parse_from(argv)
    .map_err(|error| TestError::Harness(format!("parse failed: {error}")))?;
  match cli.command {
    Command::Client { command } => Ok(command),
    _ => Err(TestError::Harness("expected a client command".to_owned())),
  }
}

/// Verify a presented secret through the repository, mapping the typed
/// verification error onto the test harness error.
async fn verify(
  context: &Context,
  client_id: &str,
  secret: &str,
) -> Result<Option<bool>, TestError> {
  client_repo::verify_secret(context.pool(), client_id, secret)
    .await
    .map_err(|error| TestError::Harness(format!("verify failed: {error}")))
}

/// A stored client fixture with the given auth method and no secret hash.
fn stored_client(client_id: &str, method: &str) -> NewClient {
  NewClient {
    id: uuid::Uuid::new_v4(),
    client_id: client_id.to_owned(),
    client_secret_hash: None,
    client_secret_expires_at: None,
    client_name: "Stored Client".to_owned(),
    grant_types: vec!["authorization_code".to_owned()],
    response_types: vec!["code".to_owned()],
    scope: String::new(),
    token_endpoint_auth_method: method.to_owned(),
    jwks: None,
    jwks_uri: None,
    tls_client_auth_subject_dn: None,
    tls_client_auth_cert_thumbprint: None,
    request_uris: None,
    contacts: None,
    software_id: None,
    dpop_bound_access_tokens: false,
    access_token_format: "opaque".to_owned(),
    registration_access_token_hash: None,
  }
}

/// Standard confidential create parameters with the default-style metadata.
fn confidential_params<'a>(client_id: &'a str) -> CreateParams<'a> {
  CreateParams {
    client_id,
    name: "CLI Created Client",
    scope: None,
    grant_types: "authorization_code,refresh_token",
    token_endpoint_auth_method: "client_secret_basic",
    dpop_bound: true,
    access_token_format: "opaque",
  }
}

#[tokio::test]
async fn client_create_prints_secret_once_and_dpop_bound() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-create-{}", uuid::Uuid::new_v4());
  let created = client::create(&context, confidential_params(&client_id)).await?;
  let secret = created.ok_or(TestError::Missing("generated client secret"))?;
  assert!(!secret.is_empty(), "the generated secret must be non-empty");

  let client =
    client_repo::find_active_by_client_id(context.pool(), &context.config().keys, &client_id)
      .await?
      .ok_or(TestError::Missing("created client"))?;
  assert_eq!(client.client_name, "CLI Created Client");
  assert_eq!(
    client.grant_types,
    vec!["authorization_code".to_owned(), "refresh_token".to_owned()]
  );
  assert_eq!(client.response_types, vec!["code".to_owned()]);
  assert_eq!(client.token_endpoint_auth_method, "client_secret_basic");
  assert!(client.dpop_bound_access_tokens);
  assert!(client.client_secret_expires_at.is_none());
  assert_eq!(client.access_token_format, "opaque");
  assert!(client.scope.is_empty());

  let verified = verify(&context, &client_id, secret.as_str()).await?;
  assert_eq!(verified, Some(true), "the generated secret must verify");
  let wrong = verify(&context, &client_id, "wrong-secret").await?;
  assert_eq!(wrong, Some(false));

  let hash: Option<String> =
    sqlx::query_scalar("SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1")
      .bind(&client_id)
      .fetch_one(context.pool())
      .await?;
  let hash = hash.ok_or(TestError::Missing("stored secret hash"))?;
  assert!(
    hash.starts_with("$argon2id$"),
    "the stored secret must be an Argon2id PHC string: {hash}"
  );
  assert_ne!(
    hash,
    secret.as_str(),
    "the plaintext secret must never be stored"
  );
  let registration_hash = client_repo::registration_token_hash(context.pool(), &client_id).await?;
  assert!(
    registration_hash.is_none(),
    "CLI clients have no RFC 7592 registration access token"
  );

  // Dispatch succeeds and prints the secret once after the insert commits.
  let printed_id = format!("cli-create-print-{}", uuid::Uuid::new_v4());
  let command = parse_client(&[
    "client",
    "create",
    "--client-id",
    &printed_id,
    "--name",
    "Printed Once",
    "--dpop-bound",
    "--show-secret",
  ])?;
  client::run(&context, command).await?;
  let printed =
    client_repo::find_active_by_client_id(context.pool(), &context.config().keys, &printed_id)
      .await?
      .ok_or(TestError::Missing("dispatched create client"))?;
  assert!(printed.dpop_bound_access_tokens);
  Ok(())
}

#[tokio::test]
async fn client_create_duplicate_client_id_is_clean_error() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-create-dup-{}", uuid::Uuid::new_v4());
  client::create(&context, confidential_params(&client_id)).await?;
  let second = client::create(&context, confidential_params(&client_id)).await;
  assert!(
    matches!(&second, Err(CliError::AlreadyExists(_))),
    "a duplicate active client id must be AlreadyExists: {second:?}"
  );

  // A deactivated row still occupies the client_id: duplicates are checked in
  // any state, not only among active rows.
  assert!(
    client_repo::deactivate(context.pool(), &client_id).await?,
    "the seeded client must deactivate"
  );
  let after_deactivate = client::create(&context, confidential_params(&client_id)).await;
  assert!(
    matches!(&after_deactivate, Err(CliError::AlreadyExists(_))),
    "a duplicate id must be rejected even when the existing row is inactive: {after_deactivate:?}"
  );
  Ok(())
}

#[tokio::test]
async fn client_create_requires_dpop_for_confidential() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  for method in ["client_secret_basic", "client_secret_post"] {
    let client_id = format!("cli-create-nodpop-{}", uuid::Uuid::new_v4());
    let result = client::create(
      &context,
      CreateParams {
        client_id: &client_id,
        name: "No DPoP",
        scope: None,
        grant_types: "authorization_code",
        token_endpoint_auth_method: method,
        dpop_bound: false,
        access_token_format: "opaque",
      },
    )
    .await;
    assert!(
      matches!(result, Err(CliError::Input(_))),
      "secret-based {method} without --dpop-bound must be refused"
    );
    let row =
      client_repo::find_by_client_id_any_state(context.pool(), &context.config().keys, &client_id)
        .await?;
    assert!(row.is_none(), "a refused create must store no row");
  }

  // `--dpop-bound` satisfies the requirement for both secret-based methods.
  for method in ["client_secret_basic", "client_secret_post"] {
    let client_id = format!("cli-create-dpop-{}", uuid::Uuid::new_v4());
    let created = client::create(
      &context,
      CreateParams {
        client_id: &client_id,
        name: "Bound Client",
        scope: None,
        grant_types: "authorization_code,refresh_token",
        token_endpoint_auth_method: method,
        dpop_bound: true,
        access_token_format: "opaque",
      },
    )
    .await?;
    assert!(created.is_some(), "a confidential client returns a secret");
    let row =
      client_repo::find_active_by_client_id(context.pool(), &context.config().keys, &client_id)
        .await?
        .ok_or(TestError::Missing("dpop-bound client"))?;
    assert_eq!(row.token_endpoint_auth_method, method);
    assert!(row.dpop_bound_access_tokens);
  }
  Ok(())
}

#[tokio::test]
async fn client_create_rejects_unknown_scope() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let enabled_scope = test_support::unique_name("cli-enabled");
  let disabled_scope = test_support::unique_name("cli-disabled");
  scope_repo::upsert(context.pool(), &enabled_scope, "CLI enabled scope").await?;
  scope_repo::upsert(context.pool(), &disabled_scope, "CLI disabled scope").await?;
  scope_repo::set_enabled(context.pool(), &disabled_scope, false).await?;

  let unknown_id = format!("cli-scope-unknown-{}", uuid::Uuid::new_v4());
  let unknown = client::create(
    &context,
    CreateParams {
      scope: Some("cli:not-in-the-catalog"),
      ..confidential_params(&unknown_id)
    },
  )
  .await;
  assert!(
    matches!(unknown, Err(CliError::Input(_))),
    "an unknown scope token must be rejected"
  );

  let disabled_id = format!("cli-scope-disabled-{}", uuid::Uuid::new_v4());
  let disabled = client::create(
    &context,
    CreateParams {
      scope: Some(&disabled_scope),
      ..confidential_params(&disabled_id)
    },
  )
  .await;
  assert!(
    matches!(disabled, Err(CliError::Input(_))),
    "a disabled catalog scope must be rejected"
  );

  // A padded space-separated string of enabled tokens is normalized.
  let ok_id = format!("cli-scope-ok-{}", uuid::Uuid::new_v4());
  let scope_arg = format!("  {enabled_scope}  ");
  let created = client::create(
    &context,
    CreateParams {
      scope: Some(&scope_arg),
      ..confidential_params(&ok_id)
    },
  )
  .await?;
  assert!(created.is_some());
  let row = client_repo::find_active_by_client_id(context.pool(), &context.config().keys, &ok_id)
    .await?
    .ok_or(TestError::Missing("scoped client"))?;
  assert_eq!(row.scope, enabled_scope);
  assert!(
    client_repo::find_by_client_id_any_state(context.pool(), &context.config().keys, &disabled_id)
      .await?
      .is_none(),
    "rejected scope creates must store no row"
  );
  Ok(())
}

#[tokio::test]
async fn client_create_rejects_unknown_grant() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  for grants in [
    "authorization_code,bogus_grant",
    "",
    "authorization_code,",
    "urn:ietf:params:oauth:grant-type:token-exchange",
  ] {
    let client_id = format!("cli-grant-bad-{}", uuid::Uuid::new_v4());
    let result = client::create(
      &context,
      CreateParams {
        grant_types: grants,
        ..confidential_params(&client_id)
      },
    )
    .await;
    assert!(
      matches!(result, Err(CliError::Input(_))),
      "grant list `{grants}` must be rejected"
    );
    let row =
      client_repo::find_by_client_id_any_state(context.pool(), &context.config().keys, &client_id)
        .await?;
    assert!(row.is_none(), "a refused grant list must store no row");
  }

  // `client_credentials` requires a confidential client, never public `none`.
  let public_cc_id = format!("cli-grant-cc-public-{}", uuid::Uuid::new_v4());
  let public_cc = client::create(
    &context,
    CreateParams {
      client_id: &public_cc_id,
      name: "Public Credentials",
      scope: None,
      grant_types: "client_credentials",
      token_endpoint_auth_method: "none",
      dpop_bound: false,
      access_token_format: "opaque",
    },
  )
  .await;
  assert!(
    matches!(public_cc, Err(CliError::Input(_))),
    "client_credentials with auth method none must be refused"
  );
  Ok(())
}

#[tokio::test]
async fn client_create_rejects_invalid_client_id() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let too_long = "a".repeat(129);
  for bad in ["", "   ", "bad id", "bad\nid", too_long.as_str()] {
    let result = client::create(
      &context,
      CreateParams {
        client_id: bad,
        ..confidential_params("unused")
      },
    )
    .await;
    assert!(
      matches!(result, Err(CliError::Input(_))),
      "client id {bad:?} must be rejected"
    );
  }

  // The stored id is trimmed; surrounding whitespace is accepted away.
  let raw_id = format!("  cli-trim-{}  ", uuid::Uuid::new_v4());
  let stored_id = raw_id.trim().to_owned();
  let created = client::create(&context, confidential_params(&raw_id)).await?;
  assert!(created.is_some());
  let row =
    client_repo::find_active_by_client_id(context.pool(), &context.config().keys, &stored_id)
      .await?
      .ok_or(TestError::Missing("trimmed client"))?;
  assert_eq!(row.client_id, stored_id);
  Ok(())
}

#[tokio::test]
async fn client_create_public_prints_no_secret() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-public-{}", uuid::Uuid::new_v4());
  let command = parse_client(&[
    "client",
    "create",
    "--client-id",
    &client_id,
    "--name",
    "Public Client",
    "--token-endpoint-auth-method",
    "none",
  ])?;
  // A public client prints no secret, so no --show-secret is needed on a
  // non-TTY stdout.
  client::run(&context, command).await?;

  let client =
    client_repo::find_active_by_client_id(context.pool(), &context.config().keys, &client_id)
      .await?
      .ok_or(TestError::Missing("public client"))?;
  assert_eq!(client.token_endpoint_auth_method, "none");
  assert!(!client.dpop_bound_access_tokens);
  let hash: Option<String> =
    sqlx::query_scalar("SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1")
      .bind(&client_id)
      .fetch_one(context.pool())
      .await?;
  assert!(hash.is_none(), "a public client stores no secret hash");

  let direct_id = format!("cli-public-direct-{}", uuid::Uuid::new_v4());
  let created = client::create(
    &context,
    CreateParams {
      client_id: &direct_id,
      name: "Public Direct",
      scope: None,
      grant_types: "authorization_code,refresh_token",
      token_endpoint_auth_method: "none",
      dpop_bound: false,
      access_token_format: "opaque",
    },
  )
  .await?;
  assert!(
    created.is_none(),
    "create returns None for a public none-auth client"
  );
  Ok(())
}

#[tokio::test]
async fn client_create_provisions_client_credentials_grant() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-cc-{}", uuid::Uuid::new_v4());
  let created = client::create(
    &context,
    CreateParams {
      client_id: &client_id,
      name: "Client Credentials",
      scope: None,
      grant_types: "client_credentials,authorization_code,client_credentials",
      token_endpoint_auth_method: "client_secret_basic",
      dpop_bound: true,
      access_token_format: "opaque",
    },
  )
  .await?;
  assert!(created.is_some(), "a confidential client returns a secret");
  let row =
    client_repo::find_active_by_client_id(context.pool(), &context.config().keys, &client_id)
      .await?
      .ok_or(TestError::Missing("client_credentials client"))?;
  assert_eq!(
    row.grant_types,
    vec![
      "client_credentials".to_owned(),
      "authorization_code".to_owned()
    ],
    "grant types are deduped preserving first-seen order"
  );
  Ok(())
}

#[tokio::test]
async fn client_insert_duplicate_client_id_maps_duplicate() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-insert-dup-{}", uuid::Uuid::new_v4());
  let keys = &context.config().keys;
  let make = |id: uuid::Uuid| {
    let mut client = stored_client(&client_id, "none");
    client.id = id;
    client
  };
  client_repo::insert(context.pool(), keys, &make(uuid::Uuid::new_v4())).await?;
  let duplicate = client_repo::insert(context.pool(), keys, &make(uuid::Uuid::new_v4())).await;
  assert!(
    matches!(duplicate, Err(AppError::DuplicateClientId)),
    "the ux_oauth_clients_client_id 23505 must map to DuplicateClientId"
  );
  Ok(())
}
#[tokio::test]
async fn client_rotate_secret_prints_once_and_old_secret_fails() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-rotate-{}", uuid::Uuid::new_v4());
  let old_secret = client::create(&context, confidential_params(&client_id))
    .await?
    .ok_or(TestError::Missing("initial client secret"))?;
  assert_eq!(
    verify(&context, &client_id, old_secret.as_str()).await?,
    Some(true)
  );

  let rotated = client::rotate_secret(&context, &client_id).await?;
  let new_secret = rotated.ok_or(TestError::Missing("rotated client secret"))?;
  assert_ne!(old_secret.as_str(), new_secret.as_str());
  assert_eq!(
    verify(&context, &client_id, old_secret.as_str()).await?,
    Some(false),
    "the old secret must fail after rotation"
  );
  assert_eq!(
    verify(&context, &client_id, new_secret.as_str()).await?,
    Some(true),
    "the new secret must verify"
  );
  let expires_is_null: bool = sqlx::query_scalar(
    "SELECT client_secret_expires_at IS NULL FROM oauth_clients WHERE client_id = $1",
  )
  .bind(&client_id)
  .fetch_one(context.pool())
  .await?;
  assert!(expires_is_null, "the CLI never sets a client secret expiry");

  // Dispatch with --show-secret rotates again and prints the new secret once.
  let command = parse_client(&[
    "client",
    "rotate-secret",
    "--client-id",
    &client_id,
    "--show-secret",
  ])?;
  client::run(&context, command).await?;
  assert_eq!(
    verify(&context, &client_id, new_secret.as_str()).await?,
    Some(false),
    "the dispatch rotation must replace the previously stored hash"
  );
  Ok(())
}

#[tokio::test]
async fn client_rotate_secret_unknown_client_fails() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let result = client::rotate_secret(&context, "no-such-client-for-rotate").await;
  assert!(
    matches!(&result, Err(CliError::NotFound(_))),
    "an unknown client is a clean not-found error: {result:?}"
  );
  Ok(())
}

#[tokio::test]
async fn client_rotate_secret_deactivated_client_fails() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-rotate-inactive-{}", uuid::Uuid::new_v4());
  let old_secret = client::create(&context, confidential_params(&client_id))
    .await?
    .ok_or(TestError::Missing("initial client secret"))?;
  let hash_before: Option<String> =
    sqlx::query_scalar("SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1")
      .bind(&client_id)
      .fetch_one(context.pool())
      .await?;
  assert!(client_repo::deactivate(context.pool(), &client_id).await?);

  let result = client::rotate_secret(&context, &client_id).await;
  assert!(
    matches!(&result, Err(CliError::Conflict(_))),
    "a deactivated client must be refused: {result:?}"
  );
  let hash_after: Option<String> =
    sqlx::query_scalar("SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1")
      .bind(&client_id)
      .fetch_one(context.pool())
      .await?;
  assert_eq!(
    hash_after, hash_before,
    "a refused rotation must not touch the stored hash"
  );
  assert!(
    verify(&context, &client_id, old_secret.as_str())
      .await?
      .is_none(),
    "an inactive client has no verifiable secret"
  );
  Ok(())
}

#[tokio::test]
async fn client_rotate_secret_refuses_public_client() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let public_id = format!("cli-rotate-public-{}", uuid::Uuid::new_v4());
  let created = client::create(
    &context,
    CreateParams {
      client_id: &public_id,
      name: "Public Rotate",
      scope: None,
      grant_types: "authorization_code,refresh_token",
      token_endpoint_auth_method: "none",
      dpop_bound: false,
      access_token_format: "opaque",
    },
  )
  .await?;
  assert!(created.is_none());
  let public_result = client::rotate_secret(&context, &public_id).await;
  assert!(
    matches!(&public_result, Err(CliError::Conflict(_))),
    "a public client cannot rotate a secret: {public_result:?}"
  );

  // Every stored method other than the two secret-based methods is refused.
  for method in ["private_key_jwt", "tls_client_auth"] {
    let client_id = format!("cli-rotate-refuse-{}", uuid::Uuid::new_v4());
    client_repo::insert(
      context.pool(),
      &context.config().keys,
      &stored_client(&client_id, method),
    )
    .await?;
    let result = client::rotate_secret(&context, &client_id).await;
    assert!(
      matches!(&result, Err(CliError::Conflict(_))),
      "{method} clients cannot rotate a secret: {result:?}"
    );
    let hash: Option<String> =
      sqlx::query_scalar("SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1")
        .bind(&client_id)
        .fetch_one(context.pool())
        .await?;
    assert!(hash.is_none(), "a refused rotation must not store a hash");
  }
  Ok(())
}

/// Mint one opaque token pair owned by `client_id` on the live harness Redis
/// and return the stored access/refresh key names.
async fn mint_owned_pair(
  context: &Context,
  client_id: &str,
) -> Result<(String, String), TestError> {
  let service =
    TokenService::new(&context.config().ttl, &context.config().keys).map_err(AppError::from)?;
  let state = AppState::connect(context.config().clone()).await?;
  let store = Store::from_config(&context.config().redis);
  let mut conn = state.redis.clone();
  let minted = service
    .mint(
      &mut conn,
      &store,
      &MintRequest {
        client_id: client_id.to_owned(),
        client_kind: ClientKind::Confidential,
        dpop_required: false,
        subject: String::new(),
        scope: String::new(),
        access_scope: String::new(),
        grant_id: uuid::Uuid::new_v4().to_string(),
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
    .await
    .map_err(AppError::from)?;
  Ok((
    store.access_key(&minted.access_hash),
    store.refresh_key(&minted.refresh_hash),
  ))
}

async fn redis_exists(context: &Context, key: &str) -> Result<bool, TestError> {
  let state = AppState::connect(context.config().clone()).await?;
  let mut conn = state.redis.clone();
  let count: i64 = redis::cmd("EXISTS").arg(key).query_async(&mut conn).await?;
  Ok(count > 0)
}

#[tokio::test]
async fn client_deactivate_revokes_tokens_then_deactivates() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-deactivate-{}", uuid::Uuid::new_v4());
  let created = client::create(&context, confidential_params(&client_id)).await?;
  assert!(created.is_some());
  let (access_key, refresh_key) = mint_owned_pair(&context, &client_id).await?;
  assert!(
    redis_exists(&context, &access_key).await?,
    "the access-token record must be live before deactivation"
  );
  assert!(
    redis_exists(&context, &refresh_key).await?,
    "the refresh-token record must be live before deactivation"
  );

  client::deactivate(&context, &client_id).await?;

  let row =
    client_repo::find_by_client_id_any_state(context.pool(), &context.config().keys, &client_id)
      .await?
      .ok_or(TestError::Missing("deactivated client"))?;
  assert!(!row.active, "the client must be soft-deleted");
  assert!(
    !redis_exists(&context, &access_key).await?,
    "deactivation must revoke the client's access-token record"
  );
  assert!(
    !redis_exists(&context, &refresh_key).await?,
    "deactivation must revoke the client's refresh-token record"
  );
  Ok(())
}

#[tokio::test]
async fn client_deactivate_redis_down_leaves_client_active() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let (_bad_harness, bad_redis) = test_support::context_with_redis("redis://127.0.0.1:1").await?;
  let client_id = format!("cli-deactivate-down-{}", uuid::Uuid::new_v4());
  let created = client::create(&context, confidential_params(&client_id)).await?;
  assert!(created.is_some());

  let result = client::deactivate(&bad_redis, &client_id).await;
  assert!(
    result.is_err(),
    "a Redis outage must fail the deactivation command"
  );
  let row =
    client_repo::find_by_client_id_any_state(context.pool(), &context.config().keys, &client_id)
      .await?
      .ok_or(TestError::Missing("client after failed deactivation"))?;
  assert!(
    row.active,
    "the client must stay active when revocation fails"
  );
  Ok(())
}

#[tokio::test]
async fn client_deactivate_twice_reports_already_deactivated() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let (_bad_harness, bad_redis) = test_support::context_with_redis("redis://127.0.0.1:1").await?;
  let client_id = format!("cli-deactivate-twice-{}", uuid::Uuid::new_v4());
  let created = client::create(&context, confidential_params(&client_id)).await?;
  assert!(created.is_some());
  client::deactivate(&context, &client_id).await?;

  // The second call succeeds from the already-inactive branch without opening
  // Redis: a bad-Redis context proves the branch runs before any Redis access.
  client::deactivate(&bad_redis, &client_id).await?;
  let row =
    client_repo::find_by_client_id_any_state(context.pool(), &context.config().keys, &client_id)
      .await?
      .ok_or(TestError::Missing("twice-deactivated client"))?;
  assert!(!row.active);
  Ok(())
}

#[tokio::test]
async fn client_deactivate_unknown_client_fails() -> Result<(), TestError> {
  let (_bad_harness, bad_redis) = test_support::context_with_redis("redis://127.0.0.1:1").await?;
  // A bad-Redis context proves an unknown id errors before any Redis scan.
  let result = client::deactivate(&bad_redis, "no-such-client-for-deactivate").await;
  assert!(
    matches!(&result, Err(CliError::NotFound(_))),
    "an unknown client is a clean not-found error: {result:?}"
  );
  Ok(())
}

#[tokio::test]
async fn cli_client_lifecycle_emits_audit_events() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let client_id = format!("cli-audit-{}", uuid::Uuid::new_v4());
  let capture = test_support::install_capture()?;

  let first = client::create(&context, confidential_params(&client_id))
    .await?
    .ok_or(TestError::Missing("audited create secret"))?;
  let rotated = client::rotate_secret(&context, &client_id)
    .await?
    .ok_or(TestError::Missing("audited rotate secret"))?;
  client::deactivate(&context, &client_id).await?;
  drop(capture.guard);

  let log = test_support::captured(&capture.buffer);
  assert!(log.contains("cli.mutation"), "missing audit event: {log}");
  for operation in ["client.create", "client.rotate_secret", "client.deactivate"] {
    assert!(
      log.contains(operation),
      "missing audit operation {operation}: {log}"
    );
  }
  assert!(log.contains(&client_id), "missing client id subject: {log}");
  assert!(
    !log.contains(first.as_str()),
    "the created secret must never reach the audit log"
  );
  assert!(
    !log.contains(rotated.as_str()),
    "the rotated secret must never reach the audit log"
  );
  Ok(())
}

#[tokio::test]
async fn client_create_validates_name_bounds() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let too_long = "a".repeat(257);
  for bad in ["", "   ", too_long.as_str()] {
    let client_id = format!("cli-name-bad-{}", uuid::Uuid::new_v4());
    let result = client::create(
      &context,
      CreateParams {
        name: bad,
        ..confidential_params(&client_id)
      },
    )
    .await;
    assert!(
      matches!(&result, Err(CliError::Input(_))),
      "name {bad:?} must be rejected: {result:?}"
    );
    let row =
      client_repo::find_by_client_id_any_state(context.pool(), &context.config().keys, &client_id)
        .await?;
    assert!(row.is_none(), "a refused name must store no row");
  }

  let max_name = "a".repeat(256);
  let max_id = format!("cli-name-max-{}", uuid::Uuid::new_v4());
  let created = client::create(
    &context,
    CreateParams {
      name: &max_name,
      ..confidential_params(&max_id)
    },
  )
  .await?;
  assert!(created.is_some(), "a 256-byte name must be accepted");
  Ok(())
}

#[tokio::test]
async fn client_create_rejects_invalid_auth_and_format() -> Result<(), TestError> {
  let (_harness, context) = test_support::context().await?;
  let auth_id = format!("cli-auth-bad-{}", uuid::Uuid::new_v4());
  let bad_auth = client::create(
    &context,
    CreateParams {
      token_endpoint_auth_method: "bogus",
      ..confidential_params(&auth_id)
    },
  )
  .await;
  assert!(
    matches!(&bad_auth, Err(CliError::Input(_))),
    "an unsupported auth method must be rejected: {bad_auth:?}"
  );

  let format_id = format!("cli-format-bad-{}", uuid::Uuid::new_v4());
  let bad_format = client::create(
    &context,
    CreateParams {
      access_token_format: "bogus",
      ..confidential_params(&format_id)
    },
  )
  .await;
  assert!(
    matches!(&bad_format, Err(CliError::Input(_))),
    "an unsupported access-token format must be rejected: {bad_format:?}"
  );
  Ok(())
}

#[test]
fn client_scope_error_keeps_app_failure_typed() {
  let error = client::validate_scope_error(AppError::DuplicateEmail);
  assert!(
    matches!(&error, CliError::App(_)),
    "non-metadata scope errors must stay typed App errors: {error:?}"
  );
}
