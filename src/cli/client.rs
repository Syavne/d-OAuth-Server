//! `client` subcommands: create, rotate-secret, deactivate, and the redirect
//! URI / access-token-format management moved from `redirect.rs`.
//!
//! The three lifecycle operations are thin wrappers over the existing
//! [`crate::db::client_repo`] and [`crate::protocol::dcr::manage::revoke`]
//! seams; secrets are always generated, returned to dispatch, and printed once
//! only through the repository's one-time-print guard.

use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
  ClientCommand,
  context::{CliError, Context, audit},
};
use crate::{
  crypto::tokens as tokens_crypto,
  db::{NewClient, client_repo, redirect_repo},
  error::AppError,
  protocol::dcr::{self, manage::revoke::revoke_client_tokens},
  state::AppState,
  store::Store,
};

/// Grant types an operator may provision through the CLI.
///
/// Broader than DCR's private `SUPPORTED_GRANTS`: the operator allowlist adds
/// `client_credentials`, while DCR and CIMD keep their existing allowlists.
const OPERATOR_GRANTS: [&str; 4] = [
  "authorization_code",
  "refresh_token",
  "urn:ietf:params:oauth:grant-type:device_code",
  "client_credentials",
];

/// Upper bound on `client_id` length in bytes.
const MAX_CLIENT_ID_LEN: usize = 128;

/// Upper bound on `client_name` length in bytes (matches DCR).
const MAX_CLIENT_NAME_LEN: usize = 256;

/// Inputs to [`create`].
pub struct CreateParams<'a> {
  /// Requested `client_id`.
  pub client_id: &'a str,
  /// Human-readable client name.
  pub name: &'a str,
  /// Space-separated scope tokens.
  pub scope: Option<&'a str>,
  /// Comma-separated grant types.
  pub grant_types: &'a str,
  /// Token-endpoint authentication method.
  pub token_endpoint_auth_method: &'a str,
  /// Whether the client is DPoP-bound.
  pub dpop_bound: bool,
  /// Access-token format (`opaque` or `jwt`).
  pub access_token_format: &'a str,
}

/// Run a `client` subcommand.
///
/// # Errors
/// Returns [`CliError`] for invalid input, a missing/duplicate client, a
/// one-time-secret print to a non-TTY stdout without `--show-secret`, or a
/// database/store failure.
pub async fn run(context: &Context, command: ClientCommand) -> Result<(), CliError> {
  match command {
    ClientCommand::Create {
      client_id,
      name,
      scope,
      grant_types,
      token_endpoint_auth_method,
      dpop_bound,
      access_token_format,
      show_secret,
    } => {
      if token_endpoint_auth_method != "none" {
        super::require_secret_output(show_secret)?;
      }
      let secret = create(
        context,
        CreateParams {
          client_id: &client_id,
          name: &name,
          scope: scope.as_deref(),
          grant_types: &grant_types,
          token_endpoint_auth_method: &token_endpoint_auth_method,
          dpop_bound,
          access_token_format: &access_token_format,
        },
      )
      .await?;
      println!("created client {}", client_id.trim());
      if let Some(secret) = secret {
        println!("client secret: {}", secret.as_str());
      }
      Ok(())
    }
    ClientCommand::RotateSecret {
      client_id,
      show_secret,
    } => {
      super::require_secret_output(show_secret)?;
      let secret = rotate_secret(context, &client_id).await?;
      if let Some(secret) = secret {
        println!("rotated secret for client {}", client_id.trim());
        println!("client secret: {}", secret.as_str());
      }
      Ok(())
    }
    ClientCommand::Deactivate { client_id } => deactivate(context, &client_id).await,
    ClientCommand::AttachRedirectUri {
      client_id,
      uri,
      kind,
    } => attach(context, &client_id, &uri, &kind).await,
    ClientCommand::DetachRedirectUri {
      client_id,
      uri,
      kind,
    } => detach(context, &client_id, &uri, &kind).await,
    ClientCommand::RedirectUris { client_id } => list_for_client(context, &client_id).await,
    ClientCommand::SetAccessTokenFormat { client_id, format } => {
      set_access_token_format(context, &client_id, &format).await
    }
  }
}

/// Create a client and return its generated secret (`None` for a public
/// `none`-auth client).
///
/// The secret is held in [`Zeroizing`] and returned to dispatch for the one
/// guarded print; this function never prints it. The client row stores only
/// the Argon2id hash, `client_secret_expires_at: None`, and no registration
/// access token hash.
///
/// # Errors
/// Returns [`CliError::Input`] for invalid metadata, [`CliError::AlreadyExists`]
/// for a duplicate `client_id`, and [`CliError::App`] for a repository failure.
pub async fn create(
  context: &Context,
  params: CreateParams<'_>,
) -> Result<Option<Zeroizing<String>>, CliError> {
  let client_id = validate_client_id(params.client_id)?;
  validate_client_name(params.name)?;
  let auth_method = validate_auth_method(params.token_endpoint_auth_method)?;
  let access_token_format = validate_access_token_format(params.access_token_format)?;
  let grant_types = validate_grant_types(params.grant_types, auth_method)?;
  let secret_based = auth_method != "none";
  if secret_based && !params.dpop_bound {
    return Err(CliError::Input(
      "secret-based client authentication requires --dpop-bound".to_owned(),
    ));
  }
  let scope = dcr::validate_scope(context.pool(), params.scope)
    .await
    .map_err(validate_scope_error)?;
  let keys = &context.config().keys;
  if client_repo::find_by_client_id_any_state(context.pool(), keys, client_id)
    .await?
    .is_some()
  {
    return Err(CliError::AlreadyExists(format!(
      "client {client_id} already exists"
    )));
  }
  let (secret, secret_hash) = if secret_based {
    let secret = Zeroizing::new(tokens_crypto::mint_token()?);
    let hash = dcr::hash_secret(context.config(), secret.as_str()).await?;
    (Some(secret), Some(hash))
  } else {
    (None, None)
  };
  let new = NewClient {
    id: Uuid::new_v4(),
    client_id: client_id.to_owned(),
    client_secret_hash: secret_hash,
    client_secret_expires_at: None,
    client_name: params.name.to_owned(),
    grant_types,
    response_types: vec!["code".to_owned()],
    scope,
    token_endpoint_auth_method: auth_method.to_owned(),
    jwks: None,
    jwks_uri: None,
    tls_client_auth_subject_dn: None,
    tls_client_auth_cert_thumbprint: None,
    request_uris: None,
    contacts: None,
    software_id: None,
    dpop_bound_access_tokens: params.dpop_bound,
    access_token_format,
    registration_access_token_hash: None,
  };
  client_repo::insert(context.pool(), keys, &new)
    .await
    .map_err(|error| match error {
      AppError::DuplicateClientId => {
        CliError::AlreadyExists(format!("client {client_id} already exists"))
      }
      other => CliError::App(other),
    })?;
  audit("client.create", client_id);
  Ok(secret)
}

/// Rotate a confidential client's secret, returning the new secret for the
/// one guarded print.
///
/// Only active clients whose stored auth method is `client_secret_basic` or
/// `client_secret_post` may rotate; public (`none`), `private_key_jwt`, and
/// mTLS clients are refused and nothing changes. The new hash is stored with
/// `client_secret_expires_at: None`, and existing tokens are not revoked
/// (`client deactivate` is the compromise response).
///
/// # Errors
/// Returns [`CliError::Input`] for an invalid client id,
/// [`CliError::NotFound`] for an unknown client, [`CliError::Conflict`] for a
/// deactivated client, a non-secret auth method, or a lost update race, and
/// [`CliError::App`] for a repository failure.
pub async fn rotate_secret(
  context: &Context,
  client_id: &str,
) -> Result<Option<Zeroizing<String>>, CliError> {
  let client_id = validate_client_id(client_id)?;
  let keys = &context.config().keys;
  let client = client_repo::find_by_client_id_any_state(context.pool(), keys, client_id)
    .await?
    .ok_or_else(|| CliError::NotFound(format!("client {client_id}")))?;
  if !client.active {
    return Err(CliError::Conflict(format!(
      "client {client_id} is deactivated"
    )));
  }
  if !matches!(
    client.token_endpoint_auth_method.as_str(),
    "client_secret_basic" | "client_secret_post"
  ) {
    return Err(CliError::Conflict(format!(
      "client {client_id} does not authenticate with a client secret"
    )));
  }
  let secret = Zeroizing::new(tokens_crypto::mint_token()?);
  let hash = dcr::hash_secret(context.config(), secret.as_str()).await?;
  let rotated = client_repo::rotate_secret_hash(context.pool(), client_id, &hash, None).await?;
  if !rotated {
    return Err(CliError::Conflict(format!(
      "client {client_id} is no longer active or no longer uses a client secret"
    )));
  }
  audit("client.rotate_secret", client_id);
  Ok(Some(secret))
}

/// Deactivate a client and revoke its tokens.
///
/// Mirrors RFC 7592 `DELETE`: the unknown id is a clean not-found error before
/// any Redis access, an already-inactive row prints "already deactivated" and
/// succeeds without Redis, and an active row revokes the client's Redis tokens
/// FIRST and only then flips `active = false`. A Redis failure aborts before
/// the flag flips, leaving the client active; a lost race that leaves the row
/// already inactive after revocation reports "already deactivated" instead of
/// a database failure.
///
/// # Errors
/// Returns [`CliError::Input`] for an invalid client id,
/// [`CliError::NotFound`] for an unknown client, [`CliError::State`] or
/// [`CliError::App`] when Redis is unavailable, or [`CliError::Database`]
/// when the deactivation write fails.
pub async fn deactivate(context: &Context, client_id: &str) -> Result<(), CliError> {
  let client_id = validate_client_id(client_id)?;
  let keys = &context.config().keys;
  let client = client_repo::find_by_client_id_any_state(context.pool(), keys, client_id)
    .await?
    .ok_or_else(|| CliError::NotFound(format!("client {client_id}")))?;
  if !client.active {
    println!("client {client_id} already deactivated");
    return Ok(());
  }
  let state = AppState::connect(context.config().clone()).await?;
  let store = Store::from_config(&context.config().redis);
  let mut conn = state.redis.clone();
  revoke_client_tokens(&mut conn, &store, client_id).await?;
  if !client_repo::deactivate(context.pool(), client_id).await? {
    println!("client {client_id} already deactivated");
    return Ok(());
  }
  audit("client.deactivate", client_id);
  println!("deactivated client {client_id}");
  Ok(())
}

/// Validate and trim a `client_id`: non-empty, at most 128 bytes, and no
/// whitespace or control characters.
fn validate_client_id(raw: &str) -> Result<&str, CliError> {
  let client_id = raw.trim();
  if client_id.is_empty() {
    return Err(CliError::Input("client-id must not be empty".to_owned()));
  }
  if client_id.len() > MAX_CLIENT_ID_LEN {
    return Err(CliError::Input(format!(
      "client-id must be at most {MAX_CLIENT_ID_LEN} bytes"
    )));
  }
  if client_id
    .chars()
    .any(|ch| ch.is_whitespace() || ch.is_control())
  {
    return Err(CliError::Input(
      "client-id must not contain whitespace or control characters".to_owned(),
    ));
  }
  Ok(client_id)
}

/// Validate a non-empty `client_name` of at most 256 bytes.
fn validate_client_name(name: &str) -> Result<(), CliError> {
  if name.trim().is_empty() {
    return Err(CliError::Input("name must not be empty".to_owned()));
  }
  if name.len() > MAX_CLIENT_NAME_LEN {
    return Err(CliError::Input(format!(
      "name must be at most {MAX_CLIENT_NAME_LEN} bytes"
    )));
  }
  Ok(())
}

/// Restrict the token-endpoint authentication method to the three methods the
/// CLI offers.
fn validate_auth_method(raw: &str) -> Result<&'static str, CliError> {
  match raw {
    "client_secret_basic" => Ok("client_secret_basic"),
    "client_secret_post" => Ok("client_secret_post"),
    "none" => Ok("none"),
    other => Err(CliError::Input(format!(
      "unsupported token-endpoint auth method: {other}"
    ))),
  }
}

/// Restrict the access-token format to `opaque` or `jwt`.
fn validate_access_token_format(raw: &str) -> Result<String, CliError> {
  match raw {
    "opaque" | "jwt" => Ok(raw.to_owned()),
    other => Err(CliError::Input(format!(
      "unsupported access token format: {other}"
    ))),
  }
}

/// Parse, validate, dedupe, and preserve the order of the comma-separated
/// grant types against the operator allowlist.
fn validate_grant_types(raw: &str, auth_method: &str) -> Result<Vec<String>, CliError> {
  if raw.trim().is_empty() {
    return Err(CliError::Input("grant-types must not be empty".to_owned()));
  }
  let mut grants: Vec<String> = Vec::new();
  for token in raw.split(',') {
    let grant = token.trim();
    if grant.is_empty() {
      return Err(CliError::Input(
        "grant-types must not contain an empty value".to_owned(),
      ));
    }
    if !OPERATOR_GRANTS.contains(&grant) {
      return Err(CliError::Input(format!("unsupported grant type: {grant}")));
    }
    if !grants.iter().any(|existing| existing == grant) {
      grants.push(grant.to_owned());
    }
  }
  if auth_method == "none" && grants.iter().any(|grant| grant == "client_credentials") {
    return Err(CliError::Input(
      "client_credentials requires a confidential client authentication method".to_owned(),
    ));
  }
  Ok(grants)
}

/// Keep metadata validation failures as clean input errors while leaving
/// database/decrypt failures typed.
pub(super) fn validate_scope_error(error: AppError) -> CliError {
  match error {
    AppError::OAuth {
      code: crate::error::OAuthErrorCode::InvalidClientMetadata,
      description,
      ..
    } => CliError::Input(description.into_owned()),
    other => CliError::App(other),
  }
}

/// Set a client's access-token format (`opaque` or `jwt`).
///
/// This is the operator-only opt-in to JWT access tokens; dynamic registration
/// can never set it. The format value is constrained by the CLI and the schema
/// CHECK constraint.
async fn set_access_token_format(
  context: &Context,
  client_id: &str,
  format: &str,
) -> Result<(), CliError> {
  ensure_client_exists(context, client_id).await?;
  let changed = client_repo::set_access_token_format(context.pool(), client_id, format).await?;
  audit(
    "client.set_access_token_format",
    &format!("{client_id}:{format}"),
  );
  if changed {
    println!("set access token format of {client_id} to {format}");
  } else {
    println!("client {client_id} already uses {format} access tokens");
  }
  Ok(())
}

async fn attach(context: &Context, client_id: &str, uri: &str, kind: &str) -> Result<(), CliError> {
  ensure_client_exists(context, client_id).await?;
  let redirect_id = super::redirect::find_redirect_id(context, uri, kind).await?;
  redirect_repo::attach(context.pool(), client_id, redirect_id, None).await?;
  audit("client.attach_redirect_uri", &format!("{client_id}:{uri}"));
  println!("attached {uri} ({kind}) to {client_id}");
  Ok(())
}

async fn detach(context: &Context, client_id: &str, uri: &str, kind: &str) -> Result<(), CliError> {
  let redirect_id = super::redirect::find_redirect_id(context, uri, kind).await?;
  redirect_repo::detach(context.pool(), client_id, redirect_id).await?;
  audit("client.detach_redirect_uri", &format!("{client_id}:{uri}"));
  println!("detached {uri} ({kind}) from {client_id}");
  Ok(())
}

async fn list_for_client(context: &Context, client_id: &str) -> Result<(), CliError> {
  ensure_client_exists(context, client_id).await?;
  let uris =
    redirect_repo::list_for_client(context.pool(), &context.config().keys, client_id).await?;
  if uris.is_empty() {
    println!("{client_id} has no attached redirect URIs");
  } else {
    for entry in uris {
      println!("{}\t{}", entry.uri, entry.kind);
    }
  }
  Ok(())
}

/// Ensure an OAuth client exists.
///
/// # Errors
/// Returns [`CliError::NotFound`] when the client is unknown.
pub async fn ensure_client_exists(context: &Context, client_id: &str) -> Result<(), CliError> {
  let exists: bool =
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE client_id = $1)")
      .bind(client_id)
      .fetch_one(context.pool())
      .await?;
  if exists {
    Ok(())
  } else {
    Err(CliError::NotFound(format!("client {client_id}")))
  }
}
