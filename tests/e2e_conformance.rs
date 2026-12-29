//! `test(e2e_)` conformance over the live router: discovery, authorize,
//! PAR, device authorization, introspection, revocation, and served pages.
//!
//! Same harness contract as the sibling suites: the REAL production router
//! over REAL loopback TCP against REAL containers; assertions read only HTTP
//! behavior. The `oauth2` crate builds the authorize URL + PKCE material for
//! the happy path; everything else is hand-rolled `reqwest`.

#[path = "e2e/harness.rs"]
mod harness;

#[path = "e2e/clients.rs"]
mod clients;

use base64::Engine as _;
use d_oauth::{
  db::{NewClient, TokenEndpointAuthMethod, client_repo},
  protocol::token::ClientKind,
};
use harness::{
  TestError, World, attach_redirect, ensure, fail, json_body, open_rate_limit, seed_client,
  seed_scope,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};

/// Fixture confidential client.
const CLIENT_ID: &str = "e2e-conformance-client";
/// Fixture secret (also the leak probe).
const CLIENT_SECRET: &str = "e2e-conformance-secret-aaaabbbbccccdddd";
/// Public fixture client (direct `/authorize` query flow; confidential
/// clients must use PAR/JAR and page-400 without one).
const PUBLIC_ID: &str = "e2e-conformance-public";
/// Registered loopback redirect.
const REDIRECT_URI: &str = "http://127.0.0.1:9/cb";

/// One world plus the seeded client, scopes, and redirect.
async fn setup() -> Result<World, TestError> {
  let world = World::start(open_rate_limit()).await?;
  seed_client(
    &world.pool,
    &world.state.keys,
    CLIENT_ID,
    Some(CLIENT_SECRET),
    &[
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:device_code",
    ],
    "read write",
    TokenEndpointAuthMethod::ClientSecretBasic,
  )
  .await?;
  seed_scope(&world.pool, "read").await?;
  seed_scope(&world.pool, "write").await?;
  attach_redirect(&world.pool, &world.state.keys, CLIENT_ID, REDIRECT_URI).await?;
  seed_client(
    &world.pool,
    &world.state.keys,
    PUBLIC_ID,
    None,
    &["authorization_code", "refresh_token"],
    "read write",
    TokenEndpointAuthMethod::None,
  )
  .await?;
  attach_redirect(&world.pool, &world.state.keys, PUBLIC_ID, REDIRECT_URI).await?;
  Ok(world)
}

/// Discovery conforms: issuer, endpoint URLs, PKCE/DPoP metadata, and the
/// seeded scopes — with no secret material anywhere in the document.
#[tokio::test]
async fn e2e_metadata_conformance() -> Result<(), TestError> {
  let world = setup().await?;
  let (status, _, body) = world
    .get("/.well-known/oauth-authorization-server", &[])
    .await?;
  ensure(status.is_success(), "metadata must 200")?;
  let document = json_body(&body)?;
  ensure(
    document["issuer"] == "https://auth.example.test",
    "issuer must match config",
  )?;
  for member in [
    "authorization_endpoint",
    "token_endpoint",
    "introspection_endpoint",
    "revocation_endpoint",
    "pushed_authorization_request_endpoint",
    "device_authorization_endpoint",
    "code_challenge_methods_supported",
    "scopes_supported",
  ] {
    ensure(
      !document[member].is_null(),
      format!("metadata must carry {member}"),
    )?;
  }
  let scopes = document["scopes_supported"]
    .as_array()
    .ok_or_else(|| fail("scopes_supported must be an array"))?;
  ensure(
    scopes.iter().any(|scope| scope == "read"),
    "catalog scope must be advertised",
  )?;
  ensure(
    !body.contains(CLIENT_SECRET),
    "metadata must not leak secrets",
  )?;
  Ok(())
}

/// Happy path via the `oauth2` crate: its authorize URL + PKCE challenge are
/// accepted and the flow 303-redirects into the server login.
#[tokio::test]
async fn e2e_authorize_pkce_happy_path() -> Result<(), TestError> {
  let world = setup().await?;
  let client = clients::oauth2_client(&world.base, PUBLIC_ID, None)?;
  let (challenge, _verifier) = oauth2_pkce();
  let (url, state) = client
    .authorize_url(oauth2::CsrfToken::new_random)
    .add_scope(oauth2::Scope::new("read".to_owned()))
    .set_pkce_challenge(challenge)
    .url();
  let target = format!(
    "{}{}",
    url.path(),
    url
      .query()
      .map_or(String::new(), |query| format!("?{query}"))
  );
  let (status, headers, _) = world.get(&target, &[]).await?;
  ensure(
    status == reqwest::StatusCode::SEE_OTHER,
    "valid authorize must 303",
  )?;
  let location = location_of(&headers)?;
  ensure(
    location.starts_with("/login?request_id="),
    "flow must enter login",
  )?;
  ensure(!state.secret().is_empty(), "csrf token must be non-empty")?;
  Ok(())
}

/// PAR push returns `201 {request_uri, expires_in}` and the authorize
/// endpoint consumes that `request_uri` into the same login redirect.
#[tokio::test]
async fn e2e_par_push_and_authorize() -> Result<(), TestError> {
  let world = setup().await?;
  let (challenge, _verifier) = oauth2_pkce();
  let (status, _, body) = world
    .post_form(
      "/par",
      &[
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("response_type", "code"),
        ("scope", "read"),
        ("state", "par-state-1"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
      ],
      Some((CLIENT_ID, CLIENT_SECRET)),
      &[],
    )
    .await?;
  ensure(status == reqwest::StatusCode::CREATED, "PAR push must 201")?;
  let pushed = json_body(&body)?;
  let request_uri = pushed["request_uri"]
    .as_str()
    .ok_or_else(|| fail("PAR must return request_uri"))?
    .to_owned();

  let (status, headers, _) = world
    .get(
      &format!(
        "/authorize?client_id={CLIENT_ID}&request_uri={}",
        encoded(&request_uri)
      ),
      &[],
    )
    .await?;
  ensure(
    status == reqwest::StatusCode::SEE_OTHER,
    "PAR authorize must 303",
  )?;
  ensure(
    location_of(&headers)?.starts_with("/login?request_id="),
    "PAR flow must enter login",
  )?;
  Ok(())
}

/// Device authorization answers with the RFC 8628 verification payload.
#[tokio::test]
async fn e2e_device_authorization_issues_codes() -> Result<(), TestError> {
  let world = setup().await?;
  let (status, _, body) = world
    .post_form(
      "/device_authorization",
      &[("client_id", CLIENT_ID), ("scope", "read")],
      Some((CLIENT_ID, CLIENT_SECRET)),
      &[],
    )
    .await?;
  ensure(status.is_success(), "device authorization must 200")?;
  let payload = json_body(&body)?;
  for member in ["device_code", "user_code", "verification_uri", "expires_in"] {
    ensure(
      !payload[member].is_null(),
      format!("device response must carry {member}"),
    )?;
  }
  ensure(
    !body.contains(CLIENT_SECRET),
    "device response must not leak secrets",
  )?;
  Ok(())
}

/// Introspection reports active tokens with owner + scope, and unknown tokens
/// as inactive — with no secret material in either body.
#[tokio::test]
async fn e2e_introspect_active_and_inactive() -> Result<(), TestError> {
  let world = setup().await?;
  let minted = world
    .mint(CLIENT_ID, "read", ClientKind::Confidential, None)
    .await?;
  let auth = Some((CLIENT_ID, CLIENT_SECRET));
  let (status, _, body) = world
    .post_form(
      "/introspect",
      &[("token", minted.access_token.as_str())],
      auth,
      &[],
    )
    .await?;
  ensure(status.is_success(), "introspect must 200")?;
  let active = json_body(&body)?;
  ensure(active["active"] == true, "minted token must be active")?;
  ensure(
    active["client_id"] == CLIENT_ID,
    "introspect must report the owner",
  )?;
  ensure(
    active["scope"] == "read",
    "introspect must report the scope",
  )?;
  ensure(
    !body.contains(CLIENT_SECRET),
    "introspect must not leak the secret",
  )?;

  let (status, _, body) = world
    .post_form("/introspect", &[("token", "not-a-token")], auth, &[])
    .await?;
  ensure(status.is_success(), "unknown token still 200")?;
  ensure(
    json_body(&body)?["active"] == false,
    "unknown token must be inactive",
  )?;
  Ok(())
}

/// Revoking an unknown token is a `200` no-op (no existence oracle).
#[tokio::test]
async fn e2e_revoke_unknown_token_noop() -> Result<(), TestError> {
  let world = setup().await?;
  let (status, _, _) = world
    .post_form(
      "/revoke",
      &[("token", "never-existed-token")],
      Some((CLIENT_ID, CLIENT_SECRET)),
      &[],
    )
    .await?;
  ensure(status.is_success(), "unknown-token revoke must 200")?;
  Ok(())
}

/// Served pages ride the middleware chain: 200 on dependency-free pages with
/// framing/script lockdown and a request id on every response.
#[tokio::test]
async fn e2e_pages_carry_security_headers() -> Result<(), TestError> {
  let world = setup().await?;
  let (status, headers, _) = world.get("/device", &[]).await?;
  ensure(status.is_success(), "device page must 200")?;
  let csp = headers
    .get("content-security-policy")
    .and_then(|value| value.to_str().ok())
    .unwrap_or_default()
    .to_owned();
  ensure(
    csp.contains("frame-ancestors 'none'"),
    "pages must deny framing",
  )?;
  ensure(
    headers.contains_key("x-request-id"),
    "responses must carry request ids",
  )?;

  let (status, headers, _) = world.get("/login", &[]).await?;
  ensure(
    !status.is_server_error(),
    "login without context must not 500",
  )?;
  ensure(
    headers.contains_key("x-request-id"),
    "error pages keep request ids",
  )?;
  Ok(())
}

/// PKCE pair from the `oauth2` crate (baseline-flow material only).
fn oauth2_pkce() -> (oauth2::PkceCodeChallenge, oauth2::PkceCodeVerifier) {
  oauth2::PkceCodeChallenge::new_random_sha256()
}

/// Percent-encode a value for query embedding.
fn encoded(value: &str) -> String {
  let mut out = String::with_capacity(value.len());
  for byte in value.bytes() {
    if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
      out.push(byte as char);
    } else {
      out.push_str(&format!("%{byte:02X}"));
    }
  }
  out
}

/// Read the `location` header or fail the test.
fn location_of(headers: &reqwest::header::HeaderMap) -> Result<String, TestError> {
  headers
    .get("location")
    .and_then(|value| value.to_str().ok())
    .map(str::to_owned)
    .ok_or_else(|| fail("response lacks location header"))
}

/// Ed25519 assertion signer for the RFC 10070 conformance rows.
struct ConformanceKey {
  encoding: EncodingKey,
  jwks: Value,
}

impl ConformanceKey {
  fn generate(kid: &str) -> Result<Self, TestError> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| fail("ed25519 keygen failed"))?;
    let pair =
      Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| fail("ed25519 reload failed"))?;
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    Ok(Self {
      encoding: EncodingKey::from_ed_der(pkcs8.as_ref()),
      jwks: json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": kid}]}),
    })
  }

  fn mint(
    &self,
    kid: &str,
    client_id: &str,
    aud: Value,
    typ: Option<&str>,
    jti: &str,
  ) -> Result<String, TestError> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_owned());
    header.typ = typ.map(str::to_owned);
    let claims = json!({
      "iss": client_id,
      "sub": client_id,
      "aud": aud,
      "jti": jti,
      "exp": now + 300,
      "iat": now,
    });
    encode(&header, &claims, &self.encoding)
      .map_err(|error| fail(format!("assertion encode failed: {error}")))
  }
}

const PKJWT_CLIENT_ID: &str = "e2e-conformance-pkjwt";
const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Seed a `private_key_jwt` client with an inline JWKS and the shared redirect.
async fn seed_pkjwt_client(world: &World, jwks: Value) -> Result<(), TestError> {
  let new = NewClient {
    id: uuid::Uuid::new_v4(),
    client_id: PKJWT_CLIENT_ID.to_owned(),
    client_secret_hash: None,
    client_secret_expires_at: None,
    client_name: "e2e pkjwt client".to_owned(),
    grant_types: vec![
      "authorization_code".to_owned(),
      "refresh_token".to_owned(),
      "client_credentials".to_owned(),
      "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
    ],
    response_types: vec!["code".to_owned()],
    scope: "read write".to_owned(),
    token_endpoint_auth_method: TokenEndpointAuthMethod::PrivateKeyJwt.as_str().to_owned(),
    jwks: Some(jwks),
    jwks_uri: None,
    tls_client_auth_subject_dn: None,
    tls_client_auth_cert_thumbprint: None,
    request_uris: None,
    contacts: None,
    software_id: None,
    dpop_bound_access_tokens: false,
    access_token_format: "opaque".to_owned(),
    registration_access_token_hash: None,
  };
  client_repo::insert(&world.pool, &world.state.keys, false, &new).await?;
  attach_redirect(
    &world.pool,
    &world.state.keys,
    PKJWT_CLIENT_ID,
    REDIRECT_URI,
  )
  .await?;
  Ok(())
}

/// Drive one endpoint with `client_id` + assertion credentials.
async fn pkjwt_request(
  world: &World,
  endpoint: &str,
  assertion: &str,
) -> Result<(reqwest::StatusCode, String), TestError> {
  let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  let params: Vec<(&str, &str)> = match endpoint {
    "/token" => vec![
      ("grant_type", "client_credentials"),
      ("client_id", PKJWT_CLIENT_ID),
      ("client_assertion_type", CLIENT_ASSERTION_TYPE),
      ("client_assertion", assertion),
    ],
    "/par" => vec![
      ("client_id", PKJWT_CLIENT_ID),
      ("redirect_uri", REDIRECT_URI),
      ("response_type", "code"),
      ("scope", "read"),
      ("state", "pkjwt-par-state"),
      ("code_challenge", challenge),
      ("code_challenge_method", "S256"),
      ("client_assertion_type", CLIENT_ASSERTION_TYPE),
      ("client_assertion", assertion),
    ],
    "/introspect" => vec![
      ("token", "not-a-token"),
      ("client_id", PKJWT_CLIENT_ID),
      ("client_assertion_type", CLIENT_ASSERTION_TYPE),
      ("client_assertion", assertion),
    ],
    "/revoke" => vec![
      ("token", "not-a-token"),
      ("client_id", PKJWT_CLIENT_ID),
      ("client_assertion_type", CLIENT_ASSERTION_TYPE),
      ("client_assertion", assertion),
    ],
    "/device_authorization" => vec![
      ("client_id", PKJWT_CLIENT_ID),
      ("scope", "read"),
      ("client_assertion_type", CLIENT_ASSERTION_TYPE),
      ("client_assertion", assertion),
    ],
    other => return Err(fail(format!("unexpected endpoint {other}"))),
  };
  let (status, _, body) = world.post_form(endpoint, &params, None, &[]).await?;
  Ok((status, body))
}

/// RFC 10070 §4: issuer as sole `aud` authenticates at every named endpoint;
/// the old token-endpoint audience and multi-audience arrays are rejected.
#[tokio::test]
async fn oauth21_pkjwt_aud_e2e() -> Result<(), TestError> {
  const KID: &str = "oauth21-aud-k1";
  let world = setup().await?;
  let key = ConformanceKey::generate(KID)?;
  seed_pkjwt_client(&world, key.jwks.clone()).await?;
  let issuer = world.state.config.issuer.clone();
  let token_endpoint = format!("{issuer}/token");
  let endpoints = [
    "/token",
    "/par",
    "/introspect",
    "/revoke",
    "/device_authorization",
  ];

  for (index, endpoint) in endpoints.iter().enumerate() {
    let assertion = key.mint(
      KID,
      PKJWT_CLIENT_ID,
      json!(issuer),
      Some("client-authentication+jwt"),
      &format!("oauth21-aud-ok-{index}"),
    )?;
    let (status, body) = pkjwt_request(&world, endpoint, &assertion).await?;
    ensure(
      status.is_success(),
      format!("issuer aud must authenticate at {endpoint}: {status} {body}"),
    )?;
  }

  for (label, aud) in [
    ("token-endpoint", json!(token_endpoint)),
    ("issuer+token-endpoint", json!([issuer, token_endpoint])),
  ] {
    for (index, endpoint) in endpoints.iter().enumerate() {
      let assertion = key.mint(
        KID,
        PKJWT_CLIENT_ID,
        aud.clone(),
        Some("client-authentication+jwt"),
        &format!("oauth21-aud-bad-{label}-{index}"),
      )?;
      let (status, body) = pkjwt_request(&world, endpoint, &assertion).await?;
      ensure(
        !status.is_success(),
        format!("{label} aud must fail at {endpoint}: {status} {body}"),
      )?;
      ensure(
        json_body(&body)?["error"] == "invalid_client",
        format!("{label} aud at {endpoint} must be invalid_client: {body}"),
      )?;
    }
  }
  Ok(())
}

/// RFC 10070 §3.2: accepted `typ` values authenticate at `/token`; rejected
/// values fail `invalid_client`.
#[tokio::test]
async fn oauth21_pkjwt_typ_e2e() -> Result<(), TestError> {
  const KID: &str = "oauth21-typ-k1";
  let world = setup().await?;
  let key = ConformanceKey::generate(KID)?;
  seed_pkjwt_client(&world, key.jwks.clone()).await?;
  let issuer = world.state.config.issuer.clone();

  for (index, typ) in [
    None,
    Some("JWT"),
    Some("client-authentication+jwt"),
    Some("CLIENT-AUTHENTICATION+JWT"),
  ]
  .into_iter()
  .enumerate()
  {
    let assertion = key.mint(
      KID,
      PKJWT_CLIENT_ID,
      json!(issuer),
      typ,
      &format!("oauth21-typ-ok-{index}"),
    )?;
    let (status, body) = pkjwt_request(&world, "/token", &assertion).await?;
    ensure(
      status == reqwest::StatusCode::OK,
      format!("accepted typ {typ:?} must authenticate: {status} {body}"),
    )?;
    ensure(
      json_body(&body)?["access_token"]
        .as_str()
        .is_some_and(|token| !token.is_empty()),
      "accepted typ must mint an access token",
    )?;
  }

  for (index, typ) in [Some("at+jwt"), Some("JWT2"), Some("application/jwt")]
    .into_iter()
    .enumerate()
  {
    let assertion = key.mint(
      KID,
      PKJWT_CLIENT_ID,
      json!(issuer),
      typ,
      &format!("oauth21-typ-bad-{index}"),
    )?;
    let (status, body) = pkjwt_request(&world, "/token", &assertion).await?;
    ensure(
      !status.is_success(),
      format!("rejected typ {typ:?} must fail: {status} {body}"),
    )?;
    ensure(
      json_body(&body)?["error"] == "invalid_client",
      format!("rejected typ {typ:?} must be invalid_client: {body}"),
    )?;
  }
  Ok(())
}

/// POST a DCR JSON body to the live router and return status + text.
async fn post_register(
  world: &World,
  body: &Value,
) -> Result<(reqwest::StatusCode, String), TestError> {
  let response = world
    .client
    .post(format!("{}/register", world.base))
    .json(body)
    .send()
    .await?;
  Ok((response.status(), response.text().await?))
}

/// A public DCR registration body with one redirect URI.
fn registration_body_with_redirect(redirect: &str) -> Value {
  json!({
    "redirect_uris": [redirect],
    "client_name": "oauth21 redirect query guard",
    "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
  })
}

/// Registration rejects reserved response parameter names (raw and
/// percent-encoded), userinfo, and fragments with `invalid_redirect_uri`;
/// static queries register under the open policy, including loopback URIs.
#[tokio::test]
async fn oauth21_redirect_query_guard_registration() -> Result<(), TestError> {
  let world = World::start_with(
    open_rate_limit(),
    json!({
      "allow_open_registration": true,
      "dcr_redirect_policy": "open",
      "allow_localhost_redirect": true,
    }),
  )
  .await?;

  for bad in [
    "https://client.example.test/cb?code=secret",
    "https://client.example.test/cb?%63ode=secret",
    "https://client.example.test/cb?state=secret",
    "https://client.example.test/cb?foo=1&error_description=oops",
    "https://client.example.test/cb?error_uri=https%3A%2F%2Fx.example",
    "https://client.example.test/cb#frag",
    "https://user@client.example.test/cb",
  ] {
    let (status, body) = post_register(&world, &registration_body_with_redirect(bad)).await?;
    ensure(
      status == reqwest::StatusCode::BAD_REQUEST,
      format!("invalid redirect {bad} must be 400: {status} {body}"),
    )?;
    ensure(
      json_body(&body)?["error"] == "invalid_redirect_uri",
      format!("invalid redirect {bad} must be invalid_redirect_uri: {body}"),
    )?;
  }

  for good in [
    "https://client.example.test/cb?tenant=acme",
    "http://127.0.0.1:4321/cb?tenant=acme",
    "http://localhost:4321/cb?tenant=acme",
  ] {
    let (status, body) = post_register(&world, &registration_body_with_redirect(good)).await?;
    ensure(
      status == reqwest::StatusCode::CREATED,
      format!("static query redirect {good} must register: {status} {body}"),
    )?;
    ensure(
      json_body(&body)?["redirect_uris"] == json!([good]),
      format!("registration must echo the exact static query redirect for {good}: {body}"),
    )?;
  }

  // The catalog_loopback policy also accepts a loopback URI with a static
  // query (the query check no longer rejects it before the host policy).
  let loopback_world = World::start_with(
    open_rate_limit(),
    json!({
      "allow_open_registration": true,
      "dcr_redirect_policy": "catalog_loopback",
      "allow_localhost_redirect": true,
    }),
  )
  .await?;
  let (status, body) = post_register(
    &loopback_world,
    &registration_body_with_redirect("http://127.0.0.1:4321/cb?tenant=acme"),
  )
  .await?;
  ensure(
    status == reqwest::StatusCode::CREATED,
    format!("catalog_loopback must accept a loopback static query redirect: {status} {body}"),
  )?;
  Ok(())
}

/// The default deployment (token exchange disabled) omits the token-exchange
/// URN from `grant_types_supported`.
#[tokio::test]
async fn oauth21_metadata_grant_list_e2e() -> Result<(), TestError> {
  let world = setup().await?;
  let (status, _, body) = world
    .get("/.well-known/oauth-authorization-server", &[])
    .await?;
  ensure(status.is_success(), "metadata must 200")?;
  ensure(
    json_body(&body)?["grant_types_supported"]
      == json!([
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:device_code"
      ]),
    format!("default metadata must omit token exchange: {body}"),
  )?;
  Ok(())
}

/// With token exchange enabled, metadata advertises the token-exchange URN in
/// the stable five-grant order.
#[tokio::test]
async fn oauth21_metadata_grant_list_enabled_e2e() -> Result<(), TestError> {
  let world = World::start_with(open_rate_limit(), json!({"allow_token_exchange": true})).await?;
  let (status, _, body) = world
    .get("/.well-known/oauth-authorization-server", &[])
    .await?;
  ensure(status.is_success(), "metadata must 200")?;
  ensure(
    json_body(&body)?["grant_types_supported"]
      == json!([
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:token-exchange"
      ]),
    format!("enabled metadata must include token exchange: {body}"),
  )?;
  Ok(())
}
