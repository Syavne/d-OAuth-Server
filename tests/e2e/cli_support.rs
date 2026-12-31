//! Shared child-process fixture for the CLI integration tests.
//!
//! Included by `tests/cli_user_disable.rs` and
//! `tests/cli_client_lifecycle.rs` so both drive the shipped binary against the
//! same generated config file with owner-only permissions from creation.

use std::{
  io::Write as _,
  path::{Path, PathBuf},
};

use d_oauth::config::RedisTopology;
use secrecy::ExposeSecret as _;

use super::harness::{TestError, World, fail, open_rate_limit};

/// Locate the compiled server binary (cargo sets one of these spellings for
/// integration targets; otherwise resolve next to the test executable).
pub fn server_binary() -> Result<PathBuf, TestError> {
  for var in [
    "CARGO_BIN_EXE_d-oauth-server",
    "CARGO_BIN_EXE_d_oauth_server",
  ] {
    if let Ok(path) = std::env::var(var) {
      return Ok(PathBuf::from(path));
    }
  }
  let mut path = std::env::current_exe()?;
  if !path.pop() {
    return Err(fail("test executable has no parent"));
  }
  if path.ends_with("deps") && !path.pop() {
    return Err(fail("cannot leave deps dir"));
  }
  path.push("d-oauth-server");
  Ok(path)
}

/// Temp directory holding the generated config; removed on drop so the
/// secret-bearing file never outlives the test.
pub struct TempConfig {
  /// Directory created for this test (removed recursively on drop).
  dir: PathBuf,
}

impl Drop for TempConfig {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.dir);
  }
}

/// Create the fixture directory with owner-only permissions on Unix.
fn create_private_dir(path: &Path) -> Result<(), std::io::Error> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700).create(path)
  }
  #[cfg(not(unix))]
  {
    std::fs::create_dir_all(path)
  }
}

/// Write a JSON config carrying the SAME validated values as `world`
/// (database URL, Redis URL from the single-node topology, both key prefixes,
/// issuer, and the active key ring), returning the guard plus the path stem.
///
/// `redis_override` replaces the world's Redis URL so a fail-closed test can
/// point the CLI at an unavailable server. The file is created with mode 0600
/// (and its directory 0700 on Unix) before any secret material is written.
/// The extension is omitted from the returned path because `Config::load`
/// resolves `D_OAUTH_CONFIG` through `File::with_name`, which probes supported
/// formats.
pub fn write_cli_config(
  world: &World,
  redis_override: Option<&str>,
) -> Result<(TempConfig, String), TestError> {
  let config = &world.state.config;
  let redis_url = match redis_override {
    Some(url) => url.to_owned(),
    None => match &config.redis.topology {
      RedisTopology::Single { url } => url.expose_secret().to_owned(),
      _ => {
        return Err(fail(
          "CLI config fixture requires the single-node Redis topology",
        ));
      }
    },
  };
  let (pepper_id, pepper) = config
    .keys
    .active_pepper()
    .ok_or_else(|| fail("active token pepper is missing"))?;
  let (totp_id, totp) = config
    .keys
    .active_totp_key()
    .ok_or_else(|| fail("active TOTP key is missing"))?;
  let (pii_id, pii) = config
    .keys
    .active_pii_key()
    .ok_or_else(|| fail("active PII key is missing"))?;

  let fixture = serde_json::json!({
    "issuer": config.issuer,
    "environment": "development",
    "bind_addr": "127.0.0.1:0",
    "health_addr": "127.0.0.1:0",
    "tls": {"cert_path": "/tmp/e2e-cert.pem", "key_path": "/tmp/e2e-key.pem"},
    "database": {"url": config.database.url.expose_secret()},
    "redis": {
      "url": redis_url,
      "durability": "waitaof",
      "token_key_prefix": config.redis.token_key_prefix,
      "ratelimit_key_prefix": config.redis.ratelimit_key_prefix,
    },
    "token_pepper": pepper.expose_secret(),
    "token_pepper_id": pepper_id.as_str(),
    "totp_encryption_key": totp.expose_secret(),
    "totp_key_id": totp_id.as_str(),
    "pii_encryption_key": pii.expose_secret(),
    "pii_key_id": pii_id.as_str(),
    "rate_limit": open_rate_limit(),
  });

  let dir = std::env::temp_dir().join(format!("cli-config-{}", uuid::Uuid::new_v4()));
  create_private_dir(&dir)?;
  let guard = TempConfig { dir };
  let file = guard.dir.join("d-oauth.json");
  let payload =
    serde_json::to_vec(&fixture).map_err(|error| fail(format!("config JSON failed: {error}")))?;
  let mut options = std::fs::OpenOptions::new();
  options.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
  }
  let mut handle = options.open(&file)?;
  handle.write_all(&payload)?;
  drop(handle);
  let stem = file.with_extension("");
  let path = stem
    .to_str()
    .map(str::to_owned)
    .ok_or_else(|| fail(format!("non-UTF-8 temp path: {}", stem.display())))?;
  Ok((guard, path))
}
