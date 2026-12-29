//! SSRF guard for outbound fetches (`request_uri`, `jwks_uri`).
//!
//! Every server-side fetch of an operator- or client-supplied URL passes
//! through [`fetch_guarded_bytes`]: `https`-only, no redirects, response
//! size/timeout caps, and a pre-flight DNS check that denies
//! private/loopback/link-local targets and cloud-metadata IPs before any
//! socket is opened. A denial is fail-closed and never carries the fetched
//! content.
//!
//! DNS-rebinding hardening: the pre-flight check returns the validated
//! addresses and the fetch pins the HTTP client to exactly those addresses
//! (`resolve_to_addrs`), so a hostname that flips to a blocked address
//! between validation and connect time cannot steer the connection.

#[cfg(test)]
mod tests;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use reqwest::redirect::Policy;

/// Maximum `jwks_uri`/`request_uri` response body accepted (256 KiB).
pub const SSRF_MAX_BYTES: usize = 256 * 1024;

/// Total budget for DNS check plus the HTTPS fetch.
pub const SSRF_TIMEOUT: Duration = Duration::from_secs(5);

/// Azure Instance Metadata Service (public-looking, link-local-adjacent).
const AZURE_METADATA_V4: [u8; 4] = [168, 63, 129, 16];
/// Alibaba Cloud metadata service.
const ALIBABA_METADATA_V4: [u8; 4] = [100, 100, 100, 200];

/// Fail-closed SSRF/fetch failures. Variants never carry response bytes.
#[derive(Debug, thiserror::Error)]
pub enum SsrfError {
  /// The URL did not parse.
  #[error("fetch URL is malformed")]
  MalformedUrl,
  /// The URL scheme was not `https`.
  #[error("fetch URL must use https")]
  NonHttps,
  /// The URL had no host to resolve.
  #[error("fetch URL has no host")]
  MissingHost,
  /// The URL embedded credentials.
  #[error("fetch URL must not carry credentials")]
  CredentialsInUrl,
  /// DNS resolution failed.
  #[error("fetch host did not resolve")]
  DnsFailed,
  /// A resolved address is not a permissible fetch target.
  #[error("fetch target is not a permissible public address")]
  BlockedTarget,
  /// The fetch itself failed (connect, TLS, or timeout).
  #[error("fetch failed")]
  FetchFailed,
  /// The response status was not successful; carries the HTTP status code.
  #[error("fetch returned an unsuccessful status: {0}")]
  BadStatus(u16),
  /// The response exceeded the configured size cap.
  #[error("fetch response exceeds the size limit")]
  TooLarge,
}

/// Cache headers extracted from a guarded response (RFC 9111 subset).
///
/// Only the directives the CIMD cache needs are modelled: `no-store` /
/// `private` and `no-cache` suppress reuse entirely; `s-maxage` takes
/// precedence over `max-age` for this shared cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheControl {
  /// `Cache-Control: no-store` or `private`: never store the response.
  pub no_store: bool,
  /// `Cache-Control: no-cache`: must revalidate before reuse.
  pub no_cache: bool,
  /// Effective freshness lifetime in seconds (`s-maxage` else `max-age`).
  pub max_age_secs: Option<u64>,
}

/// A guarded fetch result: body bytes plus parsed cache directives.
#[derive(Debug)]
pub struct GuardedResponse {
  /// Response body, bounded by the caller's `max_bytes`.
  pub bytes: Vec<u8>,
  /// Parsed `Cache-Control` directives.
  pub cache: CacheControl,
}

/// Whether `ip` is forbidden as a server-side fetch target.
///
/// The blocked set is the IANA special-purpose ranges that are never a
/// legitimate public fetch target, plus the cloud-metadata IPs:
///
/// - IPv4: `0.0.0.0/8` (this network), `10/8`, `100.64.0.0/10` (CGNAT),
///   `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`
///   (IETF protocol assignments), `192.0.2.0/24`, `192.88.99.0/24` (6to4
///   relay anycast), `192.168.0.0/16`, `198.18.0.0/15` (benchmarking),
///   `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` (multicast),
///   `240.0.0.0/4` (reserved, incl. broadcast), AS112 `192.31.196.0/24`,
///   AMT `192.52.193.0/24`, direct-delegation `192.175.48.0/24`, and the
///   Azure/Alibaba metadata addresses.
/// - IPv6: `::1`, `::`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `2001:db8::/32`,
///   `100::/64` (discard-only), `2001:2::/48` (benchmarking), PCP
///   `2001:1::/32`, AMT `2001:3::/32`, AS112 `2001:4:112::/48`, `2001:10::/28`
///   and `2001:20::/28` (ORCHID/ORCHIDv2 identifiers), `2001::/32` (Teredo),
///   `2002::/16` (6to4), and `64:ff9b::/96` / `64:ff9b:1::/48` (NAT64
///   translation — can reach an embedded private IPv4 target).
///
/// IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`) addresses
/// are judged by the embedded IPv4 address; the IPv4-translated SIIT prefix
/// `::ffff:0:0/96` is blocked outright.
#[must_use]
pub fn is_blocked_ip(ip: &IpAddr) -> bool {
  match ip {
    IpAddr::V4(v4) => is_blocked_v4(v4),
    IpAddr::V6(v6) => {
      // An IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`)
      // address reaches the same host as its embedded IPv4 address, so it is
      // judged by that address — otherwise `::ffff:127.0.0.1` /
      // `::169.254.169.254` could slip past the guard. NAT64 and the other
      // transition prefixes are blocked explicitly below.
      if let Some(v4) = v6.to_ipv4() {
        return is_blocked_v4(&v4);
      }
      v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique-local (fc00::/7), link-local (fe80::/10),
        // documentation (2001:db8::/32).
        || (v6.segments()[0] & 0xfe00) == 0xfc00
        || (v6.segments()[0] & 0xffc0) == 0xfe80
        || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8)
        // Discard-only (100::/64) and benchmarking (2001:2::/48).
        || (v6.segments()[0] == 0x0100
          && v6.segments()[1] == 0
          && v6.segments()[2] == 0
          && v6.segments()[3] == 0)
        || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0002 && v6.segments()[2] == 0)
        // IPv4-translated SIIT (`::ffff:0:a.b.c.d`, `::ffff:0:0/96`).
        || (v6.segments()[0] == 0
          && v6.segments()[1] == 0
          && v6.segments()[2] == 0
          && v6.segments()[3] == 0
          && v6.segments()[4] == 0xffff
          && v6.segments()[5] == 0)
        // Non-routable identifier prefixes: ORCHID (2001:10::/28) and
        // ORCHIDv2 (2001:20::/28).
        || (v6.segments()[0] == 0x2001 && (v6.segments()[1] & 0xfff0) == 0x0010)
        || (v6.segments()[0] == 0x2001 && (v6.segments()[1] & 0xfff0) == 0x0020)
        // Anycast/special-purpose: PCP (2001:1::/32), AMT (2001:3::/32),
        // AS112 (2001:4:112::/48).
        || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0001)
        || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0003)
        || (v6.segments()[0] == 0x2001
          && v6.segments()[1] == 0x0004
          && v6.segments()[2] == 0x0112)
        // IPv4 transition/translation: Teredo (2001::/32), 6to4 (2002::/16),
        // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48).
        || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0)
        || v6.segments()[0] == 0x2002
        || (v6.segments()[0] == 0x0064 && v6.segments()[1] == 0xff9b)
    }
  }
}

/// Whether an IPv4 address is forbidden as a server-side fetch target.
fn is_blocked_v4(v4: &std::net::Ipv4Addr) -> bool {
  let o = v4.octets();
  v4.is_loopback()
    || v4.is_unspecified()
    || v4.is_multicast()
    || v4.is_broadcast()
    || v4.is_private()
    || v4.is_link_local()
    || v4.is_documentation()
    // "This network" (0.0.0.0/8): a Linux host can reach loopback through
    // `0.x.y.z`, and only the all-zero address is caught by `is_unspecified`.
    || o[0] == 0
    // CGNAT shared space (RFC 6598): never a public JWKS host.
    || (o[0] == 100 && o[1] >= 64 && o[1] <= 127)
    // IETF protocol assignments (192.0.0.0/24) and 6to4 relay anycast
    // (192.88.99.0/24, deprecated) — no public fetch target lives here.
    || (o[0] == 192 && o[1] == 0 && o[2] == 0)
    || (o[0] == 192 && o[1] == 88 && o[2] == 99)
    // Benchmarking (RFC 2544): 198.18.0.0/15.
    || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
    // AS112 (192.31.196.0/24), AMT (192.52.193.0/24), and direct delegation
    // (192.175.48.0/24) — never public fetch targets.
    || (o[0] == 192 && o[1] == 31 && o[2] == 196)
    || (o[0] == 192 && o[1] == 52 && o[2] == 193)
    || (o[0] == 192 && o[1] == 175 && o[2] == 48)
    // Reserved (240.0.0.0/4, includes 255.255.255.255 broadcast).
    || o[0] >= 240
    || o == AZURE_METADATA_V4
    || o == ALIBABA_METADATA_V4
}

/// Parse `raw` as a fetchable URL: absolute `https`, host present, no
/// embedded credentials. Returns the parsed URL for the DNS/fetch steps.
pub fn validate_fetch_url(raw: &str) -> Result<reqwest::Url, SsrfError> {
  let url = reqwest::Url::parse(raw).map_err(|_| SsrfError::MalformedUrl)?;
  if url.scheme() != "https" {
    return Err(SsrfError::NonHttps);
  }
  if url.host_str().is_none_or(str::is_empty) {
    return Err(SsrfError::MissingHost);
  }
  if !url.username().is_empty() || url.password().is_some() {
    return Err(SsrfError::CredentialsInUrl);
  }
  Ok(url)
}

/// Resolve `host` and deny the fetch if any resolved address is blocked.
///
/// Returns the validated addresses so the caller can pin the connection to
/// exactly these addresses. IP literals are checked without touching DNS
/// and pin to themselves.
///
/// A DNS-rebinding hostname that resolves to a mix of public and blocked
/// addresses is denied outright: any blocked address fails the whole host.
pub async fn check_fetch_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, SsrfError> {
  let literal_host = host
    .strip_prefix('[')
    .and_then(|inner| inner.strip_suffix(']'))
    .unwrap_or(host);
  if let Ok(literal) = literal_host.parse::<IpAddr>() {
    if is_blocked_ip(&literal) {
      return Err(SsrfError::BlockedTarget);
    }
    return Ok(vec![SocketAddr::new(literal, port)]);
  }
  let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
    .await
    .map_err(|_| SsrfError::DnsFailed)?
    .collect();
  if addrs.is_empty() {
    return Err(SsrfError::DnsFailed);
  }
  for addr in &addrs {
    if is_blocked_ip(&addr.ip()) {
      return Err(SsrfError::BlockedTarget);
    }
  }
  Ok(addrs)
}

/// Fetch `raw` through the full SSRF guard with the default `jwks_uri`/
/// `request_uri` caps: a total timeout of [`SSRF_TIMEOUT`] and a body cap of
/// [`SSRF_MAX_BYTES`].
///
/// # Errors
///
/// Returns [`SsrfError`] when the URL policy, DNS check, fetch, status, or
/// size cap fails.
pub async fn fetch_guarded_bytes(raw: &str) -> Result<Vec<u8>, SsrfError> {
  fetch_guarded_bytes_with(raw, SSRF_MAX_BYTES, SSRF_TIMEOUT).await
}

/// Remaining budget under a total `deadline`: `None` when the deadline has
/// passed or exactly zero remains, so the caller fails closed.
fn remaining_budget(deadline: tokio::time::Instant) -> Option<Duration> {
  deadline
    .checked_duration_since(tokio::time::Instant::now())
    .filter(|left| !left.is_zero())
}

/// Fetch `raw` through the full SSRF guard with per-call limits.
///
/// Same policy as [`fetch_guarded_bytes`] — `https`-only, no redirects, a
/// pre-flight DNS target check pinned to the validated addresses, success
/// statuses only — but the response body cap and total timeout are the
/// caller's, so a tighter caller (for example CIMD's 5120-byte cap and
/// configured timeout) reuses the one fetcher instead of adding a second.
///
/// `timeout` is the total budget for the DNS check plus the HTTPS fetch: the
/// DNS check runs under the deadline, and only the remainder reaches the
/// fetch. A zero or already-expired budget fails closed.
///
/// # Errors
///
/// Returns [`SsrfError`] when the URL policy, DNS check, fetch, status, or
/// `max_bytes` cap fails.
pub async fn fetch_guarded_bytes_with(
  raw: &str,
  max_bytes: usize,
  timeout: Duration,
) -> Result<Vec<u8>, SsrfError> {
  fetch_guarded_response_with(raw, max_bytes, timeout, false)
    .await
    .map(|response| response.bytes)
}

/// Fetch `raw` through the full SSRF guard and return the body plus parsed
/// `Cache-Control` directives. When `accept_json` is true the request sends
/// `Accept: application/json`.
///
/// # Errors
///
/// Returns [`SsrfError`] on any guard, DNS, fetch, status, or size failure.
pub async fn fetch_guarded_response_with(
  raw: &str,
  max_bytes: usize,
  timeout: Duration,
  accept_json: bool,
) -> Result<GuardedResponse, SsrfError> {
  if timeout.is_zero() {
    return Err(SsrfError::FetchFailed);
  }
  let url = validate_fetch_url(raw)?;
  let host = url.host_str().unwrap_or_default().to_owned();
  let port = url.port_or_known_default().unwrap_or(443);
  let deadline = tokio::time::Instant::now() + timeout;
  let addrs = tokio::time::timeout_at(deadline, check_fetch_host(&host, port))
    .await
    .map_err(|_| SsrfError::FetchFailed)??;
  let left = remaining_budget(deadline).ok_or(SsrfError::FetchFailed)?;
  fetch_pinned_response(&url, &host, &addrs, max_bytes, left, accept_json).await
}

/// The post-guard network step shared by every guarded fetch: an `https` GET
/// with redirects disabled, `timeout` as the total budget, and a `max_bytes`
/// body cap. The connection is pinned to `addrs` for a hostname
/// (`resolve_to_addrs`); an IP literal needs no DNS and connects to the
/// already-validated literal.
#[cfg(test)]
async fn fetch_pinned(
  url: &reqwest::Url,
  host: &str,
  addrs: &[SocketAddr],
  max_bytes: usize,
  timeout: Duration,
) -> Result<Vec<u8>, SsrfError> {
  fetch_pinned_response(url, host, addrs, max_bytes, timeout, false)
    .await
    .map(|response| response.bytes)
}

/// [`fetch_pinned`] with optional JSON `Accept` and response cache headers.
async fn fetch_pinned_response(
  url: &reqwest::Url,
  host: &str,
  addrs: &[SocketAddr],
  max_bytes: usize,
  timeout: Duration,
  accept_json: bool,
) -> Result<GuardedResponse, SsrfError> {
  let builder = reqwest::Client::builder()
    .redirect(Policy::none())
    .timeout(timeout)
    .no_proxy();
  let literal_host = host
    .strip_prefix('[')
    .and_then(|inner| inner.strip_suffix(']'))
    .unwrap_or(host);
  let builder = if literal_host.parse::<IpAddr>().is_ok() {
    builder
  } else {
    builder.resolve_to_addrs(host, addrs)
  };
  let client = builder.build().map_err(|_| SsrfError::FetchFailed)?;
  let mut request = client.get(url.clone());
  if accept_json {
    request = request.header(reqwest::header::ACCEPT, "application/json");
  }
  let mut response = request.send().await.map_err(|_| SsrfError::FetchFailed)?;
  if !response.status().is_success() {
    return Err(SsrfError::BadStatus(response.status().as_u16()));
  }
  let cache = parse_cache_control(response.headers());
  let mut body = Vec::new();
  while let Some(chunk) = response.chunk().await.map_err(|_| SsrfError::FetchFailed)? {
    body.extend_from_slice(&chunk);
    if body.len() > max_bytes {
      return Err(SsrfError::TooLarge);
    }
  }
  Ok(GuardedResponse { bytes: body, cache })
}

/// Parse the RFC 9111 directives relevant to a shared response cache.
///
/// Every `Cache-Control` field line is processed (HTTP allows repeated field
/// lines that are equivalent to one comma-joined value), quoted strings may
/// contain commas, and any malformed freshness directive fails closed by
/// disabling storage rather than falling back to the configured maximum.
fn parse_cache_control(headers: &reqwest::header::HeaderMap) -> CacheControl {
  let mut cache = CacheControl::default();
  let mut max_age = None;
  let mut s_maxage = None;
  let mut saw_header = false;
  for value in headers.get_all(reqwest::header::CACHE_CONTROL) {
    saw_header = true;
    let Ok(raw) = value.to_str() else {
      cache.no_store = true;
      continue;
    };
    for directive in split_quoted_commas(raw) {
      let directive = directive.trim();
      if directive.is_empty() {
        continue;
      }
      let (name, value) = match directive.split_once('=') {
        Some((name, value)) => (name.trim(), Some(value.trim().trim_matches('"').to_owned())),
        None => (directive, None),
      };
      match name.to_ascii_lowercase().as_str() {
        "no-store" | "private" => cache.no_store = true,
        "no-cache" => cache.no_cache = true,
        "max-age" => match value.as_deref().and_then(|v| v.parse::<u64>().ok()) {
          Some(parsed) => max_age = Some(parsed),
          None => cache.no_store = true,
        },
        "s-maxage" => match value.as_deref().and_then(|v| v.parse::<u64>().ok()) {
          Some(parsed) => s_maxage = Some(parsed),
          None => cache.no_store = true,
        },
        _ => {}
      }
    }
  }
  if !saw_header {
    return cache;
  }
  cache.max_age_secs = s_maxage.or(max_age);
  cache
}

/// Split a `Cache-Control` field value on commas outside quoted strings.
fn split_quoted_commas(raw: &str) -> Vec<&str> {
  let mut out = Vec::new();
  let mut start = 0;
  let mut in_quotes = false;
  let mut escaped = false;
  for (index, ch) in raw.char_indices() {
    if escaped {
      escaped = false;
      continue;
    }
    match ch {
      '\\' if in_quotes => escaped = true,
      '"' => in_quotes = !in_quotes,
      ',' if !in_quotes => {
        out.push(&raw[start..index]);
        start = index + ch.len_utf8();
      }
      _ => {}
    }
  }
  out.push(&raw[start..]);
  out
}

/// Fetch `raw` through the guard and parse the body as JSON.
///
/// # Errors
///
/// Returns [`SsrfError`] on any guard/fetch failure or when the body is not
/// valid JSON.
pub async fn fetch_guarded_json(raw: &str) -> Result<serde_json::Value, SsrfError> {
  let response = fetch_guarded_response_with(raw, SSRF_MAX_BYTES, SSRF_TIMEOUT, true).await?;
  serde_json::from_slice(&response.bytes).map_err(|_| SsrfError::FetchFailed)
}
