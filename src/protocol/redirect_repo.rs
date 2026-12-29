//! `redirect_uri` matching against a client's effective registered set.
//!
//! Implements RFC 3986 §6.2.1 Simple String Comparison (character-for-
//! character, no normalization) plus the RFC 8252 §7.3 loopback exception:
//! a registration whose scheme is `http` and whose host is the loopback
//! literal `127.0.0.1` or `[::1]` matches a request with the same
//! scheme+host+path+query and any port. When `allow_localhost` is set (config
//! `allow_localhost_redirect`), the exact host `localhost` joins that
//! exception; it is not treated as loopback otherwise.
//!
//! A registered redirect URI may carry a static query (draft-ietf-oauth-v2-1-18
//! §2.3) which is retained on redirects and matched byte-for-byte; the query
//! must not contain an authorization-response parameter name. One shared
//! validator, [`validate_registered_redirect_uri`], rejects whitespace/control
//! characters, userinfo, fragments, malformed schemes, and reserved response
//! parameter names for every registration path and the matcher itself.
//!
//! Fail-closed: a registered URI carrying whitespace/control characters,
//! userinfo, a fragment, or a reserved response parameter in its query is never
//! eligible, plaintext `http` to a
//! non-loopback host is refused, `localhost` is loopback only under the
//! explicit flag, and matching never falls back to prefix/wildcard/substring
//! comparison. A [`RedirectDecision::Reject`] means the authorization request
//! MUST fail without redirecting the user agent.
//!
//! The effective (attached + enabled) set is owned by `db::redirect_repo`;
//! this module is pure and takes that set as a slice of strings.

/// Authorization-response parameter names that must not appear in a
/// registered redirect URI's query (draft-ietf-oauth-v2-1-18 §2.3).
const RESERVED_RESPONSE_PARAMS: [&str; 6] = [
  "code",
  "state",
  "iss",
  "error",
  "error_description",
  "error_uri",
];

/// Why a redirect URI failed registration-shape validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RedirectUriError {
  /// The URI lacks a valid scheme or the private-use reverse-DNS dot form.
  #[error(
    "redirect URI private-use scheme must contain reverse-DNS dot notation \
     (draft-ietf-oauth-v2-1-18 §2.3.1)"
  )]
  InvalidScheme,
  /// The URI could not be parsed as an absolute URI.
  #[error("redirect URI must be an absolute URI")]
  Malformed,
  /// The URI contained whitespace or a control character.
  #[error("redirect URI must not contain whitespace or control characters")]
  InvalidCharacter,
  /// The authority carried userinfo.
  #[error("redirect URI must not contain userinfo")]
  UserInfo,
  /// The URI carried a fragment.
  #[error("redirect URI must not contain a fragment")]
  Fragment,
  /// The query named an authorization-response parameter.
  #[error("redirect URI query must not contain an authorization-response parameter")]
  ReservedResponseParameter,
}

/// Validate the shape every registered redirect URI must have.
///
/// One shared check for CLI upsert/config sync, DCR metadata validation, CIMD
/// document validation, and the matcher as fail-closed defense: a valid
/// scheme (private-use schemes carry reverse-DNS dot notation), no whitespace
/// or control characters, no userinfo, no fragment, and no query parameter
/// whose application/x-www-form-urlencoded-decoded name is an
/// authorization-response parameter (`code`, `state`, `iss`, `error`,
/// `error_description`, `error_uri`; case-sensitive). Static query parameters
/// are preserved and matched byte-for-byte.
///
/// # Errors
///
/// Returns the matching [`RedirectUriError`] for the first rejected shape.
pub fn validate_registered_redirect_uri(uri: &str) -> Result<(), RedirectUriError> {
  if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
    return Err(RedirectUriError::InvalidCharacter);
  }
  if !is_valid_redirect_scheme(uri) {
    return Err(RedirectUriError::InvalidScheme);
  }
  let Some(parts) = parse_uri(uri) else {
    return Err(RedirectUriError::Malformed);
  };
  if parts.userinfo.is_some() {
    return Err(RedirectUriError::UserInfo);
  }
  if parts.fragment.is_some() {
    return Err(RedirectUriError::Fragment);
  }
  if let Some(query) = parts.query
    && query_has_reserved_response_param(query)
  {
    return Err(RedirectUriError::ReservedResponseParameter);
  }
  Ok(())
}

/// Whether any query parameter name decodes to an authorization-response
/// parameter name (case-sensitive).
fn query_has_reserved_response_param(query: &str) -> bool {
  query
    .split('&')
    .filter(|segment| !segment.is_empty())
    .any(|segment| {
      let name = segment
        .split_once('=')
        .map_or(segment, |(name, _value)| name);
      let decoded = super::params::decode_component(name);
      RESERVED_RESPONSE_PARAMS.contains(&decoded.as_str())
    })
}

/// The outcome of matching a requested `redirect_uri` against a client's
/// effective registered set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RedirectDecision {
  /// Exact Simple-String match (RFC 3986 §6.2.1): the requested URI is
  /// character-for-character identical to a registered URI.
  Exact,
  /// RFC 8252 §7.3 loopback match: the registered URI is plaintext `http`
  /// to a loopback host (`127.0.0.1`, `[::1]`, or — only under
  /// `allow_localhost` — the exact host `localhost`) and the requested URI
  /// has the same scheme, host, path, and query, with the port ignored.
  Loopback,
  /// No registered URI is an acceptable match. The request MUST be rejected
  /// without redirecting the user agent.
  Reject,
}

/// Match `requested` against the client's effective registered redirect-URI
/// set.
///
/// `registered` holds the client's attached-and-enabled redirect URIs as
/// owned by `db::redirect_repo`. Matching is exact (RFC 3986 §6.2.1); the
/// single exception is the RFC 8252 §7.3 loopback rule. [`RedirectDecision::Exact`]
/// takes precedence over [`RedirectDecision::Loopback`] when several
/// registrations could apply.
///
/// A requested or registered URI that fails
/// [`validate_registered_redirect_uri`] never matches: the request is
/// rejected without redirecting the user agent. Static query components are
/// part of the exact comparison and the loopback arm requires them to match.
///
/// `allow_localhost` maps to config `allow_localhost_redirect`: when true the
/// exact host `localhost` is an RFC 8252 §7.3 loopback host; when false it is
/// not loopback and plaintext `http://localhost` registrations and requests
/// stay rejected.
#[must_use]
pub fn match_redirect_uri<S: AsRef<str>>(
  registered: &[S],
  requested: &str,
  allow_localhost: bool,
) -> RedirectDecision {
  if validate_registered_redirect_uri(requested).is_err() {
    return RedirectDecision::Reject;
  }
  let requested_parts = parse_uri(requested);
  let mut loopback = false;

  for candidate in registered {
    let candidate = candidate.as_ref();
    if validate_registered_redirect_uri(candidate).is_err() {
      continue;
    }
    let Some(reg) = parse_uri(candidate) else {
      continue;
    };

    // Plaintext http is only ever acceptable to a loopback host.
    if is_http(reg.scheme) && !is_loopback_host(reg.host, allow_localhost) {
      continue;
    }

    // Exact Simple String Comparison (RFC 3986 §6.2.1), query included.
    if candidate == requested {
      return RedirectDecision::Exact;
    }

    // RFC 8252 §7.3 loopback: ignore the port, require scheme+host+path+query,
    // and refuse a request that smuggles userinfo or a fragment.
    if is_http(reg.scheme)
      && is_loopback_host(reg.host, allow_localhost)
      && let Some(req) = requested_parts.as_ref()
      && is_http(req.scheme)
      && is_loopback_host(req.host, allow_localhost)
      && reg.host == req.host
      && reg.path == req.path
      && reg.query == req.query
      && req.userinfo.is_none()
      && req.fragment.is_none()
    {
      loopback = true;
    }
  }

  if loopback {
    RedirectDecision::Loopback
  } else {
    RedirectDecision::Reject
  }
}

/// The URI components needed for redirect matching.
///
/// No percent-decoding, case-folding, or path normalization is performed;
/// this keeps Simple String Comparison exact (RFC 3986 §6.2.1).
struct UriParts<'a> {
  scheme: &'a str,
  userinfo: Option<&'a str>,
  host: &'a str,
  path: &'a str,
  query: Option<&'a str>,
  fragment: Option<&'a str>,
}

/// Parse just enough of an absolute URI to compare its components.
///
/// Returns `None` for anything without a syntactically valid scheme.
fn parse_uri(input: &str) -> Option<UriParts<'_>> {
  let (before_fragment, fragment) = match input.split_once('#') {
    Some((before, fragment)) => (before, Some(fragment)),
    None => (input, None),
  };
  let (before_query, query) = match before_fragment.split_once('?') {
    Some((before, query)) => (before, Some(query)),
    None => (before_fragment, None),
  };
  let (scheme, rest) = before_query.split_once(':')?;
  if !is_valid_scheme(scheme) {
    return None;
  }

  let (userinfo, host, path) = if let Some(after) = rest.strip_prefix("//") {
    let (authority, path) = match after.find('/') {
      Some(index) => (&after[..index], &after[index..]),
      None => (after, ""),
    };
    let (userinfo, hostport) = match authority.find('@') {
      Some(index) => (Some(&authority[..index]), &authority[index + 1..]),
      None => (None, authority),
    };
    (userinfo, parse_host(hostport)?, path)
  } else {
    (None, "", rest)
  };

  Some(UriParts {
    scheme,
    userinfo,
    host,
    path,
    query,
    fragment,
  })
}

/// RFC 3986 §3.1 scheme: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
fn is_valid_scheme(scheme: &str) -> bool {
  let mut chars = scheme.chars();
  let Some(first) = chars.next() else {
    return false;
  };
  first.is_ascii_alphabetic()
    && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Extract the host from an authority component, ignoring any port.
///
/// Bracketed IPv6 literals keep their brackets. Returns `None` for a
/// malformed bracketed literal.
fn parse_host(hostport: &str) -> Option<&str> {
  if let Some(rest) = hostport.strip_prefix('[') {
    let close = rest.find(']')?;
    Some(&hostport[..close + 2])
  } else {
    Some(match hostport.split_once(':') {
      Some((host, _port)) => host,
      None => hostport,
    })
  }
}

/// True when the scheme is HTTP (case-insensitively, RFC 3986 §3.1).
fn is_http(scheme: &str) -> bool {
  scheme.eq_ignore_ascii_case("http")
}

/// True when the scheme is HTTPS (case-insensitively, RFC 3986 §3.1).
fn is_https(scheme: &str) -> bool {
  scheme.eq_ignore_ascii_case("https")
}

/// Whether `uri` satisfies the draft-ietf-oauth-v2-1-18 §2.3.1 SHOULD-level
/// reverse-DNS rule for private-use URI schemes: any scheme other than
/// `http`/`https` must contain a `.` (for example `com.example.app:/` is
/// acceptable while `myapp:/` is not). `http`/`https` URIs — including the
/// RFC 8252 §7.3 loopback exception — are unaffected. URIs without a
/// syntactically valid scheme fail closed.
#[must_use]
pub fn is_valid_redirect_scheme(uri: &str) -> bool {
  let before_fragment = match uri.split_once('#') {
    Some((before, _)) => before,
    None => uri,
  };
  let before_query = match before_fragment.split_once('?') {
    Some((before, _)) => before,
    None => before_fragment,
  };
  let (scheme, _) = match before_query.split_once(':') {
    Some(parts) => parts,
    None => return false,
  };
  if !is_valid_scheme(scheme) {
    return false;
  }
  if is_http(scheme) || is_https(scheme) {
    return true;
  }
  scheme.contains('.')
}

/// Hosts eligible for the RFC 8252 §7.3 loopback exception.
///
/// The literal IPs `127.0.0.1` and `[::1]` are always loopback. The exact
/// host `localhost` is loopback only when `allow_localhost` is set: hostname
/// resolution is attacker-influenced (RFC 8252 §8.3), so accepting it is an
/// explicit operator opt-in, never a default.
fn is_loopback_host(host: &str, allow_localhost: bool) -> bool {
  host == "127.0.0.1" || host == "[::1]" || (allow_localhost && host == "localhost")
}

#[cfg(test)]
mod tests;
