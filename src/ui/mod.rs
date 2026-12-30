//! Server-rendered user pages: login, consent, device verification.
//!
//! Rendered via `askama` with CSP/`frame-ancestors` and CSRF protection on
//! mutating forms. Login/consent gate `/authorize`; device page drives the
//! user half of RFC 8628.

pub mod assets;
pub mod consent;
pub mod device;
pub mod login;
