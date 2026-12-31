//! `d_oauth` — OAuth 2.1-only authorization server library.
//!
//! Module layout (authoritative; see `docs/ARCHITECTURE.md`):
//! `config`, `keys`, `error`, `state`, `crypto::*`, `jose::*`, `db::*`,
//! `store::*`, `protocol::*`, `ui::*`, `middleware::*`, `resilience`, `routes`,
//! `serve`, `tls`, `cli`.

#![forbid(unsafe_code)]

pub mod admin;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod jose;
pub mod keys;
pub mod middleware;
pub mod protocol;
pub mod resilience;
pub mod routes;
pub mod serve;
pub mod state;
pub mod store;
#[cfg(test)]
pub(crate) mod test_guard;
#[cfg(test)]
pub(crate) mod test_support;
pub mod tls;
pub mod ui;
