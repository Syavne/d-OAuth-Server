//! Shared administrator user-mutation service.
//!
//! The CLI and the future HTTP admin API both mutate users through this module
//! so there is exactly one guard, one purge-before-flag ordering, and one
//! payload-free error surface. See [`service`].

pub mod service;
