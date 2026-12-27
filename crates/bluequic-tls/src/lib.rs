//! The TLS session of bluequic (RFC 9001, RFC 9846), built on browntls.
//!
//! This crate is where [`bluequic_core::crypto`]'s traits meet browntls. It
//! performs no I/O; what needs files, sockets or a runtime is in the `tls`
//! module of `bluequic-tokio`. Nothing is implemented yet.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use bluequic_core;
