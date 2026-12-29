//! The TLS session of bluequic (RFC 9001, RFC 9846), built on browntls.
//!
//! This crate is where [`bluequic_core::crypto`]'s traits meet browntls. It
//! performs no I/O; what needs files, sockets or a runtime is in the `tls`
//! module of `bluequic-tokio`.
//!
//! * [`ClientConfig`] and [`ServerConfig`] wrap a browntls configuration that
//!   suits QUIC and start sessions. [`ServerConfigChooser`] chooses a
//!   [`ServerConfig`] for each connection by its ClientHello.
//! * [`TlsSession`] is the handshake of one connection. The transport drives
//!   it through [`Session`](bluequic_core::crypto::Session); downcast to it
//!   to answer a certificate status query or to read what TLS negotiated.
//! * [`Random`], [`ResetKey`] and [`TokenKey`] are the other cryptography the
//!   transport needs, from the same browntls provider.
//! * With the feature `quic-lb`, `LoadBalancerKey` is the key of connection IDs
//!   that a load balancer can route by.
//!
//! TLS 1.3 is RFC 9846, which obsoletes the RFC 8446 that RFC 9001 cites.
//! Certificates are verified as the browntls configuration says.
//!
//! browntls builds for x86-64 only with the instructions of x86-64-v3: an
//! application sets `-C target-cpu=x86-64-v3` in its own Cargo configuration.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod chooser;
pub mod compress;
mod config;
mod early_data;
mod endpoint;
mod error;
mod keys;
#[cfg(feature = "quic-lb")]
mod quic_lb;
mod session;
#[cfg(all(test, feature = "native"))]
#[allow(clippy::unwrap_used)]
mod testing;

pub use bluequic_core;
pub use browntls;

pub use crate::chooser::ServerConfigChooser;
pub use crate::config::{ClientConfig, ServerConfig};
pub use crate::endpoint::{Random, ResetKey, TokenKey};
pub use crate::error::ConfigError;
#[cfg(feature = "quic-lb")]
pub use crate::quic_lb::LoadBalancerKey;
pub use crate::session::TlsSession;
