//! Asynchronous QUIC endpoints for Tokio, built on `bluequic-core`
//! (re-exported as [`bluequic`]).
//!
//! The crate drives the Sans-IO transport with UDP sockets and timers. The
//! `tls` feature adds the I/O side of the TLS session. Nothing is implemented
//! yet.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "tls")]
pub mod tls;

pub use bluequic_core as bluequic;
