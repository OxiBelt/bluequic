//! Asynchronous QUIC endpoints for Tokio, built on `bluequic-core`
//! (re-exported as [`bluequic`]).
//!
//! The crate drives the Sans-IO transport with UDP sockets and timers. The
//! `tls` feature adds the I/O side of the TLS session.
//!
//! # Layout
//!
//! * [`socket`]: the datagram layer under an endpoint, as a trait and its
//!   implementation for Tokio's UDP socket.
//!
//! Endpoints, connections and streams are not implemented yet.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod socket;
#[cfg(feature = "tls")]
pub mod tls;

pub use bluequic_core as bluequic;
