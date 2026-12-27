//! bluequic-core: the Sans-IO QUIC transport of bluequic.
//!
//! The crate implements QUIC version 1 as a state machine: datagrams, the
//! current time and application calls go in; datagrams, deadlines and events
//! come out. It opens no socket, reads no clock and spawns nothing, so any
//! I/O layer can drive it. `bluequic-tokio` is the one shipped with the
//! project.
//!
//! The crate is `#![no_std]` with `alloc`. Applications normally depend on
//! the `bluequic` crate instead, whose root re-exports everything here.
//!
//! # Layout
//!
//! * [`crypto`]: the mount point of the TLS session and of the packet
//!   protection keys (RFC 9001). `bluequic-tls` implements it with browntls.
//! * [`Instant`]: a point on the caller's clock.
//! * [`Transmit`] and [`EcnCodepoint`]: what the I/O layer exchanges with the
//!   transport next to the datagram bytes.
//! * [`TransportError`]: what ends a connection (RFC 9000 §20.1).
//!
//! Packets, streams, loss recovery and connections are not implemented yet.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

mod cid;
pub mod crypto;
mod datagram;
mod error;
#[cfg(feature = "testing")]
pub mod testing;
mod time;
mod types;

pub use crate::cid::{ConnectionId, ConnectionIdTooLong, MAX_CID_LEN, ResetToken};
pub use crate::datagram::{EcnCodepoint, Transmit};
pub use crate::error::{TransportError, TransportErrorCode};
pub use crate::time::Instant;
pub use crate::types::{Side, Version};
