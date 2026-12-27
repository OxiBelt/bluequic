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
//! * [`TransportParameters`]: what each endpoint declares in the handshake
//!   (RFC 9000 §18).
//!
//! Connections are not implemented yet, so nothing uses the state of streams,
//! connection IDs and loss recovery that exists.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

mod cid;
#[allow(dead_code, unused_imports, reason = "the connection will use it")]
mod cid_state;
mod codec;
pub mod crypto;
mod datagram;
mod error;
#[allow(dead_code, unused_imports, reason = "the connection will use it")]
mod frame;
#[allow(dead_code, unused_imports, reason = "the connection will use it")]
mod packet;
#[allow(dead_code, reason = "the connection will use it")]
mod range_set;
#[allow(dead_code, unused_imports, reason = "the connection will use it")]
mod recovery;
#[allow(dead_code, unused_imports, reason = "the connection will use it")]
mod streams;
#[cfg(feature = "testing")]
pub mod testing;
mod time;
mod transport_parameters;
mod types;

pub use crate::cid::{ConnectionId, ConnectionIdTooLong, MAX_CID_LEN, ResetToken};
pub use crate::codec::VarInt;
pub use crate::datagram::{EcnCodepoint, Transmit};
pub use crate::error::{TransportError, TransportErrorCode};
pub use crate::streams::{ReadError, StreamEvent, WriteError};
pub use crate::time::Instant;
pub use crate::transport_parameters::{
    InvalidTransportParameters, PreferredAddress, TransportParameters, VersionInformation,
};
pub use crate::types::{Dir, Side, StreamId, Version};
