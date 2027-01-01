//! bluequic-core: the Sans-IO QUIC transport of bluequic.
//!
//! The crate implements QUIC versions 1 and 2 as a state machine: datagrams, the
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
//! * [`Endpoint`]: what the connections of a UDP socket share. It finds the
//!   connection that a datagram belongs to and creates new ones.
//! * [`Connection`]: one connection with its streams.
//! * [`crypto`]: the mount point of the TLS session and of the packet
//!   protection keys (RFC 9001). `bluequic-tls` implements it with browntls.
//! * [`Connection::send_datagram`]: data that is sent once, without a stream
//!   (RFC 9221).
//! * [`Instant`]: a point on the caller's clock.
//! * [`Transmit`] and [`EcnCodepoint`]: what the I/O layer exchanges with the
//!   transport next to the datagram bytes.
//! * `qlog`: logs of connections in the qlog format, with the feature `qlog`.
//! * [`TransportError`]: what ends a connection (RFC 9000 §20.1).
//! * [`TransportParameters`]: what each endpoint declares in the handshake
//!   (RFC 9000 §18).
//!
//! # Extensions
//!
//! Extensions that are still Internet-Drafts are behind a feature each, off by
//! default: `ack-frequency` lets an endpoint ask its peer for fewer
//! acknowledgments, and `receive-timestamps` lets it learn when its packets
//! arrived. `quic-lb` adds the module `quic_lb`: connection IDs that a load
//! balancer can route by.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

#[cfg(feature = "ack-frequency")]
mod ack_frequency;
mod cid;
mod cid_generator;
mod cid_state;
mod codec;
mod config;
mod connection;
pub mod crypto;
mod datagram;
mod datagrams;
mod endpoint;
mod error;
mod frame;
mod packet;
#[cfg(feature = "qlog")]
pub mod qlog;
#[cfg(feature = "quic-lb")]
pub mod quic_lb;
mod range_set;
#[cfg(feature = "receive-timestamps")]
mod receive_timestamps;
mod recovery;
mod streams;
#[cfg(feature = "testing")]
pub mod testing;
mod time;
mod token;
mod transport_parameters;
mod types;

#[cfg(feature = "ack-frequency")]
pub use crate::ack_frequency::AckFrequencyConfig;
pub use crate::cid::{ConnectionId, ConnectionIdTooLong, MAX_CID_LEN, ResetToken};
pub use crate::cid_generator::ConnectionIdGenerator;
pub use crate::codec::VarInt;
pub use crate::config::{
    ClientConfig, CongestionControl, EndpointConfig, ServerConfig, ServerVersions, TransportConfig,
};
pub use crate::connection::{
    ConnectError, Connection, ConnectionError, ConnectionEvent, EndpointEvent, Event,
    OpenPathError, PathError, PathEvent, PathId, PathInfo, PathStats, PathStatus,
};
pub use crate::datagram::{EcnCodepoint, LocalAddress, SocketId, Transmit};
pub use crate::datagrams::SendDatagramError;
pub use crate::endpoint::{
    ConnectionHandle, DatagramEvent, Endpoint, Incoming, WrongConnectionIdLength,
};
pub use crate::error::{TransportError, TransportErrorCode};
#[cfg(feature = "receive-timestamps")]
pub use crate::receive_timestamps::{ReceiveTimestamp, ReceiveTimestampsConfig};
pub use crate::streams::{ReadError, ResetAtError, StreamEvent, WriteError};
pub use crate::time::Instant;
pub use crate::transport_parameters::{
    InvalidTransportParameters, PreferredAddress, TransportParameters, VersionInformation,
};
pub use crate::types::{Dir, Side, StreamId, Version};
