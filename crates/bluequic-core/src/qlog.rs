//! Logs of connections in the qlog format.
//!
//! This follows draft 16 of the three qlog documents: the main schema
//! (draft-ietf-quic-qlog-main-schema), the QUIC events
//! (draft-ietf-quic-qlog-quic-events) and the HTTP/3 events
//! (draft-ietf-quic-qlog-h3-events). They are not RFCs yet, so what a log
//! looks like may change with them. The `event_schemas` field of a log names
//! the draft.
//!
//! With [`EndpointConfig::qlog`](crate::EndpointConfig::qlog) set, every
//! connection of the endpoint has a [`Trace`]. It writes no file: whoever
//! drives the connection takes the finished records with
//! [`Connection::take_qlog`](crate::Connection::take_qlog). They are JSON text
//! sequences (RFC 7464) with one trace for each connection, so they can be
//! stored as they come, and a file is complete at any time.
//!
//! # What a log tells
//!
//! Whoever reads a log learns much that encryption hides from the network
//! (main schema §14). Therefore a log never holds keys, the content of packets
//! or stream data, only their lengths. It holds addresses and tokens only if
//! the [`Config`] says so. It does hold connection IDs, which link it to
//! captures of the network, exact times and sizes, and the reasons that either
//! side gave for closing the connection.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

mod header;
mod json;
mod trace;

pub(crate) use json::Json;
pub use json::{Array, Hex, Object, Value};
pub use trace::Trace;

/// The media type of the logs (main schema §11.2).
pub const MEDIA_TYPE: &str = "application/qlog+json-seq";
/// The file extension of the logs, without a dot (main schema §11.2).
pub const FILE_EXTENSION: &str = "sqlog";

/// The event schema of the `quic` namespace.
pub const QUIC_SCHEMA: &str = "urn:ietf:params:qlog:events:quic-16";
/// The event schema of the `loglevel` namespace.
pub const LOGLEVEL_SCHEMA: &str = "urn:ietf:params:qlog:events:loglevel";

/// How much an event tells about the protocol (main schema §9.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Importance {
    /// Packets, lost ones and the basic metrics.
    Core,
    /// Also changes of state, and decisions.
    #[default]
    Base,
    /// Also timers and other internals.
    Extra,
}

/// What to log, and how.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Config {
    /// The least important events to log. The default is
    /// [`Importance::Base`].
    pub importance: Importance,
    /// The Unix time at the origin of the [`Instant`]s that the endpoint gets,
    /// if the log should tell the time of day at which it starts. The default
    /// is `None`. The events have the time since the start of the log.
    ///
    /// [`Instant`]: crate::Instant
    pub unix_time_of_origin: Option<Duration>,
    /// How many bytes of records a connection keeps until they are taken, about.
    /// If there are more, events are left out, and the log tells how many. The
    /// default is 256 KiB.
    pub max_buffer: usize,
    /// Whether to log IP addresses and ports. The default is `false`.
    pub addresses: bool,
    /// Whether to log address validation tokens and stateless reset tokens.
    /// Whoever has a reset token can end the connection. The default is
    /// `false`.
    pub tokens: bool,
    /// Whether other layers may log what the application sends and receives,
    /// such as the values of HTTP fields. They hold passwords and cookies. The
    /// default is `false`.
    pub application_data: bool,
    /// The event schemas of other layers that add events to the log. Those
    /// of the transport need no mention. The default is none.
    pub event_schemas: Vec<Cow<'static, str>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            importance: Importance::default(),
            unix_time_of_origin: None,
            max_buffer: 256 * 1024,
            addresses: false,
            tokens: false,
            application_data: false,
            event_schemas: Vec::new(),
        }
    }
}

/// The name for the file of a log: the client's first Destination Connection
/// ID, the side, and a random number, because clients choose the ID (main
/// schema §14.3).
pub(crate) fn file_name(id: &crate::ConnectionId, side: crate::Side, random: u64) -> String {
    let side = side_name(side);
    alloc::format!("{id}_{side}_{random:016x}.{FILE_EXTENSION}")
}

const fn side_name(side: crate::Side) -> &'static str {
    match side {
        crate::Side::Client => "client",
        crate::Side::Server => "server",
    }
}
