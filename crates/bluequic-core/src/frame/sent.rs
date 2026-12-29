//! What a sent packet carried, for when it is acknowledged or lost.

use core::ops::Range;

use crate::types::{Dir, StreamId};

/// A frame in a sent packet that needs an action once the packet is
/// acknowledged or lost (RFC 9000 §13.3).
///
/// Frames with a limit or a state keep no value: if one is lost, the current
/// value is sent. PADDING, PING, PATH_CHALLENGE, PATH_RESPONSE and
/// CONNECTION_CLOSE need nothing here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SentFrame {
    /// An ACK frame whose largest number is this one.
    Ack {
        largest: u64,
    },
    Crypto(Range<u64>),
    Stream {
        id: StreamId,
        range: Range<u64>,
        fin: bool,
    },
    /// A RESET_STREAM frame, whose reliable size is zero, or a RESET_STREAM_AT
    /// frame.
    ResetStream {
        id: StreamId,
        reliable_size: u64,
    },
    StopSending(StreamId),
    MaxData,
    MaxStreamData(StreamId),
    MaxStreams(Dir),
    DataBlocked,
    StreamDataBlocked(StreamId),
    StreamsBlocked(Dir),
    NewConnectionId {
        sequence: u64,
    },
    RetireConnectionId {
        sequence: u64,
    },
    NewToken,
    HandshakeDone,
    #[cfg(feature = "ack-frequency")]
    AckFrequency {
        sequence: u64,
    },
}
