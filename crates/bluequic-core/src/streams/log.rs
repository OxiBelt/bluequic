//! What streams and datagrams have to say for the log of a connection.

use alloc::vec::Vec;

use crate::types::StreamId;

/// A part of a stream (RFC 9000 §3), or a direction of datagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Sending,
    Receiving,
}

/// Something that ends a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Fin,
    Reset,
}

/// Something that happened to a stream or a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamChange {
    Opened(StreamId, Part),
    /// The state of the part is gone.
    Closed(StreamId, Part),
    /// The limit of the stream stopped a write, or was raised after that.
    Blocked(StreamId, bool),
    /// The application wrote or read data, or an end.
    Moved {
        id: StreamId,
        part: Part,
        offset: u64,
        len: u64,
        end: Option<End>,
    },
    /// The application sent or read a datagram of this length.
    DatagramMoved(Part, u64),
    /// The buffer for datagrams to send got full, or has room again.
    DatagramsBlocked(bool),
    /// A datagram of this length is gone; the last value says why.
    DatagramDropped(Part, u64, &'static str),
}

/// The changes that are not in the log yet; `None` without a log.
#[derive(Debug, Default)]
pub(crate) struct StreamLog(Option<Vec<StreamChange>>);

impl StreamLog {
    pub(crate) fn enable(&mut self, is_enabled: bool) {
        self.0 = is_enabled.then(Vec::new);
    }

    pub(crate) fn push(&mut self, change: StreamChange) {
        if let Some(changes) = &mut self.0 {
            changes.push(change);
        }
    }

    pub(crate) fn take(&mut self) -> Vec<StreamChange> {
        self.0.as_mut().map(core::mem::take).unwrap_or_default()
    }
}
