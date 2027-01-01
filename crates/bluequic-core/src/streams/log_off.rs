//! What streams and datagrams have to say for a log that does not exist: nothing.

use crate::types::StreamId;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Part {
    Sending,
    Receiving,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum End {
    Fin,
    Reset,
}

#[derive(Clone, Copy, Debug)]
#[expect(dead_code, reason = "nobody reads it")]
pub(crate) enum StreamChange {
    Opened(StreamId, Part),
    Closed(StreamId, Part),
    Blocked(StreamId, bool),
    Moved {
        id: StreamId,
        part: Part,
        offset: u64,
        len: u64,
        end: Option<End>,
    },
    DatagramMoved(Part, u64),
    DatagramsBlocked(bool),
    DatagramDropped(Part, u64, &'static str),
}

#[derive(Debug, Default)]
pub(crate) struct StreamLog(());

impl StreamLog {
    #[expect(clippy::unused_self)]
    pub(crate) const fn push(&mut self, _: StreamChange) {}
}
