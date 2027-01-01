//! What the state machine does to streams.

use bluequic_core::{Connection, Dir, ReadError, StreamId, VarInt, WriteError};
use bluequic_http3::Transport;

/// The transport, noting which streams are reset through it.
///
/// Nobody hears of a stream again that this side reset, and the state machine
/// does so for reasons of its own.
pub(super) struct Observed<'a> {
    quic: &'a mut Connection,
    resets: Vec<StreamId>,
}

impl<'a> Observed<'a> {
    pub(super) fn new(quic: &'a mut Connection) -> Self {
        Self {
            quic,
            resets: Vec::new(),
        }
    }

    pub(super) fn into_resets(self) -> Vec<StreamId> {
        self.resets
    }
}

impl Transport for Observed<'_> {
    fn reset(&mut self, id: StreamId, error_code: VarInt) -> Result<(), WriteError> {
        self.quic.reset(id, error_code)?;
        self.resets.push(id);
        Ok(())
    }

    fn open(&mut self, dir: Dir) -> Option<StreamId> {
        self.quic.open(dir)
    }

    fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        self.quic.accept(dir)
    }

    fn remote_stream_limit(&self, dir: Dir) -> u64 {
        self.quic.remote_stream_limit(dir)
    }

    fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize, ReadError> {
        self.quic.read(id, out)
    }

    fn stop(&mut self, id: StreamId, error_code: VarInt) -> Result<(), ReadError> {
        self.quic.stop(id, error_code)
    }

    fn writable(&self, id: StreamId) -> Result<u64, WriteError> {
        self.quic.writable(id)
    }

    fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
        self.quic.write(id, data)
    }

    fn finish(&mut self, id: StreamId) -> Result<(), WriteError> {
        self.quic.finish(id)
    }

    fn set_priority(&mut self, id: StreamId, priority: i32) -> Result<(), WriteError> {
        self.quic.set_priority(id, priority)
    }

    fn set_incremental(&mut self, id: StreamId, incremental: bool) -> Result<(), WriteError> {
        self.quic.set_incremental(id, incremental)
    }

    #[cfg(feature = "qlog")]
    fn qlog(&mut self) -> Option<&mut bluequic_core::qlog::Trace> {
        self.quic.undated_qlog()
    }
}
