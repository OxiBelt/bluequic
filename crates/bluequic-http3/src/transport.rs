//! What HTTP/3 needs of a QUIC connection.

use bluequic_core::{Connection, Dir, ReadError, StreamId, VarInt, WriteError};

/// The streams of a QUIC connection.
///
/// [`bluequic_core::Connection`] implements it. Another implementation must
/// behave as the methods of that type say, and report what happens to streams
/// as [`StreamEvent`](bluequic_core::StreamEvent) values.
pub trait Transport {
    /// Opens a stream, or returns `None` if the peer permits no more now.
    fn open(&mut self, dir: Dir) -> Option<StreamId>;

    /// The next stream that the peer opened.
    fn accept(&mut self, dir: Dir) -> Option<StreamId>;

    /// How many streams of a kind the peer may have opened in total.
    fn remote_stream_limit(&self, dir: Dir) -> u64;

    /// Reads from a stream. `Ok(0)` for a buffer with room is the end. An
    /// empty buffer asks for a
    /// [`Readable`](bluequic_core::StreamEvent::Readable) event if the peer
    /// resets the stream, whatever else there is to read. A reset that promises
    /// data counts once that was read.
    fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize, ReadError>;

    /// Discards what a stream receives and asks the peer to stop sending.
    fn stop(&mut self, id: StreamId, error_code: VarInt) -> Result<(), ReadError>;

    /// How many bytes [`Self::write`] would take now.
    fn writable(&self, id: StreamId) -> Result<u64, WriteError>;

    /// Writes to a stream, and returns how many bytes it took: at least one
    /// unless `data` is empty. If it can take none, it returns
    /// [`WriteError::Blocked`].
    fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError>;

    /// Ends a stream after what was written.
    fn finish(&mut self, id: StreamId) -> Result<(), WriteError>;

    /// Ends a stream at once.
    fn reset(&mut self, id: StreamId, error_code: VarInt) -> Result<(), WriteError>;

    /// Sets the priority of a stream: a higher value goes first.
    fn set_priority(&mut self, id: StreamId, priority: i32) -> Result<(), WriteError>;

    /// Sets whether a stream shares the bandwidth with others of its
    /// priority, or goes in the order of the stream IDs.
    fn set_incremental(&mut self, id: StreamId, incremental: bool) -> Result<(), WriteError>;

    /// The log of the connection, for the events of HTTP/3. `None`, the
    /// default, logs nothing.
    #[cfg(feature = "qlog")]
    fn qlog(&mut self) -> Option<&mut bluequic_core::qlog::Trace> {
        None
    }
}

impl Transport for Connection {
    fn open(&mut self, dir: Dir) -> Option<StreamId> {
        Self::open(self, dir)
    }

    fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        Self::accept(self, dir)
    }

    fn remote_stream_limit(&self, dir: Dir) -> u64 {
        Self::remote_stream_limit(self, dir)
    }

    fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize, ReadError> {
        Self::read(self, id, out)
    }

    fn stop(&mut self, id: StreamId, error_code: VarInt) -> Result<(), ReadError> {
        Self::stop(self, id, error_code)
    }

    fn writable(&self, id: StreamId) -> Result<u64, WriteError> {
        Self::writable(self, id)
    }

    fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
        Self::write(self, id, data)
    }

    fn finish(&mut self, id: StreamId) -> Result<(), WriteError> {
        Self::finish(self, id)
    }

    fn reset(&mut self, id: StreamId, error_code: VarInt) -> Result<(), WriteError> {
        Self::reset(self, id, error_code)
    }

    fn set_priority(&mut self, id: StreamId, priority: i32) -> Result<(), WriteError> {
        Self::set_priority(self, id, priority)
    }

    fn set_incremental(&mut self, id: StreamId, incremental: bool) -> Result<(), WriteError> {
        Self::set_incremental(self, id, incremental)
    }

    #[cfg(feature = "qlog")]
    fn qlog(&mut self) -> Option<&mut bluequic_core::qlog::Trace> {
        self.undated_qlog()
    }
}
