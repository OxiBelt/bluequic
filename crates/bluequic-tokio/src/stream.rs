//! The two halves of a stream.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bluequic_core::{
    ConnectionError as Lost, ReadError as TransportReadError, ResetAtError, StreamId, VarInt,
    WriteError as TransportWriteError,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::connection::{Handle, State};
use crate::error::{ClosedStream, ConnectionError, ReadError, WriteError};

/// The code sent for a stream whose handle was dropped.
const ABANDONED: VarInt = VarInt::from_u32(0);

/// Stores the waker of the current task, without a clone if it is there.
fn register(slot: &mut Option<Waker>, cx: &Context<'_>) {
    match slot {
        Some(waker) => waker.clone_from(cx.waker()),
        None => *slot = Some(cx.waker().clone()),
    }
}

/// The sending half of a stream.
///
/// The peer sees the end of the stream only after [`finish`](Self::finish)
/// (or [`shutdown`](AsyncWrite::poll_shutdown)). Dropping the
/// handle before that resets the stream with code 0, so that a sender that
/// was cancelled halfway does not pass for one that said everything. Data
/// written before `finish` is still delivered after the handle is dropped,
/// as long as the connection lives.
#[derive(Debug)]
pub struct SendStream {
    connection: Handle,
    id: StreamId,
    /// Opened before the server decided on 0-RTT.
    early: bool,
    /// Finished or reset by this side.
    closed: Option<Closed>,
    written: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closed {
    Finished,
    /// Reset, but the beginning is still delivered.
    ResetAt,
    Reset,
}

impl SendStream {
    pub(crate) fn new(connection: Handle, id: StreamId, early: bool) -> Self {
        Self {
            connection,
            id,
            early,
            closed: None,
            written: 0,
        }
    }

    /// The stream's ID.
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// How many bytes were written so far.
    pub fn bytes_written(&self) -> u64 {
        self.written
    }

    /// Whether the ID may belong to another stream by now.
    fn is_stale(&self, state: &State) -> bool {
        self.early && state.zero_rtt_rejected
    }

    /// Writes as much of `data` as flow control and the send buffer permit,
    /// waiting until that is something. Returns how many bytes were taken.
    ///
    /// Cancel safe: a write that did not complete took nothing.
    pub async fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        poll_fn(|cx| self.poll_write_data(cx, data)).await
    }

    /// Writes all of `data`.
    ///
    /// Not cancel safe: part of `data` may have been taken.
    pub async fn write_all(&mut self, mut data: &[u8]) -> Result<(), WriteError> {
        while !data.is_empty() {
            let written = self.write(data).await?;
            data = data.get(written..).unwrap_or_default();
        }
        Ok(())
    }

    fn poll_write_data(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize, WriteError>> {
        let state = &mut *self.connection.0.lock();
        if let Some(error) = self.failure(state) {
            return Poll::Ready(Err(error));
        }
        if self.closed.is_some() {
            return Poll::Ready(Err(WriteError::ClosedStream));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match state.transport.write(self.id, data) {
            Ok(written) => {
                self.written += written as u64;
                state.wake_driver();
                Poll::Ready(Ok(written))
            }
            Err(TransportWriteError::Blocked) => {
                let sender = state.senders.entry(self.id).or_default();
                register(&mut sender.writer, cx);
                // The peer may have to be told that its limit holds up data.
                state.wake_driver();
                Poll::Pending
            }
            Err(TransportWriteError::Stopped(code)) => Poll::Ready(Err(WriteError::Stopped(code))),
            Err(TransportWriteError::Closed) => Poll::Ready(Err(WriteError::ClosedStream)),
        }
    }

    /// Why the stream sends nothing any more, other than by this side's
    /// choice.
    fn failure(&self, state: &State) -> Option<WriteError> {
        if self.is_stale(state) {
            return Some(WriteError::ZeroRttRejected);
        }
        let outcome = state.senders.get(&self.id).and_then(|s| s.outcome);
        if let Some(Some(code)) = outcome {
            return Some(WriteError::Stopped(code));
        }
        state.error.clone().map(WriteError::ConnectionLost)
    }

    /// Says that everything was written. The peer reads the end of the
    /// stream after the data.
    ///
    /// Returns without waiting; see [`delivered`](Self::delivered).
    pub fn finish(&mut self) -> Result<(), WriteError> {
        let state = &mut *self.connection.0.lock();
        if self.closed.is_some() {
            return Err(WriteError::ClosedStream);
        }
        if let Some(error) = self.failure(state) {
            return Err(error);
        }
        match state.transport.finish(self.id) {
            Ok(()) => {
                self.closed = Some(Closed::Finished);
                state.wake_driver();
                Ok(())
            }
            Err(TransportWriteError::Stopped(code)) => Err(WriteError::Stopped(code)),
            Err(TransportWriteError::Blocked | TransportWriteError::Closed) => {
                Err(WriteError::ClosedStream)
            }
        }
    }

    /// Abandons the stream with `code`, which the application protocol
    /// defines. Data the peer did not receive yet is not sent again.
    ///
    /// After [`reset_at`](Self::reset_at) this gives up the rest of what that
    /// promised. The peer sees the code from there, not this one.
    pub fn reset(&mut self, code: VarInt) -> Result<(), ClosedStream> {
        let state = &mut *self.connection.0.lock();
        if self.closed == Some(Closed::Reset) || self.failure(state).is_some() {
            return Err(ClosedStream);
        }
        state
            .transport
            .reset(self.id, code)
            .map_err(|_| ClosedStream)?;
        self.closed = Some(Closed::Reset);
        state.wake_driver();
        Ok(())
    }

    /// Abandons the stream with `code`, but still delivers its first
    /// `reliable_size` bytes (draft-ietf-quic-reliable-stream-reset). The
    /// peer reads at least these before it sees the code. For all that was
    /// written so far, pass [`bytes_written`](Self::bytes_written).
    ///
    /// The stream may be finished already. Another call with the same code can
    /// lower the size. The bytes are still delivered after the handle is
    /// dropped, as long as the connection lives; [`delivered`](Self::delivered)
    /// waits until the peer has them.
    ///
    /// Fails without any effect if the peer does not support it
    /// ([`Connection::supports_reset_at`](crate::Connection::supports_reset_at)).
    /// [`ResetAtError::Closed`] also stands for a stream that the peer stopped
    /// or that refused 0-RTT discarded, and for a connection that ended;
    /// [`delivered`](Self::delivered) tells which.
    pub fn reset_at(&mut self, code: VarInt, reliable_size: u64) -> Result<(), ResetAtError> {
        let state = &mut *self.connection.0.lock();
        if self.closed == Some(Closed::Reset) || self.failure(state).is_some() {
            return Err(ResetAtError::Closed);
        }
        state.transport.reset_at(self.id, code, reliable_size)?;
        self.closed = Some(match reliable_size {
            // Nothing is left whose delivery the transport reports.
            0 => Closed::Reset,
            _ => Closed::ResetAt,
        });
        state.wake_driver();
        Ok(())
    }

    /// Waits until the peer acknowledged the whole stream, after
    /// [`finish`](Self::finish), or the part that is still delivered, after
    /// [`reset_at`](Self::reset_at).
    ///
    /// Fails if the peer stops reading instead, so before `finish` it waits
    /// for that alone. Data that is acknowledged reached the peer's
    /// transport; whether its application read it, only the application
    /// protocol can say.
    pub async fn delivered(&mut self) -> Result<(), WriteError> {
        poll_fn(|cx| {
            let state = &mut *self.connection.0.lock();
            if let Some(Some(None)) = state.senders.get(&self.id).map(|s| s.outcome)
                && !self.is_stale(state)
            {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.failure(state) {
                return Poll::Ready(Err(error));
            }
            if self.closed == Some(Closed::Reset) {
                return Poll::Ready(Err(WriteError::ClosedStream));
            }
            register(&mut state.senders.entry(self.id).or_default().watcher, cx);
            Poll::Pending
        })
        .await
    }

    /// Has the stream's data sent before that of streams with a lower
    /// priority. Streams start at 0.
    pub fn set_priority(&mut self, priority: i32) -> Result<(), ClosedStream> {
        let state = &mut *self.connection.0.lock();
        if self.failure(state).is_some() {
            return Err(ClosedStream);
        }
        state
            .transport
            .set_priority(self.id, priority)
            .map_err(|_| ClosedStream)
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        let state = &mut *self.connection.0.lock();
        if self.is_stale(state) {
            return;
        }
        state.senders.remove(&self.id);
        if self.closed.is_none() && state.error.is_none() {
            // Fails if the peer stopped the stream, which ends it as well.
            let _ = state.transport.reset(self.id, ABANDONED);
            state.wake_driver();
        }
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_data(cx, data).map_err(Into::into)
    }

    /// Does nothing: written data is sent without a flush. It does not wait
    /// for delivery.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// [Finishes](SendStream::finish) the stream.
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed == Some(Closed::Finished) {
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(self.finish().map_err(Into::into))
    }
}

/// The receiving half of a stream.
///
/// Dropping the handle before the end of the stream asks the peer to stop
/// sending, with code 0.
#[derive(Debug)]
pub struct RecvStream {
    connection: Handle,
    id: StreamId,
    /// Opened before the server decided on 0-RTT.
    early: bool,
    end: Option<End>,
}

/// How a stream ended for its reader.
#[derive(Clone, Copy, Debug)]
enum End {
    Finished,
    Reset(VarInt),
    Stopped,
}

impl RecvStream {
    pub(crate) fn new(connection: Handle, id: StreamId, early: bool) -> Self {
        Self {
            connection,
            id,
            early,
            end: None,
        }
    }

    /// The stream's ID.
    pub fn id(&self) -> StreamId {
        self.id
    }

    fn is_stale(&self, state: &State) -> bool {
        self.early && state.zero_rtt_rejected
    }

    /// Reads into `buf`, waiting until there is something. Returns how many
    /// bytes were read, or `None` at the end of the stream.
    ///
    /// Cancel safe: a read that did not complete took nothing.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ReadError> {
        poll_fn(|cx| self.poll_read_data(cx, buf)).await
    }

    fn poll_read_data(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<Option<usize>, ReadError>> {
        match self.end {
            Some(End::Finished) => return Poll::Ready(Ok(None)),
            Some(End::Reset(code)) => return Poll::Ready(Err(ReadError::Reset(code))),
            Some(End::Stopped) => return Poll::Ready(Err(ReadError::ClosedStream)),
            None => {}
        }
        let state = &mut *self.connection.0.lock();
        if self.is_stale(state) {
            return Poll::Ready(Err(ReadError::ZeroRttRejected));
        }
        if let Some(error @ ConnectionError::Lost(Lost::ClosedLocally)) = &state.error {
            return Poll::Ready(Err(error.clone().into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(Some(0)));
        }
        // What arrived before the connection was lost can still be read.
        match state.transport.read(self.id, buf) {
            Ok(0) => {
                self.end = Some(End::Finished);
                state.wake_driver();
                Poll::Ready(Ok(None))
            }
            Ok(read) => {
                // The peer may be permitted to send more now.
                state.wake_driver();
                Poll::Ready(Ok(Some(read)))
            }
            Err(TransportReadError::Reset(code)) => {
                self.end = Some(End::Reset(code));
                state.wake_driver();
                Poll::Ready(Err(ReadError::Reset(code)))
            }
            Err(err) => {
                if let Some(error) = &state.error {
                    return Poll::Ready(Err(error.clone().into()));
                }
                if err == TransportReadError::Closed {
                    return Poll::Ready(Err(ReadError::ClosedStream));
                }
                state
                    .readers
                    .entry(self.id)
                    .and_modify(|waker| waker.clone_from(cx.waker()))
                    .or_insert_with(|| cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Asks the peer to stop sending, with `code`, which the application
    /// protocol defines. Data that was not read is discarded.
    pub fn stop(&mut self, code: VarInt) -> Result<(), ClosedStream> {
        let state = &mut *self.connection.0.lock();
        if self.end.is_some() || self.is_stale(state) || state.error.is_some() {
            return Err(ClosedStream);
        }
        state
            .transport
            .stop(self.id, code)
            .map_err(|_| ClosedStream)?;
        self.end = Some(End::Stopped);
        state.wake_driver();
        Ok(())
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        {
            let state = &mut *self.connection.0.lock();
            if self.is_stale(state) {
                return;
            }
            state.readers.remove(&self.id);
        }
        // Fails if the stream ended already.
        let _ = self.stop(ABANDONED);
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = std::task::ready!(self.poll_read_data(cx, buf.initialize_unfilled()))?;
        buf.advance(read.unwrap_or(0));
        Poll::Ready(Ok(()))
    }
}
