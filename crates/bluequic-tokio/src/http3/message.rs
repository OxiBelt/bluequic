//! The two directions of an exchange.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bluequic_core::StreamId;
use bluequic_http3::{
    Connection as Machine, ErrorCode, Fields, Priority, ReceiveError as MachineReceiveError,
    Received, Request, Response, SendError as MachineSendError, Transport,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::error::{ReceiveError, SendError};
use super::server::Push;
use super::state::{Stream, is_closed_locally, register};
use crate::Connection;
use crate::connection::{Shared, State};

impl SendError {
    pub(super) fn from_machine(error: MachineSendError) -> Self {
        match error {
            MachineSendError::Stopped(code) => Self::Stopped(code),
            MachineSendError::GoingAway => Self::GoingAway,
            MachineSendError::TooLarge => Self::TooLarge,
            MachineSendError::Invalid(error) => Self::Invalid(error),
            MachineSendError::OutOfOrder => Self::OutOfOrder,
            // Callers that can wait do not ask for `Blocked`.
            _ => Self::Closed,
        }
    }
}

impl ReceiveError {
    fn from_machine(error: MachineReceiveError) -> Self {
        match error {
            MachineReceiveError::Reset(code) => Self::Reset(code),
            MachineReceiveError::Rejected => Self::Rejected,
            MachineReceiveError::Malformed(error) => Self::Malformed(error),
            MachineReceiveError::TooLarge => Self::TooLarge,
            // The caller waits on `Blocked`.
            _ => Self::Closed,
        }
    }
}

/// One stream of a connection.
#[derive(Clone, Debug)]
pub(super) struct StreamHandle {
    connection: Connection,
    id: StreamId,
    /// Opened before the server decided on 0-RTT.
    early: bool,
}

impl StreamHandle {
    pub(super) fn new(connection: Connection, id: StreamId, early: bool) -> Self {
        Self {
            connection,
            id,
            early,
        }
    }

    pub(super) fn into_halves(self) -> (MessageSender, MessageReceiver) {
        (MessageSender::new(self.clone()), MessageReceiver::new(self))
    }

    fn shared(&self) -> &Shared {
        &self.connection.0.0
    }

    /// Whether the ID may belong to another stream by now.
    fn is_stale(&self, state: &State) -> bool {
        self.early && state.zero_rtt_rejected
    }

    /// The stream, unless the connection forgot it.
    fn stream<'a>(&self, state: &'a mut State) -> Option<&'a mut Stream> {
        if self.is_stale(state) {
            return None;
        }
        state.http3.as_mut()?.stream(self.id)
    }

    /// Updates the stream's entry.
    fn update(&self, state: &mut State, change: impl FnOnce(&mut Stream)) {
        if !self.is_stale(state) {
            self.shared().update_stream(state, self.id, change);
        }
    }

    fn set_priority(&self, priority: Priority) -> Result<(), SendError> {
        let state = &mut *self.shared().lock();
        if let Some(error) = state.http3_error(self.early) {
            return Err(SendError::ConnectionLost(error));
        }
        let id = self.id;
        self.shared()
            .with_http3(state, |machine, quic| {
                machine.set_priority(quic, id, priority)
            })
            .unwrap_or(Err(MachineSendError::Closed))
            .map_err(SendError::from_machine)
    }

    fn priority(&self) -> Option<Priority> {
        let state = &*self.shared().lock();
        if self.is_stale(state) {
            return None;
        }
        state.http3.as_ref()?.machine.priority(self.id)
    }
}

/// Sends a request, a response or a pushed response.
///
/// The header section of a request is sent already. The others start with
/// [`send_response`](Self::send_response). Content and trailers follow, and
/// [`finish`](Self::finish) ends the message. Dropping the sender before that
/// resets the message with H3_REQUEST_CANCELLED, so that one that was cancelled
/// halfway does not pass for complete. After `finish`, everything is still
/// delivered when the sender is dropped, as long as the connection lives. The
/// last handle to the connection closes it at once, so before dropping that,
/// wait for [`delivered`](Self::delivered) or shut down.
#[derive(Debug)]
pub struct MessageSender {
    stream: StreamHandle,
    /// Finished or reset by this side.
    is_closed: bool,
}

impl MessageSender {
    pub(super) fn new(stream: StreamHandle) -> Self {
        Self {
            stream,
            is_closed: false,
        }
    }

    /// The stream of the exchange or push.
    pub fn id(&self) -> StreamId {
        self.stream.id
    }

    /// Why nothing more can be sent, other than by this side's choice.
    fn failure(&self, state: &mut State) -> Option<SendError> {
        if let Some(stream) = self.stream.stream(state)
            && let Some(Err(code)) = stream.outcome
        {
            return Some(SendError::Stopped(code));
        }
        let error = state.http3_error(self.stream.early)?;
        Some(SendError::ConnectionLost(error))
    }

    /// Runs `call`, or has the task woken when it may no longer block.
    fn poll_send<T>(
        &self,
        cx: &mut Context<'_>,
        call: impl FnOnce(&mut Machine, &mut dyn Transport, StreamId) -> Result<T, MachineSendError>,
    ) -> Poll<Result<T, SendError>> {
        let shared = self.stream.shared();
        let state = &mut *shared.lock();
        if let Some(error) = self.failure(state) {
            return Poll::Ready(Err(error));
        }
        if self.is_closed {
            return Poll::Ready(Err(SendError::Closed));
        }
        // Before the call, whose events may include the one to wait for.
        if let Some(stream) = self.stream.stream(state) {
            register(&mut stream.writer, cx);
        }
        let id = self.stream.id;
        let sent = shared.with_http3(state, |machine, quic| call(machine, quic, id));
        let error = match sent.unwrap_or(Err(MachineSendError::Closed)) {
            Ok(value) => return Poll::Ready(Ok(value)),
            Err(error) => error,
        };
        if let Some(error) = self.failure(state) {
            return Poll::Ready(Err(error));
        }
        match error {
            MachineSendError::Blocked => Poll::Pending,
            error => Poll::Ready(Err(SendError::from_machine(error))),
        }
    }

    /// Sends the header section of a response, on a server.
    ///
    /// Any number of interim responses
    /// ([`Response::is_interim`]) can precede the final one. If the
    /// response is refused ([`SendError::TooLarge`],
    /// [`SendError::Invalid`]), nothing was sent, and another can take its
    /// place.
    ///
    /// Cancel safe: a response is sent completely or not at all.
    pub async fn send_response(&mut self, response: &Response) -> Result<(), SendError> {
        poll_fn(|cx| {
            self.poll_send(cx, |machine, quic, id| {
                machine.send_response(quic, id, response)
            })
        })
        .await
    }

    /// Sends content, waiting until the transport took all of it.
    ///
    /// Not cancel safe: a part may have been sent. The implementation of
    /// [`AsyncWrite`] sends in parts.
    pub async fn send_data(&mut self, mut data: &[u8]) -> Result<(), SendError> {
        while !data.is_empty() {
            let sent = poll_fn(|cx| self.poll_send_data(cx, data)).await?;
            data = data.get(sent..).unwrap_or_default();
        }
        Ok(())
    }

    fn poll_send_data(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize, SendError>> {
        self.poll_send(cx, |machine, quic, id| machine.send_data(quic, id, data))
    }

    /// Sends the trailer section, after all content.
    ///
    /// Cancel safe.
    pub async fn send_trailers(&mut self, trailers: &Fields) -> Result<(), SendError> {
        poll_fn(|cx| {
            self.poll_send(cx, |machine, quic, id| {
                machine.send_trailers(quic, id, trailers)
            })
        })
        .await
    }

    /// Ends the message.
    ///
    /// Does not wait for the peer to receive it; see
    /// [`delivered`](Self::delivered). Cancel safe.
    pub async fn finish(&mut self) -> Result<(), SendError> {
        poll_fn(|cx| self.poll_finish(cx)).await
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), SendError>> {
        ready!(self.poll_send(cx, |machine, quic, id| machine.finish(quic, id)))?;
        self.is_closed = true;
        let state = &mut *self.stream.shared().lock();
        // The connection's task may have learned the outcome meanwhile.
        self.stream.update(state, |stream| {
            stream.delivering = stream.sending;
            stream.sending = false;
        });
        Poll::Ready(Ok(()))
    }

    /// Waits until the peer's transport has the whole message, after
    /// [`finish`](Self::finish).
    ///
    /// Fails if the peer stops the message instead, so before `finish` it waits
    /// for that alone.
    pub async fn delivered(&mut self) -> Result<(), SendError> {
        poll_fn(|cx| {
            let state = &mut *self.stream.shared().lock();
            if let Some(stream) = self.stream.stream(state) {
                match stream.outcome {
                    Some(Ok(())) => return Poll::Ready(Ok(())),
                    Some(Err(code)) => return Poll::Ready(Err(SendError::Stopped(code))),
                    None if stream.is_reset => return Poll::Ready(Err(SendError::Closed)),
                    None => register(&mut stream.watcher, cx),
                }
            }
            if let Some(error) = self.failure(state) {
                return Poll::Ready(Err(error));
            }
            Poll::Pending
        })
        .await
    }

    /// Abandons the message with a code. What the peer has not received yet is
    /// not sent again, even after [`finish`](Self::finish).
    pub fn reset(&mut self, code: ErrorCode) {
        self.is_closed = true;
        let shared = self.stream.shared();
        let state = &mut *shared.lock();
        if self.failure(state).is_none() {
            let id = self.stream.id;
            let _ = shared.with_http3(state, |machine, quic| {
                machine.reset(quic, id, code);
                // The state machine does not know a stream any more that is
                // only being delivered. This fails if it was reset above.
                let _ = quic.reset(id, code.into());
            });
        }
    }

    /// Sends a response without content if nothing holds it up. Returns
    /// whether it was sent.
    pub(super) fn try_respond(&mut self, response: &Response) -> bool {
        let shared = self.stream.shared();
        let state = &mut *shared.lock();
        if self.failure(state).is_some() {
            return false;
        }
        let id = self.stream.id;
        let sent = shared.with_http3(state, |machine, quic| {
            machine.send_response(quic, id, response)?;
            machine.finish(quic, id)
        });
        if sent != Some(Ok(())) {
            return false;
        }
        self.is_closed = true;
        self.stream.update(state, |stream| {
            stream.delivering = stream.sending;
            stream.sending = false;
        });
        true
    }

    /// Sets the priority of the response in this exchange.
    ///
    /// A client tells the server (RFC 9218 §7). A server overrides what the
    /// client asked for, until the client changes it again.
    pub fn set_priority(&self, priority: Priority) -> Result<(), SendError> {
        self.stream.set_priority(priority)
    }

    /// The priority of the response in this exchange, until the exchange ends.
    pub fn priority(&self) -> Option<Priority> {
        self.stream.priority()
    }

    /// Promises the client the response to a request that it did not send
    /// (RFC 9114 §4.6), on a server.
    ///
    /// Returns `None` if the client permits no push now, which is the default
    /// of clients, or if the stream takes nothing now. The request must be safe
    /// and cacheable, without content, and for an authority that this server
    /// can answer for. Promise before sending the content that refers to it,
    /// so that the client does not request it itself.
    pub fn promise_push(&mut self, request: &Request) -> Result<Option<Push>, SendError> {
        let shared = self.stream.shared();
        let state = &mut *shared.lock();
        if let Some(error) = self.failure(state) {
            return Err(error);
        }
        let id = self.stream.id;
        let promised = shared.with_http3(state, |machine, quic| {
            machine.promise_push(quic, id, request)
        });
        match promised.unwrap_or(Err(MachineSendError::Closed)) {
            Ok(push_id) => Ok(Some(Push::new(self.stream.connection.clone(), push_id))),
            Err(MachineSendError::Blocked) => Ok(None),
            Err(error) => Err(SendError::from_machine(error)),
        }
    }
}

impl Drop for MessageSender {
    fn drop(&mut self) {
        if !self.is_closed {
            self.reset(ErrorCode::REQUEST_CANCELLED);
        }
        let state = &mut *self.stream.shared().lock();
        self.stream.update(state, |stream| {
            stream.has_sender = false;
            stream.sending = false;
            stream.writer = None;
            stream.watcher = None;
        });
    }
}

impl AsyncWrite for MessageSender {
    /// Sends content.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.poll_send_data(cx, data).map_err(Into::into)
    }

    /// Does nothing: content is sent without a flush.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// [Finishes](MessageSender::finish) the message.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_closed {
            return Poll::Ready(Ok(()));
        }
        self.poll_finish(cx).map_err(Into::into)
    }
}

/// Receives a request, a response or a pushed response.
///
/// The header section of a request was received already.
/// [`recv`](Self::recv) gives every part in order. The other methods wait for
/// one kind of part and skip what comes before it.
///
/// Dropping the receiver before the end of the message asks the peer to stop:
/// a server with H3_NO_ERROR, so that the client still takes the response, a
/// client with H3_REQUEST_CANCELLED.
#[derive(Debug)]
pub struct MessageReceiver {
    stream: StreamHandle,
    /// Everything was received, or nothing more can be.
    is_closed: bool,
    /// The end was received.
    is_complete: bool,
    trailers: Option<Fields>,
}

impl MessageReceiver {
    pub(super) fn new(stream: StreamHandle) -> Self {
        Self {
            stream,
            is_closed: false,
            is_complete: false,
            trailers: None,
        }
    }

    /// The stream of the exchange or push.
    pub fn id(&self) -> StreamId {
        self.stream.id
    }

    /// Receives the next part of the message, with content in `buf`. After the
    /// end this returns [`Received::End`] again.
    ///
    /// Cancel safe: what this did not return was not taken.
    pub async fn recv(&mut self, buf: &mut [u8]) -> Result<Received, ReceiveError> {
        poll_fn(|cx| self.poll_recv(cx, buf)).await
    }

    pub(super) fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<Received, ReceiveError>> {
        if self.is_complete {
            return Poll::Ready(Ok(Received::End));
        }
        if self.is_closed {
            return Poll::Ready(Err(ReceiveError::Closed));
        }
        let shared = self.stream.shared();
        let state = &mut *shared.lock();
        if self.stream.is_stale(state) || is_closed_locally(state) {
            // Nothing that arrived before counts any more.
            return Poll::Ready(Err(self.lost(state)));
        }
        // Before the call, whose events may include the one to wait for.
        if let Some(stream) = self.stream.stream(state) {
            register(&mut stream.reader, cx);
        }
        let id = self.stream.id;
        // What arrived before the connection was lost can still be received.
        let received = shared.with_http3(state, |machine, quic| machine.receive(quic, id, buf));
        match received.unwrap_or(Err(MachineReceiveError::Closed)) {
            Ok(received) => {
                self.is_complete = received == Received::End;
                if self.is_complete {
                    self.is_closed = true;
                    self.stream.update(state, |stream| stream.receiving = false);
                }
                Poll::Ready(Ok(received))
            }
            Err(MachineReceiveError::Blocked) if state.error.is_none() => Poll::Pending,
            Err(MachineReceiveError::Blocked | MachineReceiveError::Closed)
                if state.error.is_some() =>
            {
                Poll::Ready(Err(self.lost(state)))
            }
            Err(error) => {
                self.is_closed = true;
                self.stream.update(state, |stream| stream.receiving = false);
                Poll::Ready(Err(ReceiveError::from_machine(error)))
            }
        }
    }

    fn lost(&self, state: &State) -> ReceiveError {
        match state.http3_error(self.stream.early) {
            Some(error) => ReceiveError::ConnectionLost(error),
            None => ReceiveError::Closed,
        }
    }

    /// Receives the header section of a response, on a client.
    ///
    /// After an interim response ([`Response::is_interim`]) call it again for
    /// the next. Fails with [`ReceiveError::Closed`] if content or the end
    /// comes next. Skips the promises of pushes.
    ///
    /// Cancel safe.
    pub async fn recv_response(&mut self) -> Result<Response, ReceiveError> {
        loop {
            match self.recv(&mut []).await? {
                Received::Response(response) => return Ok(response),
                Received::PushPromise { .. } => {}
                Received::Trailers(trailers) => {
                    self.trailers = Some(trailers);
                    return Err(ReceiveError::Closed);
                }
                _ => return Err(ReceiveError::Closed),
            }
        }
    }

    /// Receives content into `buf`, and returns how many bytes, or `None` at
    /// the end of the message. After that, [`trailers`](Self::trailers) has the
    /// trailer section.
    ///
    /// Skips header sections and the promises of pushes that come before.
    /// Cancel safe.
    pub async fn recv_data(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ReceiveError> {
        poll_fn(|cx| self.poll_recv_data(cx, buf)).await
    }

    fn poll_recv_data(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<Option<usize>, ReceiveError>> {
        loop {
            match ready!(self.poll_recv(cx, buf))? {
                Received::Data(len) => return Poll::Ready(Ok(Some(len))),
                Received::End => return Poll::Ready(Ok(None)),
                Received::Trailers(trailers) => self.trailers = Some(trailers),
                _ => {}
            }
        }
    }

    /// Takes the trailer section, if the message had one and
    /// [`recv_data`](Self::recv_data) reached its end.
    pub fn trailers(&mut self) -> Option<Fields> {
        self.trailers.take()
    }

    /// Asks the peer to stop sending the message, with a code. What was not
    /// received is discarded.
    pub fn stop(&mut self, code: ErrorCode) {
        if self.is_closed {
            return;
        }
        self.is_closed = true;
        let shared = self.stream.shared();
        let state = &mut *shared.lock();
        if state.http3_error(self.stream.early).is_none() {
            let id = self.stream.id;
            let _ = shared.with_http3(state, |machine, quic| machine.stop(quic, id, code));
            self.stream.update(state, |stream| stream.receiving = false);
        }
    }

    /// Sets the priority of the response in this exchange. See
    /// [`MessageSender::set_priority`].
    pub fn set_priority(&self, priority: Priority) -> Result<(), SendError> {
        self.stream.set_priority(priority)
    }
}

impl Drop for MessageReceiver {
    fn drop(&mut self) {
        let is_client = self.stream.connection.side().is_client();
        self.stop(if is_client {
            ErrorCode::REQUEST_CANCELLED
        } else {
            ErrorCode::NO_ERROR
        });
        let state = &mut *self.stream.shared().lock();
        self.stream.update(state, |stream| {
            stream.has_receiver = false;
            stream.receiving = false;
            stream.reader = None;
        });
    }
}

impl AsyncRead for MessageReceiver {
    /// Receives content, as [`recv_data`](MessageReceiver::recv_data) does.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let received = ready!(self.poll_recv_data(cx, buf.initialize_unfilled()))?;
        buf.advance(received.unwrap_or(0));
        Poll::Ready(Ok(()))
    }
}
