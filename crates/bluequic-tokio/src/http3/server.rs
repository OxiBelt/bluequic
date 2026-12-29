//! The server.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::task::ready;

use bluequic_core::{Dir, Side, StreamId};
use bluequic_http3::{
    Config, ErrorCode, PushId, Received, Request, Response, SendError as MachineSendError, Settings,
};

use super::error::{ConnectionError, ReceiveError, SendError, StartError};
use super::message::{MessageReceiver, MessageSender, StreamHandle};
use super::state::{Session, is_closed_locally};
use crate::Connection;
use crate::connection::dir_index;

/// An HTTP/3 server on a connection.
///
/// Dropping it refuses the requests that were not accepted and all later ones,
/// while the exchanges that run go on. The QUIC connection closes with
/// H3_NO_ERROR when the last message is dropped too, and what was not delivered
/// by then is lost. [`shutdown`](Self::shutdown) waits for it, and so does
/// [`MessageSender::delivered`].
#[derive(Debug)]
pub struct Server(Session);

impl Server {
    /// Starts HTTP/3 on a connection as its server.
    ///
    /// The connection may be from
    /// [`Connecting::into_early`](crate::Connecting::into_early). Requests can
    /// be replays by an attacker until
    /// [`Connection::is_connected`]; a server may answer those that are not
    /// safe to repeat with status 425 (RFC 8470).
    pub fn new(connection: Connection, config: Config) -> Result<Self, StartError> {
        Session::start(connection, Side::Server, config).map(Self)
    }

    /// Waits for the client to start a request.
    ///
    /// The request itself may still be on its way, so receive it in a task of
    /// its own: a client that is slow with one must not hold up the others.
    ///
    /// Cancel safe.
    pub async fn accept(&self) -> Result<IncomingRequest, ConnectionError> {
        let session = &self.0;
        let opened = &session.shared().opened[dir_index(Dir::Bidi)];
        let id = session.wait(opened, |_, state| {
            if is_closed_locally(state) {
                return None;
            }
            state.http3.as_mut()?.incoming.pop_front()
        });
        let id = id.await?;
        Ok(IncomingRequest::new(session.connection.clone(), id))
    }

    /// Waits for the client's settings.
    pub async fn peer_settings(&self) -> Result<Settings, ConnectionError> {
        self.0.peer_settings().await
    }

    /// Ends the connection in an orderly way (RFC 9114 §5.2).
    ///
    /// Tells the client to send no new requests, and takes those that are on
    /// their way for two round trips. Then waits for every message to end or be
    /// dropped, and closes. The application must go on with
    /// [`accept`](Self::accept) meanwhile, until that fails.
    ///
    /// If this is cancelled, the client was asked to send no new requests, but
    /// those that it sends are still accepted. Call it again to go on.
    pub async fn shutdown(&self) {
        let session = &self.0;
        if session
            .with(|machine, quic| machine.announce_shutdown(quic))
            .is_none()
        {
            return;
        }
        // The announcement and the last requests before it cross.
        tokio::time::sleep(session.connection.rtt() * 2).await;
        {
            let shared = session.shared();
            let state = &mut *shared.lock();
            if state.http3_error(session.early).is_some() {
                return;
            }
            let _ = shared.with_http3(state, |machine, quic| machine.shutdown(quic));
            if let Some(http3) = &mut state.http3 {
                http3.shutting_down = true;
            }
        }
        session.close_when_idle().await;
    }

    /// Waits until the connection ended, and says why.
    pub async fn closed(&self) -> ConnectionError {
        self.0.closed().await
    }

    /// The QUIC connection, for example to read what TLS negotiated.
    pub fn connection(&self) -> &Connection {
        &self.0.connection
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let session = &self.0;
        let refused = {
            let shared = session.shared();
            let state = &mut *shared.lock();
            let is_over = state.error.is_some();
            let refused = state.http3.as_mut().map_or_else(VecDeque::new, |http3| {
                http3.refusing = true;
                std::mem::take(&mut http3.incoming)
            });
            if !is_over {
                let _ = shared.with_http3(state, |machine, quic| machine.shutdown(quic));
            }
            refused
        };
        // Outside the lock, which dropping a request takes.
        for id in refused {
            drop(IncomingRequest::new(session.connection.clone(), id));
        }
    }
}

/// A request that a client started to send.
///
/// Dropping it refuses the request. The client can then send it again on
/// another connection, because no part of it was processed.
#[derive(Debug)]
#[must_use = "dropping it refuses the request"]
pub struct IncomingRequest {
    /// Gone when the application has them.
    halves: Option<(MessageSender, MessageReceiver)>,
    id: StreamId,
}

impl IncomingRequest {
    fn new(connection: Connection, id: StreamId) -> Self {
        Self {
            halves: Some(StreamHandle::new(connection, id, false).into_halves()),
            id,
        }
    }

    /// The stream of the exchange.
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Receives the header section of the request.
    ///
    /// The sender is for the response, the receiver for the content of the
    /// request. On an error there is nothing left to do: a client whose header
    /// section is too large gets a response with status 431.
    ///
    /// If this is cancelled, the request is refused.
    pub async fn receive(
        mut self,
    ) -> Result<(Request, MessageSender, MessageReceiver), ReceiveError> {
        let received = poll_fn(|cx| {
            let Some((_, receiver)) = &mut self.halves else {
                return std::task::Poll::Ready(Err(ReceiveError::Closed));
            };
            let received = ready!(receiver.poll_recv(cx, &mut []));
            std::task::Poll::Ready(received)
        });
        let error = match received.await {
            Ok(Received::Request(request)) => {
                if let Some((sender, receiver)) = self.halves.take() {
                    return Ok((request, sender, receiver));
                }
                ReceiveError::Closed
            }
            // A message starts with its header section.
            Ok(_) => ReceiveError::Closed,
            Err(error) => error,
        };
        let code = match &error {
            ReceiveError::Malformed(_) => ErrorCode::MESSAGE_ERROR,
            ReceiveError::Closed => ErrorCode::REQUEST_INCOMPLETE,
            _ => ErrorCode::REQUEST_REJECTED,
        };
        if let Some((mut sender, mut receiver)) = self.halves.take() {
            let is_answered =
                error == ReceiveError::TooLarge && sender.try_respond(&Response::new(431));
            if !is_answered {
                sender.reset(code);
            }
            receiver.stop(code);
        }
        Err(error)
    }
}

impl Drop for IncomingRequest {
    fn drop(&mut self) {
        if let Some((mut sender, mut receiver)) = self.halves.take() {
            // Neither does anything if that half ended.
            sender.reset(ErrorCode::REQUEST_REJECTED);
            receiver.stop(ErrorCode::REQUEST_REJECTED);
        }
    }
}

/// A push that was promised to the client
/// ([`MessageSender::promise_push`]).
///
/// Dropping it cancels the push.
#[derive(Debug)]
#[must_use = "dropping it cancels the push"]
pub struct Push {
    session: Session,
    push_id: PushId,
    responded: bool,
}

impl Push {
    pub(super) fn new(connection: Connection, push_id: PushId) -> Self {
        Self {
            session: Session {
                connection,
                early: false,
            },
            push_id,
            responded: false,
        }
    }

    /// The number of the push.
    pub fn id(&self) -> PushId {
        self.push_id
    }

    /// Sends the header section of the pushed response, waiting until the
    /// client permits one more stream.
    ///
    /// Fails with [`SendError::Closed`] if the client cancelled the push. If
    /// this is cancelled, so is the push.
    pub async fn respond(mut self, response: &Response) -> Result<MessageSender, SendError> {
        let session = self.session.clone();
        let available = &session.shared().available[dir_index(Dir::Bidi)];
        let sent = session.wait(available, |shared, state| {
            if state.error.is_some() {
                return None;
            }
            let sent = shared.with_http3(state, |machine, quic| {
                machine.send_push(quic, self.push_id, response)
            })?;
            match sent {
                Ok(id) => {
                    state.http3.as_mut()?.add_stream(id, true, false);
                    Some(Ok(id))
                }
                Err(MachineSendError::Blocked) => None,
                Err(_) if state.error.is_some() => None,
                Err(error) => Some(Err(SendError::from_machine(error))),
            }
        });
        let id = sent.await.map_err(SendError::ConnectionLost)??;
        self.responded = true;
        let stream = StreamHandle::new(session.connection.clone(), id, false);
        Ok(MessageSender::new(stream))
    }
}

impl Drop for Push {
    fn drop(&mut self) {
        if !self.responded {
            let push_id = self.push_id;
            let _ = self
                .session
                .with(|machine, quic| machine.cancel_push(quic, push_id));
        }
    }
}
