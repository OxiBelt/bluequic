//! The client.

use bluequic_core::{Dir, Side};
use bluequic_http3::{Config, PushId, Request, SendError as MachineSendError, Settings};

use super::error::{ConnectionError, SendError, StartError};
use super::message::{MessageReceiver, MessageSender, StreamHandle};
use super::state::{Session, is_closed_locally};
use crate::Connection;
use crate::connection::dir_index;

/// An HTTP/3 client on a connection.
///
/// Clones are handles to the same client. The QUIC connection closes with
/// H3_NO_ERROR when the last handle and the last message are dropped, and what
/// was not delivered by then is lost. [`shutdown`](Self::shutdown) waits for it.
#[derive(Clone, Debug)]
pub struct Client(Session);

/// What becomes of a push that the server promised (RFC 9114 §4.6).
#[derive(Debug)]
#[non_exhaustive]
pub enum PushEvent {
    /// The server sends the response.
    Started {
        /// The push that the promise named. The promise can arrive later.
        push_id: PushId,
        /// Receives the response.
        receiver: MessageReceiver,
    },
    /// The server does not send the response.
    Cancelled {
        /// The push that the promise named. The promise can arrive later.
        push_id: PushId,
    },
}

impl Client {
    /// Starts HTTP/3 on a connection as its client.
    ///
    /// The connection may be from
    /// [`Connecting::into_early`](crate::Connecting::into_early), to send
    /// requests with 0-RTT. Then
    /// [`Config::remembered_settings`] must have the server's settings from
    /// the connection before. If the server refuses 0-RTT, everything fails
    /// with [`ConnectionError::ZeroRttRejected`], and a new client can start
    /// on the same connection.
    pub fn new(connection: Connection, config: Config) -> Result<Self, StartError> {
        Session::start(connection, Side::Client, config).map(Self)
    }

    /// Sends the header section of a request, waiting until the server permits
    /// one more request.
    ///
    /// The sender is for the content: [finish](MessageSender::finish) it if
    /// there is none. The receiver gets the response.
    ///
    /// Cancel safe: a request that this did not return was not sent.
    pub async fn send_request(
        &self,
        request: &Request,
    ) -> Result<(MessageSender, MessageReceiver), SendError> {
        let session = &self.0;
        let available = &session.shared().available[dir_index(Dir::Bidi)];
        let sent = session.wait(available, |shared, state| {
            if state.error.is_some() {
                return None;
            }
            if state.http3.as_ref()?.shutting_down {
                return Some(Err(SendError::GoingAway));
            }
            let sent =
                shared.with_http3(state, |machine, quic| machine.send_request(quic, request))?;
            match sent {
                Ok(id) => {
                    state.http3.as_mut()?.add_stream(id, true, true);
                    Some(Ok(id))
                }
                Err(MachineSendError::Blocked) => None,
                Err(_) if state.error.is_some() => None,
                Err(error) => Some(Err(SendError::from_machine(error))),
            }
        });
        let id = sent.await.map_err(SendError::ConnectionLost)??;
        Ok(StreamHandle::new(session.connection.clone(), id, session.early).into_halves())
    }

    /// Permits the server to push responses, with push IDs up to `max`. A
    /// lower value than before changes nothing.
    ///
    /// What the application does not take with [`next_push`](Self::next_push)
    /// stays in memory, up to two events for each push ID. So raise `max` only
    /// as the application keeps up. The same holds for `Config::max_push_id`.
    ///
    /// Receive them with [`next_push`](Self::next_push). The promises come with
    /// the responses to requests ([`MessageReceiver::recv`]).
    pub fn allow_pushes(&self, max: PushId) {
        let _ = self.0.with(|machine, quic| machine.allow_pushes(quic, max));
    }

    /// Waits for the next push that the server starts or cancels.
    ///
    /// Unlike the response to a request, the application has to check that the
    /// server may answer for the authority of the promised request.
    pub async fn next_push(&self) -> Result<PushEvent, ConnectionError> {
        let session = &self.0;
        let opened = &session.shared().opened[dir_index(Dir::Uni)];
        let pushed = session.wait(opened, |_, state| {
            if is_closed_locally(state) {
                return None;
            }
            state.http3.as_mut()?.pushes.pop_front()
        });
        let pushed = pushed.await?;
        Ok(pushed.into_event(&session.connection, session.early))
    }

    /// Tells the server that a promised push is not wanted. If its response is
    /// on the way, drop the receiver.
    pub fn cancel_push(&self, push_id: PushId) {
        let _ = self
            .0
            .with(|machine, quic| machine.cancel_push(quic, push_id));
    }

    /// Waits for the server's settings.
    ///
    /// To use 0-RTT later, keep them with the session ticket
    /// ([`Settings::encode`]).
    pub async fn peer_settings(&self) -> Result<Settings, ConnectionError> {
        self.0.peer_settings().await
    }

    /// Waits until the server announces that it shuts down. From then on
    /// [`send_request`](Self::send_request) fails, and requests need another
    /// connection.
    pub async fn going_away(&self) -> Result<(), ConnectionError> {
        self.0.going_away().await
    }

    /// Ends the connection in an orderly way: sends no new requests, waits for
    /// every message to end or be dropped, and closes.
    ///
    /// Pushes that nobody took with [`next_push`](Self::next_push) are refused.
    /// If this is cancelled, new requests are still refused.
    pub async fn shutdown(&self) {
        let session = &self.0;
        let refused = {
            let shared = session.shared();
            let state = &mut *shared.lock();
            if state.http3_error(session.early).is_some() {
                return;
            }
            let _ = shared.with_http3(state, |machine, quic| machine.shutdown(quic));
            shared.available[dir_index(Dir::Bidi)].notify_waiters();
            state.http3.as_mut().map(|http3| {
                http3.shutting_down = true;
                std::mem::take(&mut http3.pushes)
            })
        };
        // Outside the lock, which dropping a receiver takes.
        for pushed in refused.into_iter().flatten() {
            drop(pushed.into_event(&session.connection, session.early));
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
