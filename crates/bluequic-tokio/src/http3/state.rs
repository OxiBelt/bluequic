//! The HTTP/3 state next to that of the QUIC connection, behind the same lock.

use std::collections::{HashMap, VecDeque};
use std::task::{Context, Waker};

use bluequic_core::{ConnectionError as Lost, Dir, Side, StreamEvent, StreamId, VarInt};
use bluequic_http3::{Config, Connection as Machine, Error, ErrorCode, Event, Transport};
use tokio::sync::Notify;

use super::client::PushEvent;
use super::error::{ConnectionError, StartError};
use super::message::{MessageReceiver, StreamHandle};
use super::observed::Observed;
use crate::Connection;
use crate::connection::{Shared, State, dir_index};

/// HTTP/3 on one connection.
#[derive(Debug)]
pub(crate) struct Http3 {
    pub(super) machine: Machine,
    /// Set before the QUIC connection is closed because of it.
    error: Option<Error>,
    /// Streams that a handle or the peer still needs.
    streams: HashMap<StreamId, Stream>,
    /// Requests that wait for [`Server::accept`](super::Server::accept).
    /// Each holds up one stream of the client's limit.
    pub(super) incoming: VecDeque<StreamId>,
    /// What a client has not heard about pushes yet. Bounded by the push IDs
    /// that it permitted.
    pub(super) pushes: VecDeque<Pushed>,
    /// The peer sent GOAWAY.
    pub(super) peer_going_away: bool,
    /// This side shuts down and starts nothing new.
    pub(super) shutting_down: bool,
    /// Nobody is there to accept requests any more.
    pub(super) refusing: bool,
}

/// [`PushEvent`] without the handle, which can be made only outside the lock.
#[derive(Clone, Copy, Debug)]
pub(super) enum Pushed {
    Started(bluequic_http3::PushId, StreamId),
    Cancelled(bluequic_http3::PushId),
}

impl Pushed {
    pub(super) fn into_event(self, connection: &Connection, early: bool) -> PushEvent {
        match self {
            Self::Started(push_id, id) => {
                let stream = StreamHandle::new(connection.clone(), id, early);
                let receiver = MessageReceiver::new(stream);
                PushEvent::Started { push_id, receiver }
            }
            Self::Cancelled(push_id) => PushEvent::Cancelled { push_id },
        }
    }
}

/// A request or push stream.
#[derive(Debug, Default)]
pub(super) struct Stream {
    /// The task waiting to receive.
    pub(super) reader: Option<Waker>,
    /// The task waiting to send.
    pub(super) writer: Option<Waker>,
    /// The task waiting for the outcome.
    pub(super) watcher: Option<Waker>,
    /// How sending ended for the peer: it received everything, or stopped the
    /// stream with a code.
    pub(super) outcome: Option<Result<(), ErrorCode>>,
    /// This side reset the stream.
    pub(super) is_reset: bool,
    /// The application has the sender, or can still get it.
    pub(super) has_sender: bool,
    /// The application has the receiver, or can still get it.
    pub(super) has_receiver: bool,
    /// The message to the peer did not end yet.
    pub(super) sending: bool,
    /// The message to the peer ended, but the peer has not everything yet.
    pub(super) delivering: bool,
    /// The message from the peer did not end yet.
    pub(super) receiving: bool,
}

impl Stream {
    /// Whether a message is on its way.
    fn is_active(&self) -> bool {
        self.sending || self.delivering || self.receiving
    }

    /// Whether neither a handle nor the peer needs it any more.
    fn is_done(&self) -> bool {
        !self.has_sender && !self.has_receiver && !self.is_active()
    }

    /// Nothing more is sent.
    fn end_sending(&mut self) {
        self.sending = false;
        self.delivering = false;
        wake(&mut self.writer);
        wake(&mut self.watcher);
    }
}

/// Stores the waker of the current task, without a clone if it is there.
pub(super) fn register(slot: &mut Option<Waker>, cx: &Context<'_>) {
    match slot {
        Some(waker) => waker.clone_from(cx.waker()),
        None => *slot = Some(cx.waker().clone()),
    }
}

fn wake(slot: &mut Option<Waker>) {
    if let Some(waker) = slot.take() {
        waker.wake();
    }
}

impl Http3 {
    fn new(side: Side, config: Config) -> Self {
        Self {
            machine: Machine::new(side, config),
            error: None,
            streams: HashMap::new(),
            incoming: VecDeque::new(),
            pushes: VecDeque::new(),
            peer_going_away: false,
            shutting_down: false,
            refusing: false,
        }
    }

    /// Notes a stream that handles will be made for.
    pub(super) fn add_stream(&mut self, id: StreamId, sending: bool, receiving: bool) {
        let stream = self.streams.entry(id).or_default();
        (stream.has_sender, stream.sending) = (sending, sending);
        (stream.has_receiver, stream.receiving) = (receiving, receiving);
    }

    pub(super) fn stream(&mut self, id: StreamId) -> Option<&mut Stream> {
        self.streams.get_mut(&id)
    }

    /// Whether nothing is being sent or received.
    pub(super) fn is_idle(&self) -> bool {
        !self.streams.values().any(Stream::is_active)
    }

    pub(crate) fn wake_streams(&mut self) {
        for stream in self.streams.values_mut() {
            wake(&mut stream.reader);
            wake(&mut stream.writer);
            wake(&mut stream.watcher);
        }
    }
}

impl State {
    /// The code to close with when nobody uses the connection any more.
    pub(crate) fn idle_code(&self) -> VarInt {
        match self.http3 {
            Some(_) => ErrorCode::NO_ERROR.into(),
            None => VarInt::from_u32(0),
        }
    }

    /// Why nothing works any more for handles that were made before the server
    /// decided on 0-RTT (`early`) or later.
    pub(super) fn http3_error(&self, early: bool) -> Option<ConnectionError> {
        if early && self.zero_rtt_rejected {
            return Some(ConnectionError::ZeroRttRejected);
        }
        let error = self.error.as_ref()?;
        let failure = self.http3.as_ref().and_then(|http3| http3.error);
        Some(match failure {
            Some(error) => ConnectionError::Http3(error),
            None => ConnectionError::Quic(error.clone()),
        })
    }
}

impl Shared {
    /// Starts HTTP/3. Returns whether a refusal of 0-RTT would discard it.
    pub(super) fn start_http3(&self, side: Side, config: Config) -> Result<bool, StartError> {
        let state = &mut *self.lock();
        if state.transport.side() != side {
            return Err(StartError::WrongSide);
        }
        if state.http3.is_some() {
            return Err(StartError::AlreadyStarted);
        }
        state.http3 = Some(Box::new(Http3::new(side, config)));
        // The connection noted for the application which of the streams that
        // nobody accepted were stopped. They belong to HTTP/3 now.
        let mut stopped = Vec::new();
        for id in state.senders.keys().copied().collect::<Vec<_>>() {
            if state.is_unaccepted(id)
                && let Some(Some(Some(error_code))) = state.senders.remove(&id).map(|s| s.outcome)
            {
                stopped.push(StreamEvent::Stopped { id, error_code });
            }
        }
        self.with_http3(state, |machine, quic| machine.start(quic));
        for event in stopped {
            self.on_http3_event(state, event);
        }
        Ok(side.is_client() && !state.connected && !state.zero_rtt_rejected)
    }

    /// Calls the state machine, and acts on what follows from it.
    pub(super) fn with_http3<T>(
        &self,
        state: &mut State,
        call: impl FnOnce(&mut Machine, &mut dyn Transport) -> T,
    ) -> Option<T> {
        let http3 = state.http3.as_mut()?;
        let mut quic = Observed::new(&mut state.transport);
        let result = call(&mut http3.machine, &mut quic);
        let resets = quic.into_resets();
        self.on_resets(state, resets);
        self.process_http3(state);
        // There may be something to send, also after a read.
        state.wake_driver();
        Some(result)
    }

    /// Forgets HTTP/3 with the streams that a refusal of 0-RTT discarded.
    pub(crate) fn discard_http3(&self, state: &mut State) {
        // Its waiting tasks were woken with those of all streams.
        if state.http3.take().is_some() {
            self.http3_changed.notify_waiters();
            self.opened[dir_index(Dir::Uni)].notify_waiters();
        }
    }

    /// Passes on what happened to a stream. Returns whether it concerns
    /// HTTP/3 alone.
    ///
    /// Called by the connection's task, which sends afterwards.
    pub(crate) fn on_http3_event(&self, state: &mut State, event: StreamEvent) -> bool {
        // The application can have streams that HTTP/3 does not know.
        let is_other = match event {
            StreamEvent::Readable { id }
            | StreamEvent::Writable { id }
            | StreamEvent::Finished { id }
            | StreamEvent::Stopped { id, .. } => {
                state.senders.contains_key(&id) || state.readers.contains_key(&id)
            }
            _ => false,
        };
        let Some(http3) = state.http3.as_mut().filter(|_| !is_other) else {
            return false;
        };
        let mut quic = Observed::new(&mut state.transport);
        http3.machine.handle_event(&mut quic, event);
        let resets = quic.into_resets();
        self.on_resets(state, resets);
        // The state machine may have forgotten the stream by now, while the
        // application waits for the outcome.
        let outcome = match event {
            StreamEvent::Finished { id } => Some((id, Ok(()))),
            StreamEvent::Stopped { id, error_code } => Some((id, Err(error_code.into()))),
            _ => None,
        };
        if let Some((id, outcome)) = outcome {
            self.update_stream(state, id, |stream| {
                stream.outcome.get_or_insert(outcome);
                stream.end_sending();
            });
        }
        self.process_http3(state);
        !matches!(event, StreamEvent::Available { .. })
    }

    /// Acts on what the state machine reports.
    fn process_http3(&self, state: &mut State) {
        while let Some(event) = state.http3.as_mut().and_then(|http3| http3.machine.poll()) {
            self.on_event_of_http3(state, event);
        }
    }

    fn on_event_of_http3(&self, state: &mut State, event: Event) {
        let Some(http3) = &mut state.http3 else {
            return;
        };
        match event {
            Event::Incoming { id } if http3.refusing => {
                let code = ErrorCode::REQUEST_REJECTED;
                http3.machine.reset(&mut state.transport, id, code);
                http3.machine.stop(&mut state.transport, id, code);
            }
            Event::Incoming { id } => {
                http3.add_stream(id, true, true);
                http3.incoming.push_back(id);
                self.opened[dir_index(Dir::Bidi)].notify_waiters();
            }
            Event::Readable { id } => {
                if let Some(stream) = http3.stream(id) {
                    wake(&mut stream.reader);
                }
            }
            Event::Writable { id } => {
                if let Some(stream) = http3.stream(id) {
                    wake(&mut stream.writer);
                }
            }
            // A GOAWAY can stop a request without a word of the transport.
            Event::Stopped { id, code } => self.update_stream(state, id, |stream| {
                stream.outcome.get_or_insert(Err(code));
                stream.end_sending();
            }),
            Event::Available => self.available[dir_index(Dir::Bidi)].notify_waiters(),
            Event::GoAway { .. } => {
                http3.peer_going_away = true;
                self.available[dir_index(Dir::Bidi)].notify_waiters();
                self.http3_changed.notify_waiters();
            }
            Event::Settings => self.http3_changed.notify_waiters(),
            Event::Pushed { id, .. } if http3.shutting_down => {
                let code = ErrorCode::REQUEST_CANCELLED;
                http3.machine.stop(&mut state.transport, id, code);
            }
            Event::Pushed { push_id, id } => {
                http3.add_stream(id, false, true);
                http3.pushes.push_back(Pushed::Started(push_id, id));
                self.opened[dir_index(Dir::Uni)].notify_waiters();
            }
            Event::PushCancelled { push_id } if state.transport.side().is_client() => {
                http3.pushes.push_back(Pushed::Cancelled(push_id));
                self.opened[dir_index(Dir::Uni)].notify_waiters();
            }
            Event::Failed(error) => self.fail_http3(state, error),
            // That a stream finished is known from the transport. A server
            // learns of the others when it uses what they concern.
            _ => {}
        }
    }

    fn fail_http3(&self, state: &mut State, error: Error) {
        if let Some(http3) = state.http3.as_mut().filter(|_| state.error.is_none()) {
            http3.error = Some(error);
            self.close_locked(state, error.code.into(), error.reason.as_bytes());
        }
    }

    /// Notes the streams that were reset, by whom ever.
    fn on_resets(&self, state: &mut State, resets: Vec<StreamId>) {
        for id in resets {
            self.update_stream(state, id, |stream| {
                stream.is_reset = true;
                stream.end_sending();
            });
        }
    }

    /// Changes what is known of a stream, and forgets it if nobody needs it
    /// any more.
    pub(super) fn update_stream(
        &self,
        state: &mut State,
        id: StreamId,
        change: impl FnOnce(&mut Stream),
    ) {
        let Some(http3) = &mut state.http3 else {
            return;
        };
        let Some(stream) = http3.streams.get_mut(&id) else {
            return;
        };
        change(stream);
        if stream.is_done() {
            http3.streams.remove(&id);
        }
        if http3.shutting_down && http3.is_idle() {
            self.http3_changed.notify_waiters();
        }
    }
}

/// A handle to the connection for [`Client`](super::Client) and
/// [`Server`](super::Server).
#[derive(Clone, Debug)]
pub(super) struct Session {
    pub(super) connection: Connection,
    /// Started before the server decided on 0-RTT.
    pub(super) early: bool,
}

impl Session {
    pub(super) fn start(
        connection: Connection,
        side: Side,
        config: Config,
    ) -> Result<Self, StartError> {
        let early = connection.0.0.start_http3(side, config)?;
        Ok(Self { connection, early })
    }

    pub(super) fn shared(&self) -> &Shared {
        &self.connection.0.0
    }

    /// Runs `call` unless the connection ended.
    pub(super) fn with<T>(
        &self,
        call: impl FnOnce(&mut Machine, &mut dyn Transport) -> T,
    ) -> Option<T> {
        let state = &mut *self.shared().lock();
        if state.http3_error(self.early).is_some() {
            return None;
        }
        self.shared().with_http3(state, call)
    }

    /// Tries `attempt` until it succeeds, once after each notification. When
    /// the connection ended, it has a last chance.
    pub(super) async fn wait<T>(
        &self,
        notify: &Notify,
        mut attempt: impl FnMut(&Shared, &mut State) -> Option<T>,
    ) -> Result<T, ConnectionError> {
        let shared = self.shared();
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            // Before the attempt, so that no notification is missed.
            notified.as_mut().enable();
            {
                let state = &mut *shared.lock();
                // Another client may run on the connection by now.
                let error = state.http3_error(self.early);
                if error != Some(ConnectionError::ZeroRttRejected)
                    && let Some(value) = attempt(shared, state)
                {
                    return Ok(value);
                }
                // The attempt itself may have failed the connection.
                if let Some(error) = state.http3_error(self.early) {
                    return Err(error);
                }
            }
            notified.await;
        }
    }

    pub(super) async fn peer_settings(&self) -> Result<bluequic_http3::Settings, ConnectionError> {
        self.wait(&self.shared().http3_changed, |_, state| {
            let http3 = state.http3.as_ref()?;
            http3.machine.peer_settings().cloned()
        })
        .await
    }

    /// Waits until the peer announced that it shuts down.
    pub(super) async fn going_away(&self) -> Result<(), ConnectionError> {
        self.wait(&self.shared().http3_changed, |_, state| {
            state.http3.as_ref()?.peer_going_away.then_some(())
        })
        .await
    }

    /// Waits until nothing is being sent or received, and closes the
    /// connection.
    pub(super) async fn close_when_idle(&self) {
        let idle = self.wait(&self.shared().http3_changed, |_, state| {
            state.http3.as_ref()?.is_idle().then_some(())
        });
        if idle.await.is_ok() {
            self.connection.close(ErrorCode::NO_ERROR.into(), b"");
        }
    }

    pub(super) async fn closed(&self) -> ConnectionError {
        let ended = self.wait(&self.shared().http3_changed, |_, _| {
            None::<std::convert::Infallible>
        });
        match ended.await {
            Err(error) => error,
            Ok(never) => match never {},
        }
    }
}

/// Whether this side closed the connection, which ends waiting at once.
pub(super) fn is_closed_locally(state: &State) -> bool {
    state.error == Some(Lost::ClosedLocally.into())
}
