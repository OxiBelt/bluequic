//! A connection: its handle and the state that handles share with its task.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bluequic_core::crypto::Session;
use bluequic_core::{
    Connection as Transport, ConnectionError as Lost, Dir, Event, PathEvent, PathId, PathStats,
    Side, StreamEvent, StreamId, VarInt, Version,
};
use tokio::sync::{Notify, broadcast};

use crate::clock::Clock;
use crate::endpoint::EndpointRef;
use crate::error::ConnectionError;
#[cfg(feature = "http3")]
use crate::http3::Http3;
use crate::stream::{RecvStream, SendStream};

#[cfg(feature = "ack-frequency")]
mod ack_frequency;
mod datagrams;
mod driver;
#[cfg(feature = "extended-key-update")]
mod extended;
mod output;
mod paths;
#[cfg(feature = "receive-timestamps")]
mod receive_timestamps;
mod trace;

#[cfg(feature = "ack-frequency")]
pub(crate) use driver::TIMER_GRANULARITY;
pub(crate) use driver::{Answer, ConnectionDriver, Inbox, Report, ReportKind};
pub use paths::{Path, PathEvents};
pub(crate) use trace::Output as TraceOutput;

/// How many tokens for later connections wait for the application. A server
/// can send any number; the newest are worth the most.
const MAX_TOKENS: usize = 8;

/// The state of one connection, shared by its task, its handles and its
/// streams.
pub(crate) struct Shared {
    state: Mutex<State>,
    clock: Clock,
    endpoint: EndpointRef,
    /// Handles and streams alive. The connection closes when the last goes.
    handles: AtomicUsize,
    /// The handshake completed or the connection ended.
    connected: Notify,
    /// Indexed by [`dir_index`]: this side may open a stream.
    pub(crate) available: [Notify; 2],
    /// Indexed by [`dir_index`]: the peer opened a stream.
    pub(crate) opened: [Notify; 2],
    /// Something happened to a path, or another one is possible.
    paths: Notify,
    /// A token for a later connection arrived.
    token: Notify,
    /// An Extended Key Update is complete.
    #[cfg(feature = "extended-key-update")]
    keys_updated: Notify,
    /// The transport did something, which may have brought receive
    /// timestamps.
    #[cfg(feature = "receive-timestamps")]
    timestamps: Notify,
    /// A datagram arrived.
    datagram_readable: Notify,
    /// The connection ended.
    ended: Notify,
    /// Something changed for HTTP/3 as a whole, not just for a stream.
    #[cfg(feature = "http3")]
    pub(crate) http3_changed: Notify,
}

/// What the lock protects. Nothing waits or does I/O while holding it.
pub(crate) struct State {
    pub(crate) transport: Transport,
    /// Wakes the connection's task, after a call that may give it something
    /// to send or change its timers.
    driver: Option<Waker>,
    pub(crate) connected: bool,
    pub(crate) zero_rtt_rejected: bool,
    pub(crate) error: Option<ConnectionError>,
    /// Tasks waiting to read, by stream.
    pub(crate) readers: HashMap<StreamId, Waker>,
    /// Streams with a [`SendStream`], and those that the peer stopped before
    /// they were accepted.
    pub(crate) senders: HashMap<StreamId, Sender>,
    /// Calls that wait to send a datagram.
    datagram_senders: datagrams::Senders,
    /// How many bidirectional streams of the peer were accepted.
    accepted_bidi: u64,
    /// Paths with a [`Path`].
    watched_paths: HashMap<PathId, paths::Watched>,
    /// For those who listen, until the connection ends.
    path_events: Option<broadcast::Sender<PathEvent>>,
    /// Tokens for later connections, the newest last.
    tokens: VecDeque<Vec<u8>>,
    /// HTTP/3, if it runs over this connection.
    #[cfg(feature = "http3")]
    pub(crate) http3: Option<Box<Http3>>,
}

/// The sending part of a stream that has a handle.
#[derive(Debug, Default)]
pub(crate) struct Sender {
    /// The task waiting to write.
    pub(crate) writer: Option<Waker>,
    /// The task waiting for the outcome.
    pub(crate) watcher: Option<Waker>,
    /// How sending ended for the peer: `None` inside if it received
    /// everything, or the code it stopped the stream with.
    pub(crate) outcome: Option<Option<VarInt>>,
}

impl Sender {
    fn wake(&mut self) {
        for waker in [&mut self.writer, &mut self.watcher] {
            if let Some(waker) = waker.take() {
                waker.wake();
            }
        }
    }
}

pub(crate) const fn dir_index(dir: Dir) -> usize {
    match dir {
        Dir::Bidi => 0,
        Dir::Uni => 1,
    }
}

impl State {
    /// Whether the peer opened the stream and it was not accepted yet.
    pub(crate) fn is_unaccepted(&self, id: StreamId) -> bool {
        id.initiator() != self.transport.side() && id.index() >= self.accepted_bidi
    }

    /// Has the connection's task look at the transport again.
    pub(crate) fn wake_driver(&mut self) {
        if let Some(waker) = self.driver.take() {
            waker.wake();
        }
    }

    fn wake_streams(&mut self) {
        for (_, reader) in self.readers.drain() {
            reader.wake();
        }
        for sender in self.senders.values_mut() {
            sender.wake();
        }
        #[cfg(feature = "http3")]
        if let Some(http3) = &mut self.http3 {
            http3.wake_streams();
        }
    }
}

impl Shared {
    fn new(transport: Transport, clock: Clock, endpoint: EndpointRef) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                transport,
                driver: None,
                connected: false,
                zero_rtt_rejected: false,
                error: None,
                readers: HashMap::new(),
                senders: HashMap::new(),
                datagram_senders: datagrams::Senders::default(),
                accepted_bidi: 0,
                watched_paths: HashMap::new(),
                path_events: None,
                tokens: VecDeque::new(),
                #[cfg(feature = "http3")]
                http3: None,
            }),
            clock,
            endpoint,
            handles: AtomicUsize::new(0),
            connected: Notify::new(),
            available: [const { Notify::const_new() }; 2],
            opened: [const { Notify::const_new() }; 2],
            paths: Notify::new(),
            token: Notify::new(),
            #[cfg(feature = "extended-key-update")]
            keys_updated: Notify::new(),
            #[cfg(feature = "receive-timestamps")]
            timestamps: Notify::new(),
            datagram_readable: Notify::new(),
            ended: Notify::new(),
            #[cfg(feature = "http3")]
            http3_changed: Notify::new(),
        })
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        // A panic inside the transport leaves state that a peer could not
        // reach otherwise, but nothing unsound; the timers still end it.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the end of the connection and wakes everyone who waits.
    pub(crate) fn end(&self, state: &mut State, error: ConnectionError) {
        if state.error.is_some() {
            return;
        }
        state.error = Some(error);
        state.wake_streams();
        state.datagram_senders.wake();
        state.path_events = None;
        let single = [
            &self.connected,
            &self.paths,
            &self.token,
            &self.datagram_readable,
            &self.ended,
        ];
        let by_dir = self.available.iter().chain(&self.opened);
        for notify in single.into_iter().chain(by_dir) {
            notify.notify_waiters();
        }
        #[cfg(feature = "extended-key-update")]
        self.keys_updated.notify_waiters();
        #[cfg(feature = "receive-timestamps")]
        self.timestamps.notify_waiters();
        #[cfg(feature = "http3")]
        self.http3_changed.notify_waiters();
    }

    pub(crate) fn close(&self, code: VarInt, reason: &[u8]) {
        self.close_locked(&mut self.lock(), code, reason);
    }

    pub(crate) fn close_locked(&self, state: &mut State, code: VarInt, reason: &[u8]) {
        if state.error.is_none() {
            state.transport.close(self.clock.now(), code, reason);
            self.end(state, Lost::ClosedLocally.into());
            state.wake_driver();
        }
    }

    /// Tries `attempt` until it succeeds, once after each notification. When
    /// the connection ended, it has a last chance.
    async fn wait<T>(
        &self,
        notify: &Notify,
        mut attempt: impl FnMut(&mut State) -> Option<T>,
    ) -> Result<T, ConnectionError> {
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            // Before the attempt, so that no notification is missed.
            notified.as_mut().enable();
            {
                let state = &mut *self.lock();
                if let Some(value) = attempt(state) {
                    return Ok(value);
                }
                if let Some(error) = &state.error {
                    return Err(error.clone());
                }
            }
            notified.await;
        }
    }

    /// Acts on what the transport reports. Whoever gave the transport
    /// something calls this before releasing the lock, so that no handle
    /// sees the transport ahead of the rest of the state.
    fn process_events(&self, state: &mut State) {
        while let Some(event) = state.transport.poll() {
            self.on_event(state, event);
        }
        // There is no event for them. Those who wait look for themselves.
        #[cfg(feature = "receive-timestamps")]
        self.timestamps.notify_waiters();
        // A server knows the limits of the peer before the handshake
        // completes, and no event says so.
        if !state.connected && state.transport.max_datagram_payload().is_some() {
            state.datagram_senders.wake();
        }
    }

    fn on_event(&self, state: &mut State, event: Event) {
        match event {
            Event::Connected => {
                state.connected = true;
                self.connected.notify_waiters();
                // The peer said by now whether it receives datagrams.
                state.datagram_senders.wake();
            }
            Event::ZeroRttRejected => {
                // The transport forgot the streams opened so far and will
                // use their IDs again.
                state.zero_rtt_rejected = true;
                state.wake_streams();
                state.senders.clear();
                #[cfg(feature = "http3")]
                self.discard_http3(state);
                for available in &self.available {
                    available.notify_waiters();
                }
            }
            Event::Stream(event) => {
                #[cfg(feature = "http3")]
                if self.on_http3_event(state, event) {
                    return;
                }
                self.on_stream_event(state, event);
            }
            Event::Path(event) => {
                state.on_path_event(event);
                self.paths.notify_waiters();
            }
            Event::NewToken(token) => {
                if state.tokens.len() == MAX_TOKENS {
                    state.tokens.pop_front();
                }
                state.tokens.push_back(token);
                self.token.notify_waiters();
            }
            #[cfg(feature = "extended-key-update")]
            Event::KeysUpdated { .. } => self.keys_updated.notify_waiters(),
            Event::DatagramsReadable => self.datagram_readable.notify_waiters(),
            Event::DatagramsWritable => state.datagram_senders.wake(),
            Event::Lost(error) => {
                let error = ConnectionError::new(error, state.transport.session());
                self.end(state, error);
            }
            _ => {}
        }
    }

    fn on_stream_event(&self, state: &mut State, event: StreamEvent) {
        match event {
            StreamEvent::Opened { dir } => self.opened[dir_index(dir)].notify_waiters(),
            StreamEvent::Available { dir } => self.available[dir_index(dir)].notify_waiters(),
            StreamEvent::Readable { id } => {
                if let Some(reader) = state.readers.remove(&id) {
                    reader.wake();
                }
            }
            StreamEvent::Writable { id } => {
                if let Some(writer) = state.senders.get_mut(&id).and_then(|s| s.writer.take()) {
                    writer.wake();
                }
            }
            StreamEvent::Finished { id } => Self::on_outcome(state, id, None),
            StreamEvent::Stopped { id, error_code } => {
                if state.is_unaccepted(id) {
                    state.senders.insert(id, Sender::default());
                }
                Self::on_outcome(state, id, Some(error_code));
            }
            _ => {}
        }
    }

    fn on_outcome(state: &mut State, id: StreamId, outcome: Option<VarInt>) {
        // The handle may be gone; then nobody asks.
        if let Some(sender) = state.senders.get_mut(&id) {
            sender.outcome.get_or_insert(outcome);
            sender.wake();
        }
    }
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Connection");
        if let Ok(state) = self.state.try_lock() {
            debug
                .field("version", &state.transport.version())
                .field("remote_address", &state.transport.remote_address())
                .field("connected", &state.connected)
                .field("error", &state.error);
        }
        debug.finish_non_exhaustive()
    }
}

/// A counted reference to a connection. The connection closes without an
/// error when the last one goes.
#[derive(Debug)]
pub(crate) struct Handle(pub(crate) Arc<Shared>);

impl Handle {
    fn new(shared: Arc<Shared>) -> Self {
        shared.handles.fetch_add(1, Ordering::Relaxed);
        Self(shared)
    }
}

impl Clone for Handle {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0.handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            let state = &mut *self.0.lock();
            #[cfg(feature = "http3")]
            let code = state.idle_code();
            #[cfg(not(feature = "http3"))]
            let code = VarInt::from_u32(0);
            self.0.close_locked(state, code, b"");
        }
    }
}

/// A QUIC connection.
///
/// Clones are handles to the same connection. It closes when it is told to
/// ([`close`](Self::close)) or when the last handle and the last of its
/// streams are dropped, which discards data not delivered yet. To have
/// everything delivered, finish the streams and wait until the peer closes
/// or confirms ([`SendStream::delivered`]).
#[derive(Clone, Debug)]
pub struct Connection(pub(crate) Handle);

impl Connection {
    /// Opens a stream in both directions, waiting until the peer permits
    /// one more.
    ///
    /// The peer learns about the stream from its first data.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let (id, early) = self.open(Dir::Bidi).await?;
        Ok(self.both_halves(id, early))
    }

    /// Opens a stream that only this side sends on, waiting until the peer
    /// permits one more.
    pub async fn open_uni(&self) -> Result<SendStream, ConnectionError> {
        let (id, early) = self.open(Dir::Uni).await?;
        Ok(SendStream::new(self.0.clone(), id, early))
    }

    /// Waits for the peer to open a stream in both directions.
    ///
    /// After the connection was lost, this returns the streams that arrived
    /// before, and then the error.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let id = self.accept(Dir::Bidi).await?;
        Ok(self.both_halves(id, false))
    }

    /// Waits for the peer to open a stream that only it sends on. Otherwise
    /// like [`accept_bi`](Self::accept_bi).
    pub async fn accept_uni(&self) -> Result<RecvStream, ConnectionError> {
        let id = self.accept(Dir::Uni).await?;
        Ok(RecvStream::new(self.0.clone(), id, false))
    }

    fn both_halves(&self, id: StreamId, early: bool) -> (SendStream, RecvStream) {
        (
            SendStream::new(self.0.clone(), id, early),
            RecvStream::new(self.0.clone(), id, early),
        )
    }

    /// The stream, and whether a refusal of 0-RTT would discard it.
    async fn open(&self, dir: Dir) -> Result<(StreamId, bool), ConnectionError> {
        self.0
            .0
            .wait(&self.0.0.available[dir_index(dir)], |state| {
                let id = state.transport.open(dir);
                // The peer may have to be told that its limit holds up a stream.
                state.wake_driver();
                let id = id?;
                state.senders.insert(id, Sender::default());
                let early = !state.connected
                    && !state.zero_rtt_rejected
                    && state.transport.side().is_client();
                Some((id, early))
            })
            .await
    }

    async fn accept(&self, dir: Dir) -> Result<StreamId, ConnectionError> {
        self.0
            .0
            .wait(&self.0.0.opened[dir_index(dir)], |state| {
                // As for reading, what arrived before the peer ended the
                // connection still counts.
                if state.error == Some(Lost::ClosedLocally.into()) {
                    return None;
                }
                let id = state.transport.accept(dir)?;
                if dir == Dir::Bidi {
                    state.accepted_bidi += 1;
                    state.senders.entry(id).or_default();
                }
                Some(id)
            })
            .await
    }

    /// Closes the connection at once.
    ///
    /// Everything that waits on it fails, and data not delivered yet is
    /// discarded. The peer sees `code`, which the application protocol
    /// defines, and as much of `reason` as fits into a packet. The
    /// endpoint keeps the connection for a short time to answer packets that
    /// are still on their way (RFC 9000 §10.2);
    /// [`Endpoint::wait_idle`](crate::Endpoint::wait_idle) waits for that.
    pub fn close(&self, code: VarInt, reason: &[u8]) {
        self.0.0.close(code, reason);
    }

    /// Waits until the connection ended, and says why.
    pub async fn closed(&self) -> ConnectionError {
        let ended = self
            .0
            .0
            .wait(&self.0.0.ended, |_| None::<std::convert::Infallible>);
        match ended.await {
            Err(error) => error,
            Ok(never) => match never {},
        }
    }

    /// Why the connection ended, if it did.
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.0.0.lock().error.clone()
    }

    /// Which end of the connection this is.
    pub fn side(&self) -> Side {
        self.0.0.lock().transport.side()
    }

    /// The version of QUIC in use. It is final once the handshake
    /// [completed](Self::is_connected): until then the endpoints may still agree
    /// on another one (RFC 9368).
    pub fn version(&self) -> Version {
        self.0.0.lock().transport.version()
    }

    /// The peer's address, which can change during the connection.
    pub fn remote_address(&self) -> SocketAddr {
        self.0.0.lock().transport.remote_address()
    }

    /// The local address the peer's packets arrive at, where the system
    /// reports it.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.0.0.lock().transport.local_ip()
    }

    /// Whether the handshake completed.
    ///
    /// Before that, a server does not know who the client is, and data a
    /// client sends can be replayed ([`Connecting::into_early`]).
    pub fn is_connected(&self) -> bool {
        self.0.0.lock().connected
    }

    /// Reads from the TLS session, for example the application protocol. With
    /// the `tls` feature, `with_tls` gives access to all of it.
    ///
    /// The connection stands still meanwhile, so `read` must not block or
    /// use this connection.
    pub fn with_session<T>(&self, read: impl FnOnce(&dyn Session) -> T) -> T {
        read(self.0.0.lock().transport.session())
    }

    /// Records events of the application or of its protocol in the
    /// connection's qlog trace. Without a trace, `record` is not called and the
    /// result is `None`.
    ///
    /// The connection stands still meanwhile, so `record` must not block or
    /// use this connection.
    #[cfg(feature = "qlog")]
    pub fn with_qlog<T>(
        &self,
        record: impl FnOnce(&mut bluequic_core::qlog::Trace) -> T,
    ) -> Option<T> {
        let shared = &*self.0.0;
        let state = &mut *shared.lock();
        let result = record(state.transport.qlog(shared.clock.now())?);
        state.wake_driver();
        Some(result)
    }

    /// Waits for a token of the server for a later connection to it.
    ///
    /// Put into [`ClientConfig::token`](bluequic_core::ClientConfig::token),
    /// it can save that connection a round trip, if that starts in the
    /// [`version`](Self::version) that this one has
    /// ([`ClientConfig::first_version`](bluequic_core::ClientConfig::first_version)).
    /// Use each token once, and not where an observer must not link the
    /// connections (RFC 9000 §8.1.3).
    /// The newest eight are kept. On a server, there are none.
    pub async fn new_token(&self) -> Result<Vec<u8>, ConnectionError> {
        self.0
            .0
            .wait(&self.0.0.token, |state| state.tokens.pop_back())
            .await
    }

    /// The smoothed round-trip time, or an assumed one before the first
    /// measurement.
    pub fn rtt(&self) -> Duration {
        self.0.0.lock().transport.rtt()
    }

    /// Whether the peer permits [`SendStream::reset_at`]. During the
    /// handshake it may not be known yet.
    pub fn supports_reset_at(&self) -> bool {
        self.0.0.lock().transport.supports_reset_at()
    }

    /// After how much silence the connection ends: the shorter
    /// [`max_idle_timeout`](bluequic_core::TransportConfig::max_idle_timeout)
    /// of both sides, or `None` if neither has one. The peer's counts once the
    /// handshake completes.
    pub fn idle_timeout(&self) -> Option<Duration> {
        self.0.0.lock().transport.idle_timeout()
    }

    /// Changes after how much silence this side sends something to keep the
    /// connection alive. `None` stops that.
    ///
    /// It starts with the
    /// [`keep_alive_interval`](bluequic_core::TransportConfig::keep_alive_interval)
    /// of the configuration. An application should keep a connection alive
    /// only while it expects something, for example the answer to a request
    /// (RFC 9308 §3.2).
    pub fn set_keep_alive_interval(&self, interval: Option<Duration>) {
        let state = &mut *self.0.0.lock();
        state.transport.set_keep_alive_interval(interval);
        state.wake_driver();
    }

    /// The largest UDP payload the connection currently sends. For the
    /// datagrams of the application, there is
    /// [`max_datagram_payload`](Self::max_datagram_payload).
    pub fn max_datagram_size(&self) -> u16 {
        self.0.0.lock().transport.max_datagram_size()
    }

    /// What the connection knows of its network path: round-trip times, the
    /// state of the congestion controller, losses and the use of ECN.
    /// If there are several paths, this is about the open one with the lowest ID.
    pub fn path_stats(&self) -> PathStats {
        self.0.0.lock().transport.path_stats()
    }

    /// Changes to new packet protection keys (RFC 9001 §6), and returns
    /// whether that is possible now. The connection does so by itself before
    /// the keys wear out.
    ///
    /// If both sides negotiated Extended Key Update (feature
    /// `extended-key-update`), this starts an exchange for new keys and
    /// returns whether it did. It does not while one goes on. `keys_updated`
    /// waits until it is complete.
    pub fn update_keys(&self) -> bool {
        let shared = &*self.0.0;
        let state = &mut *shared.lock();
        let updated = state.transport.update_keys(shared.clock.now());
        // An exchange can fail at once.
        shared.process_events(state);
        state.wake_driver();
        updated
    }
}

/// A connection whose handshake has not completed.
///
/// Resolves to the connection when it has. Dropping it closes the connection.
#[derive(Debug)]
#[must_use = "the connection closes when this is dropped"]
pub struct Connecting {
    connection: Option<Connection>,
    completed: Pin<Box<HandshakeCompleted>>,
}

impl Connecting {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        let connection = Connection(Handle::new(shared));
        Self {
            completed: Box::pin(HandshakeCompleted::new(&connection)),
            connection: Some(connection),
        }
    }

    /// The connection before its handshake completes, and a future that
    /// resolves when it does.
    ///
    /// On a client that resumes a session with 0-RTT, streams send at once.
    /// Early data can be replayed by an attacker (RFC 9001 §9.2), so send
    /// only what is harmless twice. If the server refuses it, the streams
    /// opened before fail with
    /// [`ZeroRttRejected`](crate::WriteError::ZeroRttRejected). Without
    /// 0-RTT, opening a stream waits for the handshake.
    ///
    /// On a server, streams can answer early data before the client proved
    /// who it is.
    ///
    /// # Panics
    ///
    /// Panics if this future already resolved.
    #[allow(clippy::expect_used, reason = "documented")]
    pub fn into_early(mut self) -> (Connection, HandshakeCompleted) {
        let connection = self.connection.take().expect("the handshake completed");
        let completed = HandshakeCompleted::new(&connection);
        (connection, completed)
    }

    /// The peer's address.
    pub fn remote_address(&self) -> Option<SocketAddr> {
        self.connection.as_ref().map(Connection::remote_address)
    }
}

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = std::task::ready!(self.completed.as_mut().poll(cx));
        #[allow(clippy::panic, reason = "a future is not polled after it resolved")]
        let Some(connection) = self.connection.take() else {
            panic!("`Connecting` polled after completion");
        };
        Poll::Ready(result.map(|()| connection))
    }
}

/// Resolves when the handshake of a connection completed, or with the reason
/// why the connection ended before.
#[must_use = "futures do nothing unless polled"]
pub struct HandshakeCompleted {
    future: Pin<Box<dyn Future<Output = Result<(), ConnectionError>> + Send + Sync>>,
}

impl HandshakeCompleted {
    fn new(connection: &Connection) -> Self {
        // Not a counted handle: waiting must not keep the connection open.
        let shared = connection.0.0.clone();
        Self {
            future: Box::pin(async move {
                loop {
                    let notified = shared.connected.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    {
                        let state = shared.lock();
                        if state.connected {
                            return Ok(());
                        }
                        if let Some(error) = &state.error {
                            return Err(error.clone());
                        }
                    }
                    notified.await;
                }
            }),
        }
    }
}

impl Future for HandshakeCompleted {
    type Output = Result<(), ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.future.as_mut().poll(cx)
    }
}

impl fmt::Debug for HandshakeCompleted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeCompleted").finish_non_exhaustive()
    }
}
