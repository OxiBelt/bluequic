//! An endpoint: one socket and all its connections.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::Duration;

use bluequic_core::{
    ClientConfig, Connection as TransportConnection, ConnectionEvent, ConnectionHandle,
    Endpoint as Transport, EndpointConfig, Incoming as TransportIncoming, ServerConfig, SocketId,
    Transmit, TransportConfig, VarInt,
};
use tokio::runtime;
use tokio::sync::{Notify, mpsc};

use crate::clock::Clock;
use crate::connection::{Connecting, ConnectionDriver, Inbox, Report, Shared as SharedConnection};
use crate::error::{ConnectError, ConnectionError};
use crate::session::{SessionDriver, SessionDrivers};
use crate::socket::{DatagramSocket, UdpSocket};

mod driver;
mod incoming;

use driver::EndpointDriver;
pub use incoming::Incoming;

/// Received datagrams a connection's task has not handled yet. More are
/// dropped.
const DATAGRAM_QUEUE: usize = 256;

/// The state of an endpoint, shared by its task and its handles.
struct Shared {
    state: Mutex<State>,
    clock: Clock,
    socket: Arc<dyn DatagramSocket>,
    runtime: runtime::Handle,
    session_drivers: Option<SessionDrivers>,
    /// For the tasks of new connections.
    outbox: mpsc::UnboundedSender<Report>,
    handles: AtomicUsize,
    /// A connection attempt arrived or the endpoint closed.
    incoming: Notify,
    /// The last connection is gone.
    idle: Notify,
}

/// What the lock protects. Nothing waits while holding it.
struct State {
    transport: Transport,
    connections: HashMap<ConnectionHandle, Link>,
    /// Attempts the application has not decided on.
    incoming: VecDeque<TransportIncoming>,
    /// No connection starts any more.
    closed: bool,
    /// The endpoint's task, for when the last handle goes.
    driver: Option<Waker>,
}

/// The endpoint's side of a connection's task.
struct Link {
    datagrams: mpsc::Sender<ConnectionEvent>,
    answers: mpsc::UnboundedSender<ConnectionEvent>,
    connection: Arc<SharedConnection>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The session driver of a new connection. It may use the runtime of the
    /// endpoint, wherever the application calls from. As this runs code of the
    /// application, the lock must be free.
    fn make_session_driver(&self) -> Option<Box<dyn SessionDriver>> {
        let _guard = self.runtime.enter();
        self.session_drivers.as_ref().map(SessionDrivers::make)
    }

    /// Starts the task of a new connection.
    fn start(
        &self,
        state: &mut State,
        handle: ConnectionHandle,
        connection: TransportConnection,
        session_driver: Option<Box<dyn SessionDriver>>,
    ) -> Connecting {
        // For the timer: the caller may be on another runtime or on none.
        let _guard = self.runtime.enter();
        let (datagrams, received) = mpsc::channel(DATAGRAM_QUEUE);
        let (answers, answered) = mpsc::unbounded_channel();
        let driver = ConnectionDriver::new(
            connection,
            handle,
            self.clock,
            self.socket.clone(),
            Inbox {
                datagrams: received,
                answers: answered,
            },
            self.outbox.clone(),
            session_driver,
        );
        let connection = driver.shared().clone();
        let connecting = Connecting::new(connection.clone());
        state.connections.insert(
            handle,
            Link {
                datagrams,
                answers,
                connection,
            },
        );
        self.runtime.spawn(driver);
        connecting
    }

    /// Sends a datagram that belongs to no connection. If the socket is
    /// busy, it is dropped: the peer asks again, and nothing a stranger
    /// sends should make the endpoint keep state.
    fn respond(&self, transmit: Option<Transmit>, buf: &[u8]) {
        if let Some(transmit) = transmit {
            let _ = self.socket.try_send(&transmit, buf);
        }
    }

    fn refuse(&self, state: &mut State, incoming: TransportIncoming) {
        let mut buf = Vec::new();
        let transmit = state.transport.refuse(incoming, &mut buf);
        self.respond(transmit, &buf);
    }

    /// Starts no connection from now on, and refuses the attempts that wait.
    fn stop_accepting(&self, state: &mut State) {
        state.closed = true;
        while let Some(incoming) = state.incoming.pop_front() {
            self.refuse(state, incoming);
        }
        self.incoming.notify_waiters();
        if let Some(waker) = state.driver.take() {
            waker.wake();
        }
    }
}

/// A counted reference to an endpoint.
struct Handle(Arc<Shared>);

impl Clone for Handle {
    fn clone(&self) -> Self {
        self.0.handles.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0.handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.stop_accepting(&mut self.0.lock());
        }
    }
}

/// A QUIC endpoint: one socket that carries any number of connections, as a
/// client, a server or both.
///
/// Clones are handles to the same endpoint. When the last one is dropped, it
/// accepts nothing more, and its socket closes after its last connection is
/// gone; the connections go on until then.
#[derive(Clone)]
pub struct Endpoint(Handle);

impl Endpoint {
    /// Starts to configure an endpoint.
    pub fn builder(config: EndpointConfig) -> EndpointBuilder {
        EndpointBuilder {
            config,
            server: None,
            session_drivers: default_session_drivers(),
        }
    }

    /// Starts a connection to the server at `remote`.
    ///
    /// `server_name` is the name the server has to prove, not one to look up.
    pub fn connect(
        &self,
        mut config: ClientConfig,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let shared = &*self.0.0;
        let session_driver = shared.make_session_driver();
        let state = &mut *shared.lock();
        if state.closed {
            return Err(ConnectError::EndpointStopped);
        }
        limit_mtu(&mut config.transport, &*shared.socket);
        let now = shared.clock.now();
        let (handle, connection) = state
            .transport
            .connect(now, config, SocketId::default(), remote, server_name)
            .map_err(ConnectError::Refused)?;
        Ok(shared.start(state, handle, connection, session_driver))
    }

    /// Waits for a client that wants to connect. `None` after the endpoint
    /// was closed.
    ///
    /// Attempts wait here until they are taken. Once
    /// [`max_incoming`](ServerConfig::max_incoming) of them wait here, for a
    /// decision or for their handshake to start, further ones are refused.
    /// Cancel safe.
    pub async fn accept(&self) -> Option<Incoming> {
        let shared = &*self.0.0;
        loop {
            let notified = shared.incoming.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = &mut *shared.lock();
                if let Some(incoming) = state.incoming.pop_front() {
                    return Some(Incoming::new(self.0.clone(), incoming));
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Closes every connection with `code` and `reason` (see
    /// [`Connection::close`](crate::Connection::close)), and starts none
    /// from now on.
    pub fn close(&self, code: VarInt, reason: &[u8]) {
        let connections: Vec<_> = {
            let state = &mut *self.0.0.lock();
            self.0.0.stop_accepting(state);
            let links = state.connections.values();
            links.map(|link| link.connection.clone()).collect()
        };
        for connection in connections {
            connection.close(code, reason);
        }
    }

    /// Waits until no connection is left, closed ones that still answer late
    /// packets included.
    ///
    /// Wait for this after [`close`](Self::close), before the runtime shuts
    /// down, so that peers can learn that their connections were closed. Each
    /// is told once, and again if it goes on sending; one that the network
    /// keeps from hearing it finds out by its idle timeout.
    pub async fn wait_idle(&self) {
        let shared = &*self.0.0;
        loop {
            let notified = shared.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if shared.lock().connections.is_empty() {
                return;
            }
            notified.await;
        }
    }

    /// The address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.0.socket.local_addr()
    }

    /// The number of connections, closed ones that still answer late packets
    /// included.
    pub fn connections(&self) -> usize {
        self.0.0.lock().transport.connection_count()
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Endpoint");
        debug.field("socket", &self.0.0.socket);
        if let Ok(state) = self.0.0.state.try_lock() {
            debug
                .field("connections", &state.connections.len())
                .field("incoming", &state.incoming.len())
                .field("closed", &state.closed);
        }
        debug.finish_non_exhaustive()
    }
}

/// The settings of an [`Endpoint`] before it starts.
#[derive(Debug)]
#[must_use = "the endpoint starts with `bind` or `start`"]
pub struct EndpointBuilder {
    config: EndpointConfig,
    server: Option<ServerConfig>,
    session_drivers: Option<SessionDrivers>,
}

impl EndpointBuilder {
    /// Accepts connections with this configuration. Without it, the endpoint
    /// is a client only.
    ///
    /// The endpoint sets
    /// [`unix_time_of_origin`](ServerConfig::unix_time_of_origin) from the
    /// system's clock.
    pub fn server(mut self, config: ServerConfig) -> Self {
        self.server = Some(config);
        self
    }

    /// Calls `make` for each connection, in both roles, to answer what its
    /// TLS session waits for.
    ///
    /// By default, with the `tls` feature, certificate status queries are
    /// answered as unavailable (`tls::revocation`).
    pub fn session_driver<D: SessionDriver>(
        mut self,
        make: impl Fn() -> D + Send + Sync + 'static,
    ) -> Self {
        self.session_drivers = Some(SessionDrivers::new(make));
        self
    }

    /// Starts the endpoint on a new UDP socket bound to `addr`.
    ///
    /// The endpoint and its connections run on the current Tokio runtime.
    /// Its handles work anywhere, also outside a runtime. Fails without one.
    ///
    /// # Panics
    ///
    /// Panics if the runtime has I/O or time disabled.
    pub fn bind(self, addr: SocketAddr) -> io::Result<Endpoint> {
        self.start(Arc::new(UdpSocket::bind(addr)?))
    }

    /// Starts the endpoint on `socket`.
    ///
    /// Like [`bind`](Self::bind) otherwise.
    ///
    /// # Panics
    ///
    /// Panics if the runtime has time disabled.
    pub fn start(self, socket: Arc<dyn DatagramSocket>) -> io::Result<Endpoint> {
        let runtime = runtime::Handle::try_current().map_err(io::Error::other)?;
        // Now rather than when the first connection starts.
        drop(tokio::time::sleep(Duration::ZERO));
        let clock = Clock::new();
        let server = self.server.map(|mut config| {
            limit_mtu(&mut config.transport, &*socket);
            config.unix_time_of_origin = clock.unix_time_of_origin();
            Arc::new(config)
        });
        let (outbox, events) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                transport: Transport::new(Arc::new(self.config), server),
                connections: HashMap::new(),
                incoming: VecDeque::new(),
                closed: false,
                driver: None,
            }),
            clock,
            socket,
            runtime,
            session_drivers: self.session_drivers,
            outbox,
            handles: AtomicUsize::new(1),
            incoming: Notify::new(),
            idle: Notify::new(),
        });
        let driver = EndpointDriver::new(shared.clone(), events);
        shared.runtime.spawn(driver);
        Ok(Endpoint(Handle(shared)))
    }
}

#[cfg(feature = "tls")]
#[allow(clippy::unnecessary_wraps, reason = "there are none without TLS")]
fn default_session_drivers() -> Option<SessionDrivers> {
    let make = crate::tls::revocation::RevocationAnswers::default;
    Some(SessionDrivers::new(make))
}

#[cfg(not(feature = "tls"))]
fn default_session_drivers() -> Option<SessionDrivers> {
    None
}

/// Keeps connections from looking for a larger datagram size on a socket
/// whose datagrams may be fragmented: every size would seem to fit (RFC 9000
/// §14).
fn limit_mtu(config: &mut Arc<TransportConfig>, socket: &dyn DatagramSocket) {
    if socket.may_fragment() && config.mtu_discovery.is_some() {
        Arc::make_mut(config).mtu_discovery = None;
    }
}

/// Accepts `incoming` for its handle.
fn accept(shared: &Shared, incoming: TransportIncoming) -> Result<Connecting, ConnectionError> {
    let session_driver = shared.make_session_driver();
    let state = &mut *shared.lock();
    if state.closed {
        shared.refuse(state, incoming);
        return Err(ConnectionError::EndpointStopped);
    }
    let (handle, connection) = state.transport.accept(incoming, shared.clock.now())?;
    Ok(shared.start(state, handle, connection, session_driver))
}
