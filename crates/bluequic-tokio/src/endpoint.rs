//! An endpoint: its sockets and all their connections.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::Duration;

#[cfg(feature = "ack-frequency")]
use bluequic_core::TransportConfig;
use bluequic_core::{
    ClientConfig, Connection as TransportConnection, ConnectionEvent, ConnectionHandle,
    ConnectionIdGenerator, Endpoint as Transport, EndpointConfig, Incoming as TransportIncoming,
    ServerConfig, Transmit, VarInt,
};
use tokio::runtime;
use tokio::sync::{Notify, mpsc};

use crate::clock::Clock;
use crate::connection::{
    Answer, Connecting, ConnectionDriver, Inbox, Report, Shared as SharedConnection, TraceOutput,
};
use crate::error::{ConnectError, ConnectionError};
use crate::session::{SessionDriver, SessionDrivers};
use crate::socket::{DatagramSocket, UdpSocket};

mod driver;
mod ids;
mod incoming;
mod local_socket;
mod sockets;

use driver::EndpointDriver;
use ids::Renewals;
pub use incoming::Incoming;
pub(crate) use local_socket::EndpointRef;
pub use local_socket::LocalSocket;
use sockets::{Held, Sockets};
pub(crate) use sockets::{InUse, Links, SocketLink};

/// Received datagrams a connection's task has not handled yet. More are
/// dropped.
const DATAGRAM_QUEUE: usize = 256;

/// The state of an endpoint, shared by its task and its handles.
struct Shared {
    state: Mutex<State>,
    clock: Clock,
    runtime: runtime::Handle,
    session_drivers: Option<SessionDrivers>,
    trace_output: TraceOutput,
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
    sockets: Sockets,
    connections: HashMap<ConnectionHandle, Link>,
    renewals: Renewals,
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
    answers: mpsc::UnboundedSender<Answer>,
    sockets: Held,
    connection: Arc<SharedConnection>,
}

impl State {
    /// Has the endpoint's task see whether a socket can be closed. For when a
    /// connection attempt was decided on, which kept its socket open.
    fn check_sockets(&mut self) {
        if self.sockets.has_retired() {
            self.wake_driver();
        }
    }

    /// Has the endpoint's task look at the sockets and connections again.
    fn wake_driver(&mut self) {
        if let Some(waker) = self.driver.take() {
            waker.wake();
        }
    }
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
        self: &Arc<Self>,
        state: &mut State,
        handle: ConnectionHandle,
        mut connection: TransportConnection,
        session_driver: Option<Box<dyn SessionDriver>>,
    ) -> Connecting {
        // For the timer: the caller may be on another runtime or on none.
        let _guard = self.runtime.enter();
        let (datagrams, received) = mpsc::channel(DATAGRAM_QUEUE);
        let (answers, answered) = mpsc::unbounded_channel();
        let sockets = Links::new(&state.sockets);
        if sockets.may_fragment() {
            connection.disable_mtu_discovery();
        }
        let held = Held::new(&mut state.sockets, connection.local_socket());
        let driver = ConnectionDriver::new(
            connection,
            handle,
            self.clock,
            EndpointRef::new(self),
            sockets,
            Inbox {
                datagrams: received,
                answers: answered,
            },
            self.outbox.clone(),
            session_driver,
            self.trace_output.clone(),
        );
        let connection = driver.shared().clone();
        let connecting = Connecting::new(connection.clone());
        state.connections.insert(
            handle,
            Link {
                datagrams,
                answers,
                sockets: held,
                connection,
            },
        );
        self.runtime.spawn(driver);
        connecting
    }

    /// Sends a datagram that belongs to no connection. If the socket is
    /// busy, it is dropped: the peer asks again, and nothing a stranger
    /// sends should make the endpoint keep state.
    fn respond(state: &State, transmit: Option<Transmit>, buf: &[u8]) {
        if let Some(transmit) = transmit
            && let Some(socket) = state.sockets.get(transmit.socket)
        {
            let _ = socket.try_send(&transmit, buf);
        }
    }

    fn refuse(state: &mut State, incoming: TransportIncoming) {
        let mut buf = Vec::new();
        let transmit = state.transport.refuse(incoming, &mut buf);
        Self::respond(state, transmit, &buf);
        state.check_sockets();
    }

    /// Starts no connection from now on, and refuses the attempts that wait.
    fn stop_accepting(&self, state: &mut State) {
        state.closed = true;
        while let Some(incoming) = state.incoming.pop_front() {
            Self::refuse(state, incoming);
        }
        self.incoming.notify_waiters();
        state.wake_driver();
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

/// A QUIC endpoint: a socket that carries any number of connections, as a
/// client, a server or both. It can move to another socket
/// ([`rebind`](Self::rebind)) and have more than one
/// ([`add_socket`](Self::add_socket), [`EndpointBuilder::add_socket`]).
///
/// Clones are handles to the same endpoint. When the last one is dropped, it
/// accepts nothing more, and its sockets close after its last connection is
/// gone; the connections go on until then.
#[derive(Clone)]
pub struct Endpoint(Handle);

impl Endpoint {
    /// Starts to configure an endpoint.
    pub fn builder(config: EndpointConfig) -> EndpointBuilder {
        EndpointBuilder {
            config,
            connection_ids: None,
            server: None,
            sockets: Vec::new(),
            session_drivers: default_session_drivers(),
            trace_output: TraceOutput::default(),
        }
    }

    /// Starts a connection to the server at `remote`.
    ///
    /// `server_name` is the name the server has to prove, not one to look up.
    ///
    /// If the server does not have the version of QUIC that `config` starts in,
    /// the connection starts again in one that both have, which costs a round
    /// trip. The handles stay the same.
    pub fn connect(
        &self,
        config: ClientConfig,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        self.start_connection(config, None, remote, server_name)
    }

    /// Starts a connection from a socket that was added to the endpoint.
    ///
    /// The connection does not depend on the main socket, so it stays where it
    /// is when the endpoint [moves](Self::rebind). It goes on from the main
    /// socket at the next move after its own socket was closed.
    ///
    /// Like [`connect`](Self::connect) otherwise.
    pub fn connect_from(
        &self,
        socket: &LocalSocket,
        config: ClientConfig,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        self.start_connection(config, Some(socket), remote, server_name)
    }

    fn start_connection(
        &self,
        config: ClientConfig,
        socket: Option<&LocalSocket>,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        #[cfg(feature = "ack-frequency")]
        let config = {
            let mut config = config;
            limit_min_ack_delay(&mut config.transport);
            config
        };
        let shared = &self.0.0;
        let session_driver = shared.make_session_driver();
        let state = &mut *shared.lock();
        if state.closed {
            return Err(ConnectError::EndpointStopped);
        }
        let socket = match socket {
            Some(socket) if socket.is_available_in(shared, state) => socket.id(),
            Some(_) => return Err(ConnectError::SocketRetired),
            None => state.sockets.main(),
        };
        let now = shared.clock.now();
        let (handle, connection) = state
            .transport
            .connect(now, config, socket, remote, server_name)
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

    /// Moves the endpoint to a new UDP socket bound to `addr`, for example
    /// because the device changed to another network.
    ///
    /// Connections that this side started go on from the new socket (RFC 9000
    /// §9), as soon as their handshake is confirmed. What the peer sent to the
    /// old one before it learned of the move still arrives there. Connections
    /// to a server that forbids moving, or that uses no connection IDs, stay on
    /// the old socket. So do those that this side accepted, because the
    /// address of a server must not change.
    ///
    /// New connections start and arrive at the new socket only. The old one
    /// closes when no connection needs it, and until then its port is in use.
    ///
    /// Works outside a runtime too. If it fails, nothing changed.
    pub fn rebind(&self, addr: SocketAddr) -> io::Result<()> {
        let socket = {
            let _guard = self.0.0.runtime.enter();
            UdpSocket::bind(addr)?
        };
        self.rebind_to(Arc::new(socket))
    }

    /// Moves the endpoint to `socket`.
    ///
    /// Like [`rebind`](Self::rebind) otherwise. Fails only if the endpoint was
    /// closed or has this very socket already.
    pub fn rebind_to(&self, socket: Arc<dyn DatagramSocket>) -> io::Result<()> {
        self.start_socket(socket, true)?;
        Ok(())
    }

    /// Has the endpoint use another UDP socket, bound to `addr`, next to those
    /// it has.
    ///
    /// Works outside a runtime too. Like [`add_socket`](Self::add_socket)
    /// otherwise.
    pub fn bind_another(&self, addr: SocketAddr) -> io::Result<LocalSocket> {
        let socket = {
            let _guard = self.0.0.runtime.enter();
            UdpSocket::bind(addr)?
        };
        self.add_socket(Arc::new(socket))
    }

    /// Has the endpoint use `socket` next to those it has, for example one on
    /// another network that the device is connected to.
    ///
    /// Connections start there with [`connect_from`](Self::connect_from), and a
    /// server accepts clients there. It stays until it is
    /// [retired](LocalSocket::retire) or fails, also when the endpoint
    /// [moves](Self::rebind). Unlike the sockets that the endpoint started
    /// with, it can fail without ending the endpoint.
    ///
    /// Fails only if the endpoint was closed or has this very socket already.
    pub fn add_socket(&self, socket: Arc<dyn DatagramSocket>) -> io::Result<LocalSocket> {
        self.start_socket(socket, false)
    }

    fn start_socket(
        &self,
        socket: Arc<dyn DatagramSocket>,
        is_main: bool,
    ) -> io::Result<LocalSocket> {
        let state = &mut *self.0.0.lock();
        if state.closed {
            let error = ConnectError::EndpointStopped;
            return Err(io::Error::new(io::ErrorKind::NotConnected, error));
        }
        if state.sockets.has(&socket) {
            let reason = "the endpoint has this socket already";
            return Err(io::Error::new(io::ErrorKind::InvalidInput, reason));
        }
        let weak = Arc::downgrade(&socket);
        let id = if is_main {
            state.sockets.replace_main(socket)
        } else {
            state.sockets.add(socket)
        };
        let link = SocketLink {
            id,
            socket: weak,
            is_main,
        };
        for connection in state.connections.values_mut() {
            if is_main {
                connection.sockets.add_main(&mut state.sockets, id);
            }
            // Fails when the connection's task just ended.
            let _ = connection.answers.send(Answer::Socket(link.clone()));
        }
        state.wake_driver();
        Ok(LocalSocket::new(&self.0.0, link))
    }

    /// The main socket: the one the endpoint started with or
    /// [moved](Self::rebind) to last. `None` once the endpoint is closed.
    pub fn main_socket(&self) -> Option<LocalSocket> {
        let state = self.0.0.lock();
        if state.closed {
            return None;
        }
        let id = state.sockets.main();
        let link = SocketLink {
            id,
            socket: Arc::downgrade(state.sockets.get(id)?),
            is_main: true,
        };
        Some(LocalSocket::new(&self.0.0, link))
    }

    /// The address that the main socket is bound to: the one the endpoint
    /// started with or moved to last, not those [added](Self::add_socket) to
    /// it.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let state = self.0.0.lock();
        match state.sockets.get(state.sockets.main()) {
            Some(socket) => socket.local_addr(),
            None => Err(io::ErrorKind::NotConnected.into()),
        }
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
        if let Ok(state) = self.0.0.state.try_lock() {
            debug
                .field("sockets", &state.sockets)
                .field("connections", &state.connections.len())
                .field("incoming", &state.incoming.len())
                .field("closed", &state.closed);
        }
        debug.finish_non_exhaustive()
    }
}

/// The settings of an [`Endpoint`] before it starts.
#[must_use = "the endpoint starts with `bind` or `start`"]
pub struct EndpointBuilder {
    config: EndpointConfig,
    connection_ids: Option<Box<dyn ConnectionIdGenerator>>,
    server: Option<ServerConfig>,
    sockets: Vec<Arc<dyn DatagramSocket>>,
    session_drivers: Option<SessionDrivers>,
    trace_output: TraceOutput,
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

    /// Has `generator` choose the connection IDs of the endpoint, for example so
    /// that a load balancer can route by them. This also sets their
    /// [length](EndpointConfig::connection_id_len). By default they are random.
    ///
    /// [`Endpoint::set_connection_ids`] changes it later.
    pub fn connection_ids(mut self, generator: Box<dyn ConnectionIdGenerator>) -> Self {
        self.config.connection_id_len = generator.connection_id_len();
        self.connection_ids = Some(generator);
        self
    }

    /// Receives at `socket` too, for the preferred address of a server (RFC
    /// 9000 §9.6).
    ///
    /// A server names that address in
    /// [`ServerConfig::preferred_address`]; the endpoint does not take it from
    /// the socket, which may be bound to a wildcard address or be behind a
    /// NAT. Clients move there after the handshake, and are answered from
    /// there. A socket for each of IPv4 and IPv6 is possible.
    ///
    /// Clients can also connect at this socket. This side starts no
    /// connections from it, and it stays when the endpoint
    /// [moves](Endpoint::rebind).
    pub fn add_socket(mut self, socket: Arc<dyn DatagramSocket>) -> Self {
        self.sockets.push(socket);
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

    /// Has the qlog traces of connections, in both roles, written to `output`
    /// (see [`qlog`](crate::qlog)). By default, nothing is recorded.
    ///
    /// [`EndpointConfig::qlog`] chooses what the traces contain; without it, the
    /// default applies. The endpoint sets its
    /// [`unix_time_of_origin`](bluequic_core::qlog::Config::unix_time_of_origin)
    /// from the system's clock.
    #[cfg(feature = "qlog")]
    pub fn qlog(mut self, output: impl crate::qlog::TraceOutput) -> Self {
        self.trace_output.output = Some(Arc::new(output));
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
    /// Like [`bind`](Self::bind) otherwise. Both fail if the connection IDs of
    /// the [generator](Self::connection_ids) are empty or longer than 20 bytes,
    /// or, for a server, shorter than 8.
    ///
    /// # Panics
    ///
    /// Panics if the runtime has time disabled.
    #[cfg_attr(not(feature = "qlog"), allow(unused_mut, reason = "for qlog"))]
    pub fn start(mut self, socket: Arc<dyn DatagramSocket>) -> io::Result<Endpoint> {
        let runtime = runtime::Handle::try_current().map_err(io::Error::other)?;
        // Now rather than when the first connection starts.
        drop(tokio::time::sleep(Duration::ZERO));
        let clock = Clock::new();
        #[cfg(feature = "qlog")]
        if self.trace_output.output.is_some() {
            let qlog = self.config.qlog.get_or_insert_default();
            qlog.unix_time_of_origin = Some(clock.unix_time_of_origin());
        }
        let server = self.server.map(|mut config| {
            config.unix_time_of_origin = clock.unix_time_of_origin();
            #[cfg(feature = "ack-frequency")]
            limit_min_ack_delay(&mut config.transport);
            Arc::new(config)
        });
        let mut transport = Transport::new(Arc::new(self.config), server);
        if self.connection_ids.is_some() {
            let result = transport.set_connection_ids(self.connection_ids);
            result.map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        }
        let (outbox, events) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                transport,
                sockets: Sockets::new(socket, self.sockets),
                connections: HashMap::new(),
                renewals: Renewals::default(),
                incoming: VecDeque::new(),
                closed: false,
                driver: None,
            }),
            clock,
            runtime,
            session_drivers: self.session_drivers,
            trace_output: self.trace_output,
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

impl fmt::Debug for EndpointBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointBuilder")
            .field("config", &self.config)
            .field("server", &self.server)
            .field("sockets", &self.sockets)
            .finish_non_exhaustive()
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

/// Offers the peer no shorter delay of acknowledgments than the timers of
/// connections can do.
#[cfg(feature = "ack-frequency")]
fn limit_min_ack_delay(config: &mut Arc<TransportConfig>) {
    let shortest = crate::connection::TIMER_GRANULARITY;
    if config.min_ack_delay.is_some_and(|min| min < shortest) {
        Arc::make_mut(config).min_ack_delay = Some(shortest);
    }
}

/// Accepts `incoming` for its handle.
fn accept(
    shared: &Arc<Shared>,
    incoming: TransportIncoming,
) -> Result<Connecting, ConnectionError> {
    let session_driver = shared.make_session_driver();
    let state = &mut *shared.lock();
    if state.closed {
        Shared::refuse(state, incoming);
        return Err(ConnectionError::EndpointStopped);
    }
    let accepted = state.transport.accept(incoming, shared.clock.now());
    state.check_sockets();
    let (handle, connection) = accepted?;
    Ok(shared.start(state, handle, connection, session_driver))
}

#[cfg(all(test, feature = "ack-frequency"))]
mod tests {
    use super::*;

    #[test]
    fn peers_are_offered_no_delay_that_timers_cannot_do() {
        let millis = Duration::from_millis;
        for (configured, offered) in [
            (None, None),
            (Some(Duration::ZERO), Some(millis(1))),
            (Some(millis(1)), Some(millis(1))),
            (Some(millis(5)), Some(millis(5))),
        ] {
            let mut config = Arc::new(TransportConfig::default());
            Arc::make_mut(&mut config).min_ack_delay = configured;
            let original = config.clone();
            limit_min_ack_delay(&mut config);
            assert_eq!(config.min_ack_delay, offered);
            // The application may use its configuration elsewhere.
            assert_eq!(original.min_ack_delay, configured);
        }
    }
}
