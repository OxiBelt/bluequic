//! One connection (RFC 9000 §5, §7 to §10).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use crate::cid::{ConnectionId, ResetToken};
use crate::cid_state::{LocalIds, RemoteIds};
use crate::codec::VarInt;
use crate::config::{EndpointConfig, ServerConfig, TransportConfig};
use crate::crypto::{ClientCrypto, EncryptionLevel, Keys, PacketProtection, Session};
use crate::datagram::{EcnCodepoint, LocalAddress, SocketId, Transmit};
use crate::datagrams::Datagrams;
use crate::error::{TransportError, TransportErrorCode};
#[cfg(not(feature = "ack-frequency"))]
use crate::recovery::PACKET_THRESHOLD;
use crate::recovery::{Fingerprint, ReceivedPackets, Recovery, Space, TimerContext};
use crate::streams::{
    Assembler, ReadError, ResetAtError, SendBuffer, StreamConfig, StreamEvent, Streams, WriteError,
};
use crate::time::Instant;
use crate::transport_parameters::TransportParameters;
use crate::types::{Dir, Side, StreamId, Version};

#[cfg(feature = "ack-frequency")]
mod ack_frequency;
mod close;
mod datagrams;
mod error;
#[cfg(feature = "extended-key-update")]
mod extended;
mod handshake;
mod migration;
mod mtu;
mod multipath;
mod path;
mod paths;
#[cfg(feature = "qlog")]
mod qlog;
#[cfg(not(feature = "qlog"))]
mod qlog_off;
mod quic_bit;
mod receive;
#[cfg(feature = "receive-timestamps")]
mod receive_timestamps;
mod start;
mod stats;
mod timers;
mod transmit;
mod versions;

use close::State;
pub use error::{ConnectError, ConnectionError};
pub(crate) use handshake::local_parameters;
pub(crate) use mtu::MIN_MTU;
pub(crate) use multipath::MAX_PATHS;
use multipath::{LaneView, Multipath, PathControl};
use path::{Addresses, Path, Spin};
pub use paths::{OpenPathError, PathError, PathEvent, PathId, PathInfo, PathStatus};
use quic_bit::QuicBit;
pub use stats::PathStats;
pub(crate) use versions::client_setup;
use versions::{Restart, Versions};

/// Something that happened to a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The handshake is complete: the peer is authenticated as far as TLS is
    /// configured to do so.
    Connected,
    /// The handshake is confirmed (RFC 9001 §4.1.2): the peer completed it
    /// too.
    HandshakeConfirmed,
    /// The server refused 0-RTT data, or does not have the version of QUIC that
    /// the client started in. All streams opened so far are gone, and stream IDs
    /// start from the beginning again. So are the datagrams of the application.
    /// This happens once at most.
    ZeroRttRejected,
    /// Something happened to a stream.
    Stream(StreamEvent),
    /// Something happened to one of [multiple paths](Connection::is_multipath).
    Path(PathEvent),
    /// The server sent a token for a later connection, see
    /// [`ClientConfig::token`](crate::ClientConfig::token). It is not only what
    /// the server sent, but tells the version of QUIC too.
    NewToken(Vec<u8>),
    /// An Extended Key Update is complete: this endpoint protects packets with
    /// new keys, and keying material can be exported from `generation` (see
    /// [`Session::export_generation_keying_material`]). The first one is
    /// generation 1. An endpoint may learn of a generation before its peer
    /// does.
    #[cfg(feature = "extended-key-update")]
    KeysUpdated {
        /// How many exchanges there were.
        generation: u64,
    },
    /// A datagram arrived, after [`Connection::read_datagram`] found none.
    DatagramsReadable,
    /// There is room for datagrams, after
    /// [`SendDatagramError::Blocked`](crate::SendDatagramError::Blocked).
    DatagramsWritable,
    /// The connection is lost. This is the last event. It does not come after
    /// [`Connection::close`].
    Lost(ConnectionError),
}

/// Something that an endpoint has for one of its connections.
#[derive(Debug)]
pub struct ConnectionEvent(pub(crate) ToConnection);

#[derive(Debug)]
pub(crate) enum ToConnection {
    Datagram(Datagram),
    /// Connection IDs to issue to the peer for a path.
    Ids {
        path: u32,
        /// How many the connection asked for.
        requested: usize,
        ids: Vec<(ConnectionId, ResetToken)>,
    },
    /// The peer is to replace all connection IDs it has.
    RenewIds,
    /// A stateless reset arrived.
    Reset,
    /// A router dropped a datagram.
    PacketTooBig {
        remote: SocketAddr,
        /// The largest UDP payload that it forwards.
        limit: u16,
        fingerprint: Fingerprint,
    },
}

/// A received datagram.
#[derive(Debug)]
pub(crate) struct Datagram {
    pub(crate) remote: SocketAddr,
    pub(crate) local: LocalAddress,
    pub(crate) ecn: Option<EcnCodepoint>,
    /// When it arrived.
    #[cfg(feature = "receive-timestamps")]
    pub(crate) received_at: Instant,
    pub(crate) data: Vec<u8>,
}

/// Something that a connection has for its endpoint.
#[derive(Debug)]
pub struct EndpointEvent(pub(crate) ToEndpoint);

impl EndpointEvent {
    /// Whether this is the last event: the endpoint forgets the connection.
    pub const fn is_drained(&self) -> bool {
        matches!(self.0, ToEndpoint::Drained)
    }
}

#[derive(Debug)]
pub(crate) enum ToEndpoint {
    /// The connection can issue more connection IDs for a path.
    NeedIds {
        path: u32,
        count: usize,
        /// Whether the peer has any that it can keep.
        has_any: bool,
    },
    /// The peer retired a connection ID.
    Retired(ConnectionId),
    /// All reset tokens the peer may use now, by address (RFC 9000 §10.3.1).
    ResetTokens(Vec<(SocketAddr, ResetToken)>),
    /// Where this connection sends to, and with which connection IDs.
    RemoteIds(Vec<(SocketAddr, ConnectionId)>),
    /// A server's connection has processed what it was accepted with, or
    /// never will.
    Started,
    Drained,
}

/// What a connection has of its own for each packet number space.
#[derive(Debug, Default)]
struct SpaceState {
    received: ReceivedPackets,
    crypto_in: Assembler,
    crypto_out: SendBuffer,
}

/// What only one side has.
enum Role {
    Client {
        crypto: Arc<dyn ClientCrypto>,
        /// The token for Initial packets, from a Retry or an earlier
        /// connection.
        token: Vec<u8>,
        /// Where the connection started: packets may still come from there
        /// after a move to the preferred address.
        first_remote: SocketAddr,
        /// What a second attempt in another version needs, while the server may
        /// still ask for one.
        restart: Option<Box<Restart>>,
        /// The version of the second pair of Initial keys, if there is one.
        other_keys: Option<Version>,
    },
    Server {
        config: Arc<ServerConfig>,
        /// The transport parameters to send, until the version is decided.
        undecided: Option<Box<TransportParameters>>,
    },
}

/// Whether a client sends 0-RTT data.
#[derive(Debug)]
enum ZeroRtt {
    None,
    /// With the parameters of the earlier connection.
    Offered(Box<TransportParameters>),
}

/// How a connection starts.
pub(crate) struct Setup {
    pub(crate) endpoint: Arc<EndpointConfig>,
    pub(crate) version: Version,
    pub(crate) role: SetupRole,
    pub(crate) session: Box<dyn Session>,
    pub(crate) initial_keys: Keys,
    pub(crate) remote: SocketAddr,
    pub(crate) local: LocalAddress,
    /// This endpoint's connection ID and its token.
    pub(crate) local_id: (ConnectionId, ResetToken),
    /// The connection ID of the client, or the one a client invents for the
    /// server.
    pub(crate) remote_id: ConnectionId,
    /// The transport parameter `initial_max_path_id` of this endpoint.
    pub(crate) max_path_id: Option<u32>,
}

pub(crate) enum SetupRole {
    Client {
        config: crate::config::ClientConfig,
        server_name: String,
        /// Whether a Version Negotiation packet led to this attempt.
        is_second_attempt: bool,
    },
    Server {
        config: Arc<ServerConfig>,
        /// The transport parameters, if the session waits for them and the
        /// version may change.
        undecided: Option<Box<TransportParameters>>,
        /// The second connection ID, for the preferred address.
        preferred_id: Option<(ConnectionId, ResetToken)>,
        /// Whether a token proved the address of the client.
        is_validated: bool,
    },
}

/// The state machine of one connection.
///
/// It does no I/O. Whoever drives it
///
/// * passes what the [`Endpoint`](crate::Endpoint) has for it to
///   [`Self::handle_event`],
/// * passes what it has for the endpoint, from [`Self::poll_endpoint_event`],
///   to [`Endpoint::handle_event`](crate::Endpoint::handle_event),
/// * calls [`Self::handle_timeout`] when [`Self::poll_timeout`] says so,
/// * sends what [`Self::poll_transmit`] returns, and
/// * acts on the events of [`Self::poll`].
///
/// Any call may change what these return. An order that works is to repeat
/// them after each call until all of them are empty. They go on after the
/// connection is lost, until the endpoint got an event that
/// [`is_drained`](EndpointEvent::is_drained).
///
/// The handshake of a server starts with the first event or timeout, not in
/// [`Endpoint::accept`](crate::Endpoint::accept): the timeout of a new
/// connection is due at once. That call then takes as long as TLS needs for
/// the server's signature, and only this connection waits for it.
//
// The fields from `control` to `paced_until` are those of the current path.
// `multipath` holds the others.
pub struct Connection {
    side: Side,
    versions: Versions,
    quic_bit: QuicBit,
    endpoint: Arc<EndpointConfig>,
    config: Arc<TransportConfig>,
    role: Role,

    session: Box<dyn Session>,
    protection: PacketProtection,
    #[cfg(feature = "extended-key-update")]
    extended: extended::Exchanges,
    /// The level of the next bytes from the session.
    send_level: EncryptionLevel,
    is_complete: bool,
    is_confirmed: bool,
    zero_rtt: ZeroRtt,
    /// The peer's transport parameters; the defaults until they arrive.
    peer: TransportParameters,
    has_peer_parameters: bool,
    /// The Destination Connection ID of the client's first Initial, and on a
    /// client the Source Connection ID of a Retry.
    original_dst_id: ConnectionId,
    retry_src_id: Option<ConnectionId>,
    /// The Source Connection ID of the peer, once a packet authenticated it.
    peer_src_id: Option<ConnectionId>,

    spaces: [SpaceState; 3],
    /// Packets that wait for their keys.
    undecryptable: VecDeque<Undecryptable>,
    /// On a server until its handshake starts, the client's datagrams after
    /// the first one.
    waiting: Option<Vec<Datagram>>,

    /// The local address of the handshake.
    first_local: LocalAddress,
    next_generation: u64,
    /// The connection ID this endpoint had in the handshake.
    handshake_id: ConnectionId,
    /// Whether the server certainly knows this client's address (RFC 9002
    /// §6.2.2.1).
    is_known_to_server: bool,
    reset_tokens: Vec<(SocketAddr, ResetToken)>,
    /// The last [`ToEndpoint::RemoteIds`].
    announced_ids: Vec<(SocketAddr, ConnectionId)>,

    /// The path ID.
    control: PathControl,
    path: Path,
    /// Another path: one that was used before, or that may be used next.
    other: Option<Path>,
    /// PATH_CHALLENGE frames to answer, and where they came from.
    responses: VecDeque<(Addresses, [u8; 8])>,
    /// The connection ID in the last packet that made the peer's path.
    used_local_id: ConnectionId,
    /// How many connection IDs of this client the server may have taken for its
    /// moves without having shown them.
    unseen_ids: usize,
    /// Whether a move ended the probe of the server's preferred address, which
    /// has to start again.
    owes_probe: bool,
    local_ids: LocalIds,
    /// How many connection IDs the endpoint was asked for.
    requested_ids: usize,
    remote_ids: RemoteIds,
    /// With the path, the packets of the space for application data that
    /// arrived change too: they are in `spaces`.
    recovery: Recovery,
    /// The packet number to leave out next (RFC 9000 §21.4).
    skip_at: u64,
    /// Packets without ack-eliciting frames since the last one with any.
    ack_only: u32,
    /// When the pacer permits the next datagram.
    paced_until: Option<Instant>,

    /// The other paths, if both sides support several.
    multipath: Option<Box<Multipath>>,
    /// The `initial_max_path_id` that this endpoint sent.
    local_max_path_id: Option<u32>,
    /// Whether the current path may carry what does not belong to a path.
    carries_data: bool,
    /// Whether the application could not open a path that it wants.
    wants_path: bool,

    streams: Streams,
    handshake_done_pending: bool,
    tokens_pending: u32,
    ping_pending: bool,

    datagrams: Datagrams,
    /// The largest DATAGRAM frame that the peer receives, zero for none.
    max_datagram_frame: u64,

    state: State,
    /// When the peer was last heard of, or the first ack-eliciting packet
    /// after that was sent (RFC 9000 §10.1).
    active_at: Instant,
    sent_since_active: bool,
    events: VecDeque<Event>,
    endpoint_events: VecDeque<ToEndpoint>,
    #[cfg(feature = "ack-frequency")]
    ack_frequency: crate::ack_frequency::AckFrequencyState,
    /// The generation of the path in use when the peer was last asked for
    /// something, to notice when other addresses take its place.
    #[cfg(feature = "ack-frequency")]
    acks_generation: u64,
    #[cfg(feature = "receive-timestamps")]
    receive_timestamps: crate::receive_timestamps::TimestampReader,
    /// The time from which the timestamps for the peer count.
    #[cfg(feature = "receive-timestamps")]
    timestamp_basis: Instant,
    #[cfg(feature = "qlog")]
    qlog: Option<Box<qlog::Log>>,
}

/// A packet whose keys may still come.
#[derive(Debug)]
struct Undecryptable {
    addresses: Addresses,
    ecn: Option<EcnCodepoint>,
    datagram_len: usize,
    since: Instant,
    #[cfg(feature = "receive-timestamps")]
    received_at: Instant,
    packet: Vec<u8>,
}

/// How many connection IDs of the peer this endpoint stores: one in use, one
/// for each of two other paths, and some in reserve.
const ACTIVE_ID_LIMIT: usize = 5;

impl Connection {
    /// Starts a connection. A client can send at once, a server handles its
    /// first datagram next.
    pub(crate) fn new(
        setup: Setup,
        original_dst_id: ConnectionId,
        now: Instant,
    ) -> Result<Self, TransportError> {
        let (local_id, local_token) = setup.local_id;
        let mut local_ids = LocalIds::new(local_id, local_token);
        let versions = Versions::new(setup.version, &setup.role);
        let mut may_offer_zero_rtt = false;
        let (side, config, role, is_validated) = match setup.role {
            SetupRole::Client {
                config,
                server_name,
                is_second_attempt,
            } => {
                // The application has heard already that there is none. TLS may
                // still offer it if it has a ticket of this version, but no data
                // comes, which is as good as if there was none to send.
                may_offer_zero_rtt = !is_second_attempt;
                let transport = config.transport.clone();
                let role = Role::Client {
                    crypto: config.crypto.clone(),
                    token: handshake::token_to_send(setup.version, &config.token),
                    first_remote: setup.remote,
                    restart: (!is_second_attempt).then(|| Restart::new(config, server_name)),
                    other_keys: None,
                };
                (Side::Client, transport, role, true)
            }
            SetupRole::Server {
                config,
                undecided,
                preferred_id,
                is_validated,
            } => {
                if let Some((id, token)) = preferred_id {
                    local_ids.issue_preferred(id, token);
                }
                let transport = config.transport.clone();
                let role = Role::Server { config, undecided };
                (Side::Server, transport, role, is_validated)
            }
        };
        let addresses = Addresses {
            remote: setup.remote,
            local: setup.local,
        };
        let datagrams = Datagrams::new(config.datagram_send_buffer, config.datagram_receive_buffer);
        let mut control = PathControl::new(0);
        control.is_open = true;
        let mut connection = Self {
            side,
            control,
            multipath: None,
            local_max_path_id: setup.max_path_id,
            carries_data: true,
            wants_path: false,
            versions,
            quic_bit: QuicBit::default(),
            path: Path::new(&config, addresses, 0, 0, is_validated),
            first_local: setup.local,
            streams: Streams::new(side, stream_config(&config)),
            endpoint: setup.endpoint,
            config,
            role,
            session: setup.session,
            protection: PacketProtection::new(side, setup.initial_keys),
            #[cfg(feature = "extended-key-update")]
            extended: extended::Exchanges::default(),
            send_level: EncryptionLevel::Initial,
            is_complete: false,
            is_confirmed: false,
            zero_rtt: ZeroRtt::None,
            peer: TransportParameters::default(),
            has_peer_parameters: false,
            original_dst_id,
            retry_src_id: None,
            peer_src_id: side.is_server().then_some(setup.remote_id),
            spaces: Default::default(),
            recovery: Recovery::default(),
            skip_at: 0,
            ack_only: 0,
            undecryptable: VecDeque::new(),
            waiting: None,
            other: None,
            next_generation: 1,
            responses: VecDeque::new(),
            handshake_id: local_id,
            used_local_id: local_id,
            unseen_ids: 0,
            owes_probe: false,
            is_known_to_server: false,
            local_ids,
            requested_ids: 0,
            remote_ids: RemoteIds::new(setup.remote_id, ACTIVE_ID_LIMIT),
            reset_tokens: Vec::new(),
            announced_ids: Vec::new(),
            handshake_done_pending: false,
            tokens_pending: 0,
            ping_pending: false,
            datagrams,
            max_datagram_frame: 0,
            state: State::Active,
            active_at: now,
            sent_since_active: false,
            paced_until: None,
            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            #[cfg(feature = "ack-frequency")]
            ack_frequency: Default::default(),
            #[cfg(feature = "ack-frequency")]
            acks_generation: 0,
            #[cfg(feature = "receive-timestamps")]
            receive_timestamps: Default::default(),
            #[cfg(feature = "receive-timestamps")]
            timestamp_basis: now,
            #[cfg(feature = "qlog")]
            qlog: None,
        };
        let random = connection.random_u64()?;
        connection.path.spin = Spin::new(&connection.config, random);
        connection.path.state.congestion.set_seed(random);
        connection.skip_at = 1 + (random >> 4) % 64;
        if side.is_client() {
            if may_offer_zero_rtt {
                connection.offer_zero_rtt()?;
            }
            connection.drive_handshake(now)?;
        }
        Ok(connection)
    }

    /// Processes what the endpoint has for this connection.
    pub fn handle_event(&mut self, now: Instant, event: ConnectionEvent) {
        self.log_start(now);
        match event.0 {
            ToConnection::Datagram(datagram) => {
                self.start_handshake(now);
                self.on_datagram(now, datagram);
            }
            ToConnection::Ids {
                path,
                requested,
                ids,
            } => self.on_new_ids(path, requested, &ids),
            ToConnection::RenewIds => self.renew_ids(),
            ToConnection::Reset => {
                self.log_reset(self.path.addresses, None);
                self.on_reset(now);
            }
            ToConnection::PacketTooBig {
                remote,
                limit,
                fingerprint,
            } => self.on_packet_too_big(now, remote, limit, &fingerprint),
        }
        // A path may work again.
        self.hand_over();
        self.check_wanted_path();
        self.update_reset_tokens();
        self.log_changes();
    }

    /// The next thing for the endpoint, which must learn all of them.
    pub fn poll_endpoint_event(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front().map(EndpointEvent)
    }

    /// The next thing the application should know.
    pub fn poll(&mut self) -> Option<Event> {
        // What streams have to say comes before the end of the connection.
        if !matches!(self.events.front(), None | Some(Event::Lost(_))) {
            return self.events.pop_front();
        }
        let event = self.streams.poll().map(Event::Stream);
        event.or_else(|| self.events.pop_front())
    }

    /// Closes the connection with an error code of the application, unless it
    /// is closed already. Data that was not delivered is lost.
    pub fn close(&mut self, now: Instant, code: VarInt, reason: &[u8]) {
        self.log_start(now);
        self.close_locally(now, code, reason);
        self.log_changes();
    }

    /// The TLS session. Downcasting it to its type gives access to what only
    /// that type has.
    ///
    /// It is another session once a client starts again in another version of
    /// QUIC, which can happen until the first genuine packet of the server.
    pub fn session(&self) -> &dyn Session {
        &*self.session
    }

    /// The TLS session, to give it an answer that it waits for. Call
    /// [`Self::resume_handshake`] afterwards. The transport feeds the session
    /// itself; to call the methods of [`Session`] that do so, or that start an
    /// exchange for new keys, breaks the connection.
    pub fn session_mut(&mut self) -> &mut dyn Session {
        &mut *self.session
    }

    /// Continues a handshake that waited for an answer from outside.
    pub fn resume_handshake(&mut self, now: Instant) {
        self.log_start(now);
        self.start_handshake(now);
        if !self.is_closed() {
            match self.drive_handshake(now) {
                Ok(()) => self.retry_undecryptable(now),
                Err(error) => self.fail(now, error),
            }
            self.update_reset_tokens();
        }
        self.log_changes();
    }

    /// Changes to new packet protection keys (RFC 9001 §6), and returns
    /// whether that is possible now. The connection does this itself when it
    /// has to.
    ///
    /// If both sides negotiated Extended Key Update, this starts an exchange
    /// for new keys and returns whether it did. It does not while one goes on.
    /// `Event::KeysUpdated` tells that the exchange is complete.
    pub fn update_keys(&mut self, now: Instant) -> bool {
        self.log_start(now);
        let is_possible = self.start_key_update(now);
        self.log_changes();
        is_possible
    }

    /// Has the peer acknowledge something, to keep the connection alive or to
    /// find out whether it is.
    pub fn ping(&mut self) {
        self.ping_pending = true;
    }

    /// Has the connection send no datagrams above 1200 bytes, whatever
    /// [`mtu_discovery`](TransportConfig::mtu_discovery) says. That is for
    /// sockets whose datagrams may be fragmented, where every size would seem
    /// to fit (RFC 9000 §14).
    pub fn disable_mtu_discovery(&mut self) {
        if self.config.mtu_discovery.is_some() {
            Arc::make_mut(&mut self.config).mtu_discovery = None;
        }
        for path in self.all_paths_mut() {
            path.disable_mtu_discovery();
        }
    }

    /// Notes that the system refused to send a datagram because it is too
    /// large, which this connection wrote as `transmit`. If that describes
    /// several datagrams, their size is the one that was refused.
    ///
    /// This is for errors like `EMSGSIZE`, which tell the limit of the local
    /// network interface. What an ICMP message says is no such error, because
    /// anyone can send one; [`Endpoint::handle_packet_too_big`] is for those.
    ///
    /// [`Endpoint::handle_packet_too_big`]: crate::Endpoint::handle_packet_too_big
    pub fn handle_datagram_too_large(&mut self, transmit: &Transmit) {
        let size = transmit.segment_size.unwrap_or(transmit.size);
        let is_to = |path: &&mut Path| {
            let addresses = &path.addresses;
            addresses.remote == transmit.destination && addresses.local.socket == transmit.socket
        };
        // More than one path may go there: the interface is the same.
        for path in self.all_paths_mut().filter(is_to) {
            path.on_too_large(u16::try_from(size).unwrap_or(u16::MAX));
        }
    }

    /// Which side this endpoint is.
    pub fn side(&self) -> Side {
        self.side
    }

    /// The version of QUIC in use. It can change until the handshake is
    /// complete, but not after that.
    pub fn version(&self) -> Version {
        self.versions.current()
    }

    /// Where the connection currently sends to. It may change.
    pub fn remote_address(&self) -> SocketAddr {
        self.path.addresses.remote
    }

    /// The local address at which the peer's packets arrive, if the I/O layer
    /// tells it.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.path.addresses.local.ip
    }

    /// The socket the connection currently sends from. That of a server changes
    /// when the client moves to another address of the server.
    pub fn local_socket(&self) -> SocketId {
        self.path.addresses.local.socket
    }

    /// Whether the handshake is not complete yet.
    ///
    /// What a server reads until then may be 0-RTT data, which someone else
    /// can send again (RFC 9308 §3.1). It should have no effect that must not
    /// happen twice.
    pub fn is_handshaking(&self) -> bool {
        !self.is_complete
    }

    /// Whether the connection is closed or lost.
    pub fn is_closed(&self) -> bool {
        !matches!(self.state, State::Active)
    }

    /// The smoothed round-trip time, or the assumed one before the first
    /// measurement.
    pub fn rtt(&self) -> Duration {
        self.path.state.rtt.smoothed()
    }

    /// The largest datagram the connection currently sends.
    pub fn max_datagram_size(&self) -> u16 {
        self.path.mtu.current()
    }
}

/// Streams. The peer's flow control limits are known once the handshake is
/// complete; before that, a server knows them once it has the ClientHello, and
/// a client that resumes uses those of the earlier connection.
impl Connection {
    /// Opens a stream, or returns `None` if the peer permits no more now.
    /// [`StreamEvent::Available`] follows then.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        if self.is_closed() {
            return None;
        }
        let id = self.streams.open(dir);
        self.log_stream_call();
        id
    }

    /// The next stream that the peer opened, after [`StreamEvent::Opened`].
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        self.streams.accept(dir)
    }

    /// Reads from a stream. `Ok(0)` for a buffer with room is the end.
    ///
    /// With an empty buffer it only returns whether the peer reset the stream.
    /// If not, [`StreamEvent::Readable`] tells when it does, even if data waits
    /// to be read. This is for a reader that cannot take more data now. A reset
    /// that promises data ([`Self::reset_at`]) counts once that was read.
    ///
    /// Data that arrived before a connection was lost can still be read.
    pub fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize, ReadError> {
        let result = self.streams.read(id, out);
        self.log_stream_call();
        result
    }

    /// Discards what a stream receives and asks the peer to stop sending.
    pub fn stop(&mut self, id: StreamId, error_code: VarInt) -> Result<(), ReadError> {
        let result = self.streams.stop(id, error_code);
        self.log_stream_call();
        result
    }

    /// Writes to a stream, and returns how many bytes it took: at least one
    /// unless `data` is empty.
    pub fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
        if self.is_closed() {
            return Err(WriteError::Closed);
        }
        let result = self.streams.write(id, data);
        self.log_stream_call();
        result
    }

    /// Ends a stream after what was written.
    pub fn finish(&mut self, id: StreamId) -> Result<(), WriteError> {
        let result = self.streams.finish(id);
        self.log_stream_call();
        result
    }

    /// Ends a stream at once. What was not delivered is dropped.
    pub fn reset(&mut self, id: StreamId, error_code: VarInt) -> Result<(), WriteError> {
        let result = self.streams.reset(id, error_code);
        self.log_stream_call();
        result
    }

    /// Ends a stream at once, but still delivers its first `reliable_size`
    /// bytes (draft-ietf-quic-reliable-stream-reset). The peer can read these,
    /// then it learns of the reset. The stream may be
    /// [finished](Self::finish). [`StreamEvent::Finished`] follows once the
    /// peer received all that, but not if the size is zero or becomes zero.
    ///
    /// Another call can only lower the size; to zero, [`Self::reset`] does so
    /// too. The error code stays the first one, also if the peer asks to stop
    /// sending.
    ///
    /// This needs [the support of the peer](Self::supports_reset_at).
    pub fn reset_at(
        &mut self,
        id: StreamId,
        error_code: VarInt,
        reliable_size: u64,
    ) -> Result<(), ResetAtError> {
        let result = self.streams.reset_at(id, error_code, reliable_size);
        self.log_stream_call();
        result
    }

    /// Whether the peer permits [`Self::reset_at`].
    pub fn supports_reset_at(&self) -> bool {
        self.streams.supports_reset_at()
    }

    /// How many bytes were written to a stream, unless it is gone.
    pub fn bytes_written(&self, id: StreamId) -> Option<u64> {
        self.streams.bytes_written(id)
    }

    /// How many bytes [`Self::write`] would take now. Zero does not make a
    /// [`StreamEvent::Writable`] follow; only a write that blocks does.
    pub fn writable(&self, id: StreamId) -> Result<u64, WriteError> {
        if self.is_closed() {
            return Err(WriteError::Closed);
        }
        self.streams.writable(id)
    }

    /// Sets the priority of a stream. Data of streams with a higher priority
    /// goes first. The default is zero.
    pub fn set_priority(&mut self, id: StreamId, priority: i32) -> Result<(), WriteError> {
        self.streams.set_priority(id, priority)
    }

    /// Sets whether a stream shares the bandwidth with others of the same
    /// priority, which is the default.
    ///
    /// Streams that are not incremental go one after another, the lowest ID
    /// first, while each of them has data to send. If there are incremental
    /// ones of the same priority too, those still get their share. This is
    /// what RFC 9218 §10 recommends for HTTP responses.
    pub fn set_incremental(&mut self, id: StreamId, incremental: bool) -> Result<(), WriteError> {
        self.streams.set_incremental(id, incremental)
    }

    /// How many streams of a kind the peer may have opened in total, by the
    /// limit it was given: the ones it can use have a lower
    /// [`index`](StreamId::index).
    pub fn remote_stream_limit(&self, dir: Dir) -> u64 {
        self.streams.remote_limit(dir)
    }
}

impl Connection {
    /// Random bits.
    fn random_u64(&self) -> Result<u64, TransportError> {
        let mut bytes = [0; 8];
        self.endpoint.random.fill(&mut bytes).map_err(|_| {
            TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "the random source failed",
            )
        })?;
        Ok(u64::from_ne_bytes(bytes))
    }

    fn start_key_update(&mut self, now: Instant) -> bool {
        #[cfg(feature = "extended-key-update")]
        if self.uses_extended_key_update() {
            return self.start_exchange(now).unwrap_or(false);
        }
        let pto = self.largest_pto();
        self.protection.update_keys(now, pto)
    }

    /// The longest time by which the peer delays acknowledgments.
    fn peer_max_ack_delay(&self) -> Duration {
        let declared = Duration::from_millis(self.peer.max_ack_delay);
        #[cfg(feature = "ack-frequency")]
        let declared = self.ack_frequency.max_ack_delay(declared);
        declared
    }

    /// The probe timeout of the path in use, without backoff.
    fn pto(&self) -> Duration {
        let base = self.path.state.rtt.pto_base();
        base.saturating_add(self.peer_max_ack_delay())
    }

    /// Whether the connection cannot send: the anti-amplification limit does
    /// not permit it, or the peer left no connection ID to use.
    fn is_blocked(&self) -> bool {
        self.is_view_blocked(&self.view())
    }

    fn is_view_blocked(&self, view: &LaneView<'_>) -> bool {
        if view.remote_ids.get(view.path.remote_id).is_none() {
            return true;
        }
        match view.path.datagram_limit() {
            None => true,
            // Packets of the handshake need a full datagram.
            Some(limit) => limit < usize::from(MIN_MTU) && !self.is_complete,
        }
    }

    fn timer_context(&self, view: &LaneView<'_>) -> TimerContext {
        let may_be_unknown =
            self.side.is_client() && !self.is_known_to_server && !self.is_confirmed;
        let space = if self.protection.can_seal(EncryptionLevel::Handshake) {
            Space::Handshake
        } else {
            Space::Initial
        };
        // Without a request, the peer reports at once what arrives out of
        // order.
        #[cfg(not(feature = "ack-frequency"))]
        let (reordering_delay, max_packet_threshold) = (Duration::ZERO, PACKET_THRESHOLD);
        #[cfg(feature = "ack-frequency")]
        let (reordering_delay, max_packet_threshold) =
            (self.reordering_delay(), self.max_packet_threshold());
        TimerContext {
            handshake_confirmed: self.is_confirmed,
            is_blocked: self.is_view_blocked(view),
            unblock: may_be_unknown.then_some(space),
            stalled: [
                self.has_data(EncryptionLevel::Initial),
                self.has_data(EncryptionLevel::Handshake),
                false,
            ],
            max_ack_delay: self.peer_max_ack_delay(),
            reordering_delay,
            max_packet_threshold,
        }
    }
}

fn stream_config(config: &TransportConfig) -> StreamConfig {
    // What a peer may make this endpoint buffer must fit into its memory.
    let window = |window: VarInt| window.into_u64().min(isize::MAX as u64);
    StreamConfig {
        max_concurrent: [
            config.max_concurrent_bidi_streams.into_u64(),
            config.max_concurrent_uni_streams.into_u64(),
        ],
        stream_window: window(config.stream_receive_window),
        window: window(config.receive_window),
        send_buffer: config.send_window,
        reset_stream_at: config.reset_stream_at,
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("side", &self.side)
            .field("version", &self.versions.current())
            .field("remote", &self.path.addresses.remote)
            .field("state", &self.state)
            .field("complete", &self.is_complete)
            .field("confirmed", &self.is_confirmed)
            .field("protection", &self.protection)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests;
