//! What the connections of an endpoint share (RFC 9000 §5.2).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::iter;
use core::net::{IpAddr, SocketAddr};

use crate::cid::{ConnectionId, MAX_CID_LEN, ResetToken};
use crate::config::{ClientConfig, EndpointConfig, ServerConfig};
use crate::connection::{
    ConnectError, Connection, ConnectionError, ConnectionEvent, Datagram, EndpointEvent, MIN_MTU,
    Setup, SetupRole, ToConnection, ToEndpoint, local_parameters,
};
use crate::crypto::CryptoError;
use crate::datagram::{EcnCodepoint, LocalAddress, SocketId, Transmit};
use crate::error::{TransportError, TransportErrorCode};
use crate::packet::{InvariantHeader, LongType, Packet, PacketKind, write_version_negotiation};
use crate::time::Instant;
use crate::token::{self, TokenId, Validation};
use crate::transport_parameters::{PreferredAddress, VersionInformation};
use crate::types::{Side, Version};

mod response;

/// The size below which a server ignores the first packet of a client (RFC
/// 9000 §14.1).
const MIN_INITIAL: usize = MIN_MTU as usize;
/// The shortest connection ID that a client may invent for a server (RFC 9000
/// §7.2). This endpoint's own are as long if it accepts connections, so that
/// nobody guesses them.
const MIN_INITIAL_ID: usize = 8;
/// How many datagrams of a connection attempt wait for the decision.
const MAX_WAITING: usize = 16;
/// How many bytes wait for decisions before only the first datagram of each
/// attempt is kept.
const MAX_WAITING_BYTES: usize = 16 << 20;
/// How many used tokens are remembered, so that each works once (RFC 9000
/// §8.1.4). Who repeats one that was forgotten can have this endpoint send the
/// first packets of handshakes to the address that the token is for.
const MAX_USED_TOKENS: usize = 1 << 14;

/// The size of the IP and UDP headers without options and extensions.
const IPV4_HEADERS: u32 = 28;
const IPV6_HEADERS: u32 = 48;

/// Tells the connections of an endpoint apart. A handle is never used again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionHandle(u64);

/// What a received datagram led to.
#[derive(Debug)]
pub enum DatagramEvent {
    /// The datagram belongs to a connection, which processes the event with
    /// [`Connection::handle_event`]. To drop such an event is like losing the
    /// datagram on the network.
    Connection(ConnectionHandle, ConnectionEvent),
    /// A client wants to connect.
    Incoming(Incoming),
    /// The endpoint answers without a connection. The datagram to send is in
    /// the buffer that it got.
    Response(Transmit),
}

/// A connection attempt that waits for a decision:
/// [`Endpoint::accept`], [`Endpoint::refuse`], [`Endpoint::retry`] or
/// [`Endpoint::ignore`].
///
/// The endpoint keeps the packets of the client until one of them is called,
/// and refuses more clients once
/// [`max_incoming`](ServerConfig::max_incoming) of them wait, with those that
/// were accepted but whose handshake has not started. Nothing about the client
/// is authenticated.
#[derive(Debug)]
#[must_use = "the endpoint keeps the packets until it learns the decision"]
pub struct Incoming {
    key: u64,
    version: Version,
    remote: SocketAddr,
    local: LocalAddress,
    dst_id: ConnectionId,
    src_id: ConnectionId,
    validation: Validation,
}

impl Incoming {
    /// The version of QUIC in which the client started.
    pub fn version(&self) -> Version {
        self.version
    }

    /// The address the client claims to have.
    pub fn remote_address(&self) -> SocketAddr {
        self.remote
    }

    /// The local address at which the packet arrived, if the I/O layer tells
    /// it.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.local.ip
    }

    /// The socket at which the packet arrived.
    pub fn socket(&self) -> SocketId {
        self.local.socket
    }

    /// Whether a token proved that the client receives at its address.
    pub fn is_address_validated(&self) -> bool {
        self.validation != Validation::None
    }

    /// Whether [`Endpoint::retry`] is possible: a client answers one Retry
    /// only.
    pub fn may_retry(&self) -> bool {
        !matches!(self.validation, Validation::Retry { .. })
    }
}

/// Where a connection ID leads.
#[derive(Clone, Copy, Debug)]
enum Target {
    Connection(ConnectionHandle),
    Incoming(u64),
}

/// What leads to a connection, to forget it all at once.
#[derive(Debug, Default)]
struct Entry {
    ids: BTreeSet<ConnectionId>,
    /// The connection ID that a client invented for this server.
    initial: Option<(SocketAddr, ConnectionId)>,
    /// The server of a client without connection IDs.
    address: Option<SocketAddr>,
    tokens: Vec<(SocketAddr, HiddenToken)>,
    /// Where the connection sends to, and the peer's connection ID.
    remote_id: Option<(SocketAddr, ConnectionId)>,
    /// The size of the datagrams that wait in the connection until its
    /// handshake starts.
    starting: Option<usize>,
}

/// A reset token after a pseudorandom function: comparing these tells nobody
/// anything about tokens (RFC 9000 §10.3.1).
type HiddenToken = [u8; ResetToken::LEN];

/// The state of a UDP socket, or of several that share their connections: it
/// creates connections and finds the one that a datagram belongs to.
///
/// It does no I/O and owns no connections. Whoever drives it moves events
/// between the endpoint and its connections, as [`Connection`] describes.
pub struct Endpoint {
    config: Arc<EndpointConfig>,
    server: Option<Arc<ServerConfig>>,
    connections: BTreeMap<ConnectionHandle, Entry>,
    next_key: u64,
    /// The connection IDs this endpoint issued.
    ids: BTreeMap<ConnectionId, ConnectionHandle>,
    /// Connection IDs that clients invented. They are only told apart
    /// together with the address, or a client could take those of others.
    initial_ids: BTreeMap<(SocketAddr, ConnectionId), Target>,
    addresses: BTreeMap<SocketAddr, ConnectionHandle>,
    reset_tokens: BTreeMap<(SocketAddr, HiddenToken), ConnectionHandle>,
    /// The connection IDs that peers issued and connections use.
    remote_ids: BTreeMap<(SocketAddr, ConnectionId), ConnectionHandle>,
    /// The datagrams of clients that wait for a decision.
    incoming: BTreeMap<u64, Vec<Datagram>>,
    /// How many accepted connections have not started their handshake.
    starting: usize,
    /// The size of all datagrams that wait for either.
    waiting_bytes: usize,
    used_tokens: BTreeSet<TokenId>,
    used_order: VecDeque<TokenId>,
}

impl Endpoint {
    /// Creates an endpoint, which accepts connections if it has a
    /// configuration for that.
    pub fn new(config: Arc<EndpointConfig>, server: Option<Arc<ServerConfig>>) -> Self {
        let mut len = config.connection_id_len.min(MAX_CID_LEN);
        if server.is_some() {
            len = len.max(MIN_INITIAL_ID);
        }
        let config = if len == config.connection_id_len {
            config
        } else {
            let mut config = EndpointConfig::clone(&config);
            config.connection_id_len = len;
            Arc::new(config)
        };
        Self {
            config,
            server,
            connections: BTreeMap::new(),
            next_key: 0,
            ids: BTreeMap::new(),
            initial_ids: BTreeMap::new(),
            addresses: BTreeMap::new(),
            reset_tokens: BTreeMap::new(),
            remote_ids: BTreeMap::new(),
            incoming: BTreeMap::new(),
            starting: 0,
            waiting_bytes: 0,
            used_tokens: BTreeSet::new(),
            used_order: VecDeque::new(),
        }
    }

    /// Stops accepting connections. Those that exist go on.
    pub fn stop_accepting(&mut self) {
        self.server = None;
    }

    /// How many connections exist, with those that are closed but not
    /// forgotten yet.
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Whether a client whose packets arrived at this socket waits for a
    /// decision. The answer has to leave from there.
    pub fn has_incoming_at(&self, socket: SocketId) -> bool {
        let mut first = self.incoming.values().filter_map(|waiting| waiting.first());
        first.any(|datagram| datagram.local.socket == socket)
    }

    /// Processes a datagram that arrived from `remote`.
    ///
    /// `local` is where it arrived, and `ecn` its marking. `out` is a buffer for
    /// an answer, which it clears first.
    pub fn handle_datagram(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local: LocalAddress,
        ecn: Option<EcnCodepoint>,
        datagram: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        out.clear();
        // The transport parameters permit no larger ones (RFC 9000 §18.2).
        if datagram.len() > usize::from(self.config.max_udp_payload_size.max(1200)) {
            return None;
        }
        let received = || Datagram {
            remote,
            local,
            ecn,
            #[cfg(feature = "receive-timestamps")]
            received_at: now,
            data: datagram.to_vec(),
        };
        let header = InvariantHeader::parse(datagram).ok()?;
        let dst_id = match header {
            InvariantHeader::Long { dst_cid, .. } => Some(dst_cid),
            InvariantHeader::Short { rest } => rest.get(..self.config.connection_id_len),
        };
        let dst_id = dst_id.and_then(|id| ConnectionId::new(id).ok());
        match dst_id.and_then(|id| self.route(remote, &id)) {
            Some(Target::Connection(handle)) => {
                let event = ConnectionEvent(ToConnection::Datagram(received()));
                return Some(DatagramEvent::Connection(handle, event));
            }
            Some(Target::Incoming(key)) => {
                if let Some(waiting) = self.incoming.get_mut(&key)
                    && waiting.len() < MAX_WAITING
                    && self.waiting_bytes < MAX_WAITING_BYTES
                {
                    self.waiting_bytes += datagram.len();
                    waiting.push(received());
                }
                return None;
            }
            None => {}
        }
        if let Some(handle) = self.find_reset(remote, datagram) {
            let event = ConnectionEvent(ToConnection::Reset);
            return Some(DatagramEvent::Connection(handle, event));
        }

        let size = match header {
            InvariantHeader::Short { .. } => {
                self.write_stateless_reset(&dst_id?, datagram.len(), out)?;
                out.len()
            }
            InvariantHeader::Long {
                version,
                dst_cid,
                src_cid,
                ..
            } => {
                let server = self.server.as_ref()?;
                if version == Version::NEGOTIATION || datagram.len() < MIN_INITIAL {
                    return None;
                }
                if server.accepts(version) {
                    return self.on_first_packet(now, received(), out);
                }
                let mut random = [0; 5];
                self.config.random.fill(&mut random).ok()?;
                let [bits, reserved @ ..] = random;
                // Clients must cope with versions that nobody has (§6.3).
                let reserved = u32::from_be_bytes(reserved) & 0xf0f0_f0f0 | 0x0a0a_0a0a;
                let offered = server.versions.offered.iter().copied();
                let offered = offered.filter(|offered| server.implements(*offered));
                let versions: Vec<_> = iter::once(Version(reserved)).chain(offered).collect();
                write_version_negotiation(out, bits, src_cid, dst_cid, &versions);
                out.len()
            }
        };
        Some(DatagramEvent::Response(Transmit {
            source_ip: local.ip,
            socket: local.socket,
            ..Transmit::new(remote, size)
        }))
    }

    #[cfg(all(test, feature = "testing"))]
    pub(crate) fn waiting_bytes(&self) -> usize {
        self.waiting_bytes
    }

    fn route(&self, remote: SocketAddr, dst_id: &ConnectionId) -> Option<Target> {
        if self.config.connection_id_len == 0 {
            return self.addresses.get(&remote).copied().map(Target::Connection);
        }
        let issued = self.ids.get(dst_id).copied().map(Target::Connection);
        issued.or_else(|| self.initial_ids.get(&(remote, *dst_id)).copied())
    }

    /// The first packet of a client, or one that came before it.
    fn on_first_packet(
        &mut self,
        now: Instant,
        datagram: Datagram,
        out: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        let server = self.server.clone()?;
        let packet = Packet::parse(&datagram.data, self.config.connection_id_len).ok()?;
        let PacketKind::Long {
            version,
            ty: LongType::Initial,
            src_cid,
            token,
            ..
        } = packet.kind
        else {
            return None;
        };
        let (remote, dst_id) = (datagram.remote, packet.dst_cid);
        if dst_id.len() < MIN_INITIAL_ID {
            return None;
        }
        let token = &datagram.data[token];
        let mut validation = token::validate(&server, version, token, remote, &dst_id, now);
        if let Validation::Earlier(id) = validation
            && !self.use_token(id)
        {
            validation = Validation::None;
        }
        let incoming = Incoming {
            key: self.next_key,
            version,
            remote,
            local: datagram.local,
            dst_id,
            src_id: src_cid,
            validation,
        };
        let refusal = if validation == Validation::InvalidRetry {
            TransportErrorCode::INVALID_TOKEN
        } else if self.incoming.len() + self.starting >= server.max_incoming {
            TransportErrorCode::CONNECTION_REFUSED
        } else {
            self.next_key += 1;
            let target = Target::Incoming(incoming.key);
            self.initial_ids.insert((remote, dst_id), target);
            self.waiting_bytes += datagram.data.len();
            self.incoming.insert(incoming.key, alloc::vec![datagram]);
            return Some(DatagramEvent::Incoming(incoming));
        };
        let transmit = response::write_refusal(&server, &incoming, refusal, out)?;
        Some(DatagramEvent::Response(transmit))
    }

    /// Whether a token was not used before.
    fn use_token(&mut self, id: TokenId) -> bool {
        if !self.used_tokens.insert(id) {
            return false;
        }
        self.used_order.push_back(id);
        if self.used_order.len() > MAX_USED_TOKENS
            && let Some(oldest) = self.used_order.pop_front()
        {
            self.used_tokens.remove(&oldest);
        }
        true
    }

    /// Accepts a client. The connection may be closed already, if the client's
    /// first packet contains an error; then it only has to tell the client.
    ///
    /// The handshake starts later, in the [`Connection`]. This call computes
    /// no signature, so that the endpoint can go on with other datagrams.
    pub fn accept(
        &mut self,
        incoming: Incoming,
        now: Instant,
    ) -> Result<(ConnectionHandle, Connection), ConnectionError> {
        let internal = |reason: &'static str| {
            TransportError::new(TransportErrorCode::INTERNAL_ERROR, reason).into()
        };
        let waiting = self.forget_incoming(&incoming);
        let Some(server) = self.server.clone() else {
            return Err(internal("the endpoint does not accept connections"));
        };
        let no_random = |_| internal("the random source failed");
        let local_id = self.new_id().map_err(no_random)?;
        let version = incoming.version;
        let mut params = local_parameters(&self.config, &server.transport, local_id.0);
        params.version_information = Some(VersionInformation {
            chosen: version,
            available: server.versions.deployed.clone(),
        });
        params.stateless_reset_token = Some(local_id.1);
        params.disable_active_migration = !server.migration;
        params.original_destination_connection_id = Some(incoming.dst_id);
        if let Validation::Retry { original_dst_id } = incoming.validation {
            params.original_destination_connection_id = Some(original_dst_id);
            params.retry_source_connection_id = Some(incoming.dst_id);
        }
        let mut preferred_id = None;
        if let (ipv4, ipv6) = server.preferred_address
            && (ipv4.is_some() || ipv6.is_some())
        {
            let (id, token) = self.new_id().map_err(no_random)?;
            preferred_id = Some((id, token));
            params.preferred_address = Some(PreferredAddress {
                ipv4,
                ipv6,
                connection_id: id,
                stateless_reset_token: token,
            });
        }
        let params = params
            .encode(Side::Server)
            .map_err(|_| internal("the configuration has invalid values"))?;
        let session = server.crypto.start_session(version, params);
        let session = session.map_err(|_| internal("the TLS session does not start"))?;
        let keys = (server.crypto).initial_keys(version, &incoming.dst_id, Side::Server);
        let setup = Setup {
            endpoint: self.config.clone(),
            version,
            role: SetupRole::Server {
                config: server,
                preferred_id,
                is_validated: incoming.is_address_validated(),
            },
            session,
            initial_keys: keys.map_err(|_| internal("no Initial keys"))?,
            remote: incoming.remote,
            local: incoming.local,
            local_id,
            remote_id: incoming.src_id,
        };
        let mut connection = Connection::new(setup, incoming.dst_id, now)?;

        let size = size_of_all(&waiting);
        if !connection.accept_client(now, waiting) {
            let code = TransportErrorCode::PROTOCOL_VIOLATION;
            return Err(TransportError::new(code, "the first packet is not genuine").into());
        }

        let handle = self.new_handle();
        let initial = (incoming.remote, incoming.dst_id);
        self.initial_ids.insert(initial, Target::Connection(handle));
        let mut entry = Entry {
            initial: Some(initial),
            starting: Some(size),
            ..Entry::default()
        };
        for (id, _) in [Some(local_id), preferred_id].into_iter().flatten() {
            self.ids.insert(id, handle);
            entry.ids.insert(id);
        }
        // Until its event `Started`.
        self.starting += 1;
        self.waiting_bytes += size;
        self.connections.insert(handle, entry);
        Ok((handle, connection))
    }

    /// Tells a client that it cannot connect. Returns the datagram that says
    /// so, if there is one.
    pub fn refuse(&mut self, incoming: Incoming, out: &mut Vec<u8>) -> Option<Transmit> {
        out.clear();
        self.forget_incoming(&incoming);
        let server = self.server.as_ref()?;
        let code = TransportErrorCode::CONNECTION_REFUSED;
        response::write_refusal(server, &incoming, code, out)
    }

    /// Has a client prove its address before anything else happens (RFC 9000
    /// §8.1.2). The client then sends its first packet again, and there is
    /// another [`Incoming`], whose address is validated.
    ///
    /// If [`Incoming::may_retry`] is false, this refuses the client.
    pub fn retry(
        &mut self,
        incoming: Incoming,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Option<Transmit> {
        if !incoming.may_retry() {
            return self.refuse(incoming, out);
        }
        out.clear();
        self.forget_incoming(&incoming);
        let (src_id, _) = self.new_id().ok()?;
        let server = self.server.as_ref()?;
        response::write_retry(server, &incoming, src_id, now, out)
    }

    /// Forgets a client without an answer.
    pub fn ignore(&mut self, incoming: Incoming) {
        self.forget_incoming(&incoming);
    }

    fn forget_incoming(&mut self, incoming: &Incoming) -> Vec<Datagram> {
        self.initial_ids.remove(&(incoming.remote, incoming.dst_id));
        let waiting = self.incoming.remove(&incoming.key).unwrap_or_default();
        self.waiting_bytes -= size_of_all(&waiting);
        waiting
    }

    /// Starts a connection to a server from a socket.
    ///
    /// `server_name` is the name whose certificate the server must have.
    pub fn connect(
        &mut self,
        now: Instant,
        config: ClientConfig,
        socket: SocketId,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        if remote.port() == 0 || remote.ip().is_unspecified() || remote.ip().is_multicast() {
            return Err(ConnectError::InvalidAddress);
        }
        let has_ids = self.config.connection_id_len > 0;
        if !has_ids && self.addresses.contains_key(&remote) {
            return Err(ConnectError::AddressInUse);
        }
        if let Some(version) = config.unusable_version() {
            return Err(CryptoError::UnsupportedVersion(version).into());
        }
        let version = config.first_version;
        let local_id = self.new_id()?;
        let mut params = local_parameters(&self.config, &config.transport, local_id.0);
        params.version_information = Some(VersionInformation {
            chosen: version,
            available: config.versions.clone(),
        });
        let params = params.encode(Side::Client);
        let params = params.map_err(ConnectError::InvalidConfiguration)?;
        let mut remote_id = [0; MIN_INITIAL_ID];
        self.config.random.fill(&mut remote_id)?;
        let remote_id = ConnectionId::new(&remote_id).unwrap_or(ConnectionId::EMPTY);
        let crypto = &config.crypto;
        let setup = Setup {
            endpoint: self.config.clone(),
            version,
            session: crypto.start_session(version, server_name, params)?,
            initial_keys: crypto.initial_keys(version, &remote_id, Side::Client)?,
            role: SetupRole::Client { config },
            remote,
            local: LocalAddress { socket, ip: None },
            local_id,
            remote_id,
        };
        let connection = Connection::new(setup, remote_id, now).map_err(ConnectError::Transport)?;

        let handle = self.new_handle();
        let mut entry = Entry::default();
        if has_ids {
            self.ids.insert(local_id.0, handle);
            entry.ids.insert(local_id.0);
        } else {
            self.addresses.insert(remote, handle);
            entry.address = Some(remote);
        }
        self.connections.insert(handle, entry);
        Ok((handle, connection))
    }

    /// Processes what a connection has for the endpoint. Returns what the
    /// connection must process then; that must not get lost.
    pub fn handle_event(
        &mut self,
        handle: ConnectionHandle,
        event: EndpointEvent,
    ) -> Option<ConnectionEvent> {
        match event.0 {
            ToEndpoint::NeedIds(count) => {
                let mut ids = Vec::new();
                for _ in 0..count {
                    // With fewer the peer can move less often, no more.
                    let Ok(id) = self.new_id() else {
                        break;
                    };
                    let entry = self.connections.get_mut(&handle)?;
                    self.ids.insert(id.0, handle);
                    entry.ids.insert(id.0);
                    ids.push(id);
                }
                let requested = count;
                return Some(ConnectionEvent(ToConnection::Ids { requested, ids }));
            }
            ToEndpoint::Retired(id) => {
                if let Some(entry) = self.connections.get_mut(&handle)
                    && entry.ids.remove(&id)
                {
                    self.ids.remove(&id);
                }
            }
            ToEndpoint::ResetTokens(tokens) => {
                let tokens = tokens
                    .into_iter()
                    .filter_map(|(remote, token)| Some((remote, self.hide(token.as_bytes())?)));
                let tokens: Vec<_> = tokens.collect();
                let entry = self.connections.get_mut(&handle)?;
                for key in core::mem::replace(&mut entry.tokens, tokens.clone()) {
                    self.reset_tokens.remove(&key);
                }
                for key in tokens {
                    self.reset_tokens.insert(key, handle);
                }
            }
            ToEndpoint::RemoteId(remote, id) => {
                let entry = self.connections.get_mut(&handle)?;
                let old = entry.remote_id.replace((remote, id));
                self.forget_remote_id(handle, old);
                self.remote_ids.insert((remote, id), handle);
            }
            ToEndpoint::Started => self.on_started(handle),
            ToEndpoint::Drained => {
                self.on_started(handle);
                let entry = self.connections.remove(&handle)?;
                for id in &entry.ids {
                    self.ids.remove(id);
                }
                for key in &entry.tokens {
                    self.reset_tokens.remove(key);
                }
                self.forget_remote_id(handle, entry.remote_id);
                if let Some(initial) = entry.initial {
                    self.initial_ids.remove(&initial);
                }
                if let Some(address) = entry.address {
                    self.addresses.remove(&address);
                }
            }
        }
        None
    }

    /// Forgets the peer's connection ID that a connection used, unless another
    /// connection has the same one now.
    fn forget_remote_id(
        &mut self,
        handle: ConnectionHandle,
        key: Option<(SocketAddr, ConnectionId)>,
    ) {
        if let Some(key) = key
            && self.remote_ids.get(&key) == Some(&handle)
        {
            self.remote_ids.remove(&key);
        }
    }

    /// Finds the connection that an ICMP message about a too large packet is
    /// for: Packet Too Big (IPv6), or Destination Unreachable with the code
    /// for "fragmentation needed" (IPv4).
    ///
    /// `remote` is where the packet went, `mtu` the size of IP packets that
    /// the message names, and `quoted` what the message contains of the UDP
    /// payload. The I/O layer has checked the addresses and ports, as systems
    /// do. The connection then looks for a smaller datagram size.
    ///
    /// Anyone can send such messages. They count only if they quote a packet
    /// in flight, with its connection ID and the bytes after it, which are as
    /// good as random. A message that quotes less is ignored, as is one that
    /// names a size below what QUIC needs (RFC 8899 §4.6, RFC 9000 §14.2.1).
    /// An I/O layer need not pass on any: the search works without them.
    pub fn handle_packet_too_big(
        &self,
        remote: SocketAddr,
        mtu: u32,
        quoted: &[u8],
    ) -> Option<(ConnectionHandle, ConnectionEvent)> {
        let limit = mtu.checked_sub(match remote.ip().to_canonical() {
            IpAddr::V4(_) => IPV4_HEADERS,
            IpAddr::V6(_) => IPV6_HEADERS,
        })?;
        let limit = u16::try_from(limit).unwrap_or(u16::MAX);
        if limit < MIN_MTU {
            return None;
        }
        // Larger datagrams than all paths carry have a short header.
        let InvariantHeader::Short { rest } = InvariantHeader::parse(quoted).ok()? else {
            return None;
        };
        // The length of the connection ID is the peer's choice.
        (0..=MAX_CID_LEN).rev().find_map(|len| {
            let (id, rest) = rest.split_at_checked(len)?;
            let id = ConnectionId::new(id).ok()?;
            let fingerprint = *rest.first_chunk()?;
            let handle = *self.remote_ids.get(&(remote, id))?;
            let event = ToConnection::PacketTooBig {
                remote,
                limit,
                fingerprint,
            };
            Some((handle, ConnectionEvent(event)))
        })
    }

    /// Notes that nothing waits in a connection any more.
    fn on_started(&mut self, handle: ConnectionHandle) {
        let entry = self.connections.get_mut(&handle);
        if let Some(size) = entry.and_then(|entry| entry.starting.take()) {
            self.starting -= 1;
            self.waiting_bytes -= size;
        }
    }

    fn hide(&self, token: &[u8; ResetToken::LEN]) -> Option<HiddenToken> {
        let input = ConnectionId::new(token).ok()?;
        Some(*self.config.reset_key.reset_token(&input).as_bytes())
    }

    /// The connection that a stateless reset is for.
    fn find_reset(&self, remote: SocketAddr, datagram: &[u8]) -> Option<ConnectionHandle> {
        let token = datagram.last_chunk()?;
        let (min, max) = ([0; ResetToken::LEN], [0xff; ResetToken::LEN]);
        // Most addresses have none, and then there is nothing to compute.
        self.reset_tokens
            .range((remote, min)..=(remote, max))
            .next()?;
        let key = (remote, self.hide(token)?);
        self.reset_tokens.get(&key).copied()
    }

    /// Tells a peer that this endpoint knows nothing of a connection (RFC 9000
    /// §10.3), if the packet that says so can be shorter than the received
    /// one.
    fn write_stateless_reset(
        &self,
        dst_id: &ConnectionId,
        received: usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        // At least as long as the shortest packet with such an ID that looks
        // genuine, and otherwise like any small packet.
        const MIN: usize = 21;
        const MAX: usize = 48;
        let max = received.checked_sub(1).filter(|max| *max >= MIN)?;
        if dst_id.is_empty() {
            return None;
        }
        let mut random = [0; MAX];
        self.config.random.fill(&mut random).ok()?;
        let size = max.min(MAX - usize::from(random[MAX - 1] % 8));
        out.extend_from_slice(&random[..size - ResetToken::LEN]);
        // A short header with the fixed bit.
        out[0] = out[0] & 0x3f | 0x40;
        out.extend_from_slice(self.config.reset_key.reset_token(dst_id).as_bytes());
        Some(())
    }

    /// A connection ID that is not in use, and its reset token.
    fn new_id(&self) -> Result<(ConnectionId, ResetToken), CryptoError> {
        let mut bytes = [0; MAX_CID_LEN];
        let bytes = &mut bytes[..self.config.connection_id_len];
        loop {
            self.config.random.fill(bytes)?;
            let id = ConnectionId::new(bytes).unwrap_or(ConnectionId::EMPTY);
            if id.is_empty() || !self.ids.contains_key(&id) {
                return Ok((id, self.config.reset_key.reset_token(&id)));
            }
        }
    }

    fn new_handle(&mut self) -> ConnectionHandle {
        let handle = ConnectionHandle(self.next_key);
        self.next_key += 1;
        handle
    }
}

fn size_of_all(datagrams: &[Datagram]) -> usize {
    datagrams.iter().map(|datagram| datagram.data.len()).sum()
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("config", &self.config)
            .field("server", &self.server)
            .field("connections", &self.connections.len())
            .field("incoming", &self.incoming.len())
            .finish_non_exhaustive()
    }
}
