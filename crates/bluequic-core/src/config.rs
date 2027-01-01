//! What an endpoint and its connections are configured with.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::net::{SocketAddrV4, SocketAddrV6};
use core::num::NonZeroU32;
use core::time::Duration;

#[cfg(feature = "ack-frequency")]
use crate::ack_frequency::AckFrequencyConfig;
use crate::codec::VarInt;
use crate::crypto::{AddressTokenKey, ClientCrypto, RandomSource, ResetTokenKey, ServerCrypto};
#[cfg(feature = "receive-timestamps")]
use crate::receive_timestamps::ReceiveTimestampsConfig;
use crate::types::Version;

/// The configuration of an endpoint, whether it is a client, a server or both.
#[derive(Clone)]
#[non_exhaustive]
pub struct EndpointConfig {
    /// The source of everything that an attacker must not predict.
    pub random: Arc<dyn RandomSource>,
    /// The key of stateless reset tokens. If it stays the same after a
    /// restart, the endpoint can end connections it knows nothing of any more
    /// (RFC 9000 §10.3).
    pub reset_key: Arc<dyn ResetTokenKey>,
    /// The length of the connection IDs this endpoint issues, at most 20. They
    /// are random unless [`Endpoint::set_connection_ids`] says otherwise.
    ///
    /// [`Endpoint::set_connection_ids`]: crate::Endpoint::set_connection_ids
    ///
    /// With zero, connections are told apart by the address of the peer: an
    /// endpoint has one connection to each server, and the connection does
    /// not survive a change of the server's address. An endpoint that accepts
    /// connections uses at least 8 bytes. The default is 8.
    pub connection_id_len: usize,
    /// The largest UDP payload the endpoint can receive, at least 1200. The
    /// default is 1472, what fits into an Ethernet frame with IPv4.
    pub max_udp_payload_size: u16,
    /// Whether and how to log what the connections do, see
    /// [`qlog`](crate::qlog). The default is `None`.
    #[cfg(feature = "qlog")]
    pub qlog: Option<crate::qlog::Config>,
}

impl EndpointConfig {
    /// The default configuration with this randomness and key.
    pub fn new(random: Arc<dyn RandomSource>, reset_key: Arc<dyn ResetTokenKey>) -> Self {
        Self {
            random,
            reset_key,
            connection_id_len: 8,
            max_udp_payload_size: 1472,
            #[cfg(feature = "qlog")]
            qlog: None,
        }
    }
}

impl fmt::Debug for EndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointConfig")
            .field("connection_id_len", &self.connection_id_len)
            .field("max_udp_payload_size", &self.max_udp_payload_size)
            .finish_non_exhaustive()
    }
}

/// How a connection finds out how much the network can carry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CongestionControl {
    /// The algorithm of RFC 9002 §7, which resembles TCP NewReno.
    NewReno,
    /// CUBIC (RFC 9438), which uses fast paths with long round trips better
    /// and is as fast as NewReno on others. It is the default.
    #[default]
    Cubic,
    /// BBR version 3 (draft-ietf-ccwg-bbr-07), an experiment. It estimates the
    /// rate of the network and sends that fast. The queues that it causes are
    /// short, and random losses slow it down less than the others.
    #[cfg(feature = "bbr")]
    Bbr,
}

/// How connections behave. Both sides have one; most values are this
/// endpoint's own and need not match those of the peer.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TransportConfig {
    /// After how much time without a packet from the peer a connection is
    /// lost. The lower value of both endpoints counts. `None` leaves it to the
    /// peer; if the peer has none either, a connection to a peer that is gone
    /// stays forever. The default is 30 seconds.
    pub max_idle_timeout: Option<Duration>,
    /// If set, a connection sends something after this much silence, so that
    /// it does not time out. It must be well below the idle timeout.
    pub keep_alive_interval: Option<Duration>,
    /// How many bidirectional streams the peer may have open. A peer can
    /// make this endpoint keep state for as many at once. The default is 100.
    pub max_concurrent_bidi_streams: VarInt,
    /// How many unidirectional streams the peer may have open. The default is
    /// 100.
    pub max_concurrent_uni_streams: VarInt,
    /// How many bytes of a stream may wait for the application. Together with
    /// the round-trip time it limits the rate of a stream. The default is
    /// 1 MiB.
    pub stream_receive_window: VarInt,
    /// How many bytes of all streams may wait for the application. The default
    /// is 8 MiB.
    pub receive_window: VarInt,
    /// How many bytes written to streams are kept until the peer acknowledges
    /// them. The default is 8 MiB.
    pub send_window: u64,
    /// The round-trip time to assume before it is measured. The default is
    /// the 333 ms of RFC 9002.
    pub initial_rtt: Option<Duration>,
    /// The largest UDP payload to look for on a path (RFC 9000 §14.3), or
    /// `None` to stay at 1200 bytes.
    ///
    /// It must be `None` if the I/O layer cannot forbid that IP packets are
    /// fragmented. The default is 1452, what fits into an Ethernet frame with
    /// IPv6.
    pub mtu_discovery: Option<u16>,
    /// Whether to take part in the spin bit, from which observers on the path
    /// learn the round-trip time if both endpoints do (RFC 9000 §17.4, RFC 9312
    /// §3.8.2). One path in eight has no part in it nevertheless, chosen at
    /// random. The default is `false`: what the network sees then is random.
    pub spin_bit: bool,
    /// Whether to mark packets for explicit congestion notification while the
    /// path supports it. The default is `true`.
    pub ecn: bool,
    /// The congestion control algorithm.
    pub congestion_control: CongestionControl,
    /// If set, a connection that negotiated Extended Key Update starts an
    /// exchange for new keys once the current ones are this old, and at least
    /// one probe timeout. It starts
    /// later if the peer has not acknowledged the current keys for three probe
    /// timeouts. An exchange counts as activity: with less than the idle
    /// timeout, the connection does not time out while the peer is there.
    ///
    /// By default a connection starts one only when its keys near their usage
    /// limit, or when [`Connection::update_keys`] asks for it.
    ///
    /// [`Connection::update_keys`]: crate::Connection::update_keys
    #[cfg(feature = "extended-key-update")]
    pub extended_key_update_interval: Option<Duration>,
    /// How much time has to pass between two exchanges that the peer starts.
    /// This bounds the computations it can ask for. An earlier request waits,
    /// with everything the peer's TLS session sends after it, and does not
    /// keep the connection from timing out. The default is one second.
    #[cfg(feature = "extended-key-update")]
    pub extended_key_update_spacing: Duration,
    /// The shortest delay of acknowledgments that the peer may ask for. This
    /// offers the ACK Frequency extension to the peer; `None` does not.
    ///
    /// It should be no shorter than what the timers of the I/O layer can do.
    /// Values above 25 ms, the longest delay without the extension, count as
    /// 25 ms. The default is 1 ms.
    #[cfg(feature = "ack-frequency")]
    pub min_ack_delay: Option<Duration>,
    /// What to ask of the acknowledgments of a peer that offers the ACK
    /// Frequency extension. `None`, the default, asks for nothing.
    /// [`Connection::set_ack_frequency`](crate::Connection::set_ack_frequency)
    /// changes it later.
    #[cfg(feature = "ack-frequency")]
    pub ack_frequency: Option<AckFrequencyConfig>,
    /// Whether and how to ask the peer when it received packets, with the
    /// Receive Timestamps extension. The answers come from
    /// [`Connection::poll_receive_timestamp`](crate::Connection::poll_receive_timestamp).
    /// The default is `None`.
    #[cfg(feature = "receive-timestamps")]
    pub receive_timestamps: Option<ReceiveTimestampsConfig>,
    /// Whether to tell a peer that asks when this endpoint received its
    /// packets. The default is `true`.
    #[cfg(feature = "receive-timestamps")]
    pub report_receive_timestamps: bool,
    /// How many bytes of received datagrams may wait for the application
    /// (RFC 9221), or zero to receive none. Nothing slows down the peer: if
    /// they are more, the oldest are dropped, but never the newest one. Each
    /// counts 32 bytes more than its content. The peer learns this size as
    /// the limit for a whole frame, so a datagram can be a few bytes less,
    /// and at most what fits into a packet. The default is zero.
    ///
    /// Sending does not need it; there the configuration of the peer counts.
    pub datagram_receive_buffer: usize,
    /// How many bytes of datagrams may wait to be sent, counted in the same
    /// way. The default is 1 MiB.
    pub datagram_send_buffer: usize,
    /// Whether the peer may reset a stream and still have its beginning
    /// delivered (draft-ietf-quic-reliable-stream-reset). Reading such a
    /// stream gives that part before [`ReadError::Reset`]. The default is
    /// `true`.
    ///
    /// Sending does not need it; there the configuration of the peer counts.
    ///
    /// [`ReadError::Reset`]: crate::ReadError::Reset
    pub reset_stream_at: bool,
    /// Whether to take packets with any value of the QUIC bit, the second
    /// highest bit of the first byte, and to send them to a peer that takes
    /// them too (RFC 9287). Otherwise the bit is always 1. The default is
    /// `true`.
    ///
    /// It has to be `false` if something tells QUIC from other protocols by
    /// this bit, such as an application that uses the same socket for several.
    /// A server that turns it off may miss packets of clients that still
    /// remember it, for up to seven days.
    pub grease_quic_bit: bool,
    /// How many paths the connection may have at a time (RFC 10069). `None`,
    /// the default, keeps to one path and does not offer the extension to the
    /// peer; `Some(1)` offers it, so that the peer can prepare for more. More
    /// than 64 count as 64.
    ///
    /// This endpoint keeps separate packet numbers, connection IDs and
    /// congestion control for each path, so the number bounds the memory that a
    /// peer can take. The endpoint must use connection IDs. If the TLS
    /// configuration does not
    /// [support it](crate::crypto::InitialCrypto::supports_multipath), this has
    /// no effect.
    pub max_paths: Option<NonZeroU32>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            max_idle_timeout: Some(Duration::from_secs(30)),
            keep_alive_interval: None,
            max_concurrent_bidi_streams: VarInt::from_u32(100),
            max_concurrent_uni_streams: VarInt::from_u32(100),
            stream_receive_window: VarInt::from_u32(1 << 20),
            receive_window: VarInt::from_u32(8 << 20),
            send_window: 8 << 20,
            initial_rtt: None,
            mtu_discovery: Some(1452),
            spin_bit: false,
            ecn: true,
            congestion_control: CongestionControl::default(),
            #[cfg(feature = "extended-key-update")]
            extended_key_update_interval: None,
            #[cfg(feature = "extended-key-update")]
            extended_key_update_spacing: Duration::from_secs(1),
            max_paths: None,
            #[cfg(feature = "ack-frequency")]
            min_ack_delay: Some(Duration::from_millis(1)),
            #[cfg(feature = "ack-frequency")]
            ack_frequency: None,
            #[cfg(feature = "receive-timestamps")]
            receive_timestamps: None,
            #[cfg(feature = "receive-timestamps")]
            report_receive_timestamps: true,
            datagram_receive_buffer: 0,
            datagram_send_buffer: 1 << 20,
            reset_stream_at: true,
            grease_quic_bit: true,
        }
    }
}

/// The versions of QUIC that a server uses, in the terms of RFC 9368 §5.
///
/// Where several servers share an address, a version is added in three steps,
/// each of which has to reach all servers a while before the next one starts:
/// first to [`acceptable`](Self::acceptable), then to
/// [`offered`](Self::offered), then to [`deployed`](Self::deployed). It is
/// removed in the opposite order. Otherwise clients take the difference
/// between two servers for an attack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerVersions {
    /// The versions this server accepts connections in, by descending
    /// preference. A client that starts in one of them and has a better one that
    /// is compatible gets the better one (RFC 9368 §2.3).
    pub acceptable: Vec<Version>,
    /// The versions this server names to a client whose version it does not
    /// accept. Those that are not [`acceptable`](Self::acceptable) have no
    /// effect.
    pub offered: Vec<Version>,
    /// The versions that every server of the deployment uses. Clients learn
    /// them in the handshake and check that nobody made them take a worse one.
    /// Those that are not [`acceptable`](Self::acceptable) have no effect.
    pub deployed: Vec<Version>,
}

impl ServerVersions {
    /// The versions, by descending preference, of a server that is alone or
    /// has the same ones as all others.
    pub fn new(versions: &[Version]) -> Self {
        Self {
            acceptable: versions.to_vec(),
            offered: versions.to_vec(),
            deployed: versions.to_vec(),
        }
    }
}

/// The configuration of an endpoint that accepts connections.
#[derive(Clone)]
#[non_exhaustive]
pub struct ServerConfig {
    /// The TLS configuration.
    pub crypto: Arc<dyn ServerCrypto>,
    /// The key of address validation tokens. Servers that share an address
    /// share it, and it must outlive the tokens.
    pub token_key: Arc<dyn AddressTokenKey>,
    /// The versions of QUIC. Those that the transport or the TLS configuration
    /// does not implement have no effect. The default is version 1.
    pub versions: ServerVersions,
    /// How connections behave.
    pub transport: Arc<TransportConfig>,
    /// The Unix time at the origin of the [`Instant`]s this endpoint gets.
    /// Tokens carry the time of day, so that they are of use after a restart
    /// and to other servers. With the default of zero they are not.
    ///
    /// [`Instant`]: crate::Instant
    pub unix_time_of_origin: Duration,
    /// How long a client may take to answer a Retry. The default is 15
    /// seconds.
    pub retry_token_lifetime: Duration,
    /// How long a client can use a token from an earlier connection. The
    /// default is one week.
    pub token_lifetime: Duration,
    /// How many such tokens a client gets when its address is validated. The
    /// default is 2.
    pub tokens_per_connection: u32,
    /// Whether clients may change their address, on purpose or because a NAT
    /// does. The default is `true`. With a preferred address, `false` has no
    /// effect if the I/O layer does not report local addresses.
    pub migration: bool,
    /// The addresses clients should move to after the handshake (RFC 9000
    /// §9.6). The endpoint must receive datagrams for them. A client that
    /// moved there may change its own address even if `migration` is `false`,
    /// so the endpoint must be able to tell the addresses apart then, by the
    /// socket or by the local address. A NAT that sends both to one address
    /// takes that from it, and clients that move are lost.
    /// The default is none.
    pub preferred_address: (Option<SocketAddrV4>, Option<SocketAddrV6>),
    /// How many connection attempts may wait: for the application's decision,
    /// and once accepted, until the endpoint hears that their connection
    /// started the handshake. This bounds the server's signatures that wait to
    /// be computed. More are refused. The default is 4096.
    pub max_incoming: usize,
}

impl ServerConfig {
    /// The default configuration with this TLS configuration and key.
    pub fn new(crypto: Arc<dyn ServerCrypto>, token_key: Arc<dyn AddressTokenKey>) -> Self {
        Self {
            crypto,
            token_key,
            versions: ServerVersions::new(&[Version::V1]),
            transport: Arc::default(),
            unix_time_of_origin: Duration::ZERO,
            retry_token_lifetime: Duration::from_secs(15),
            token_lifetime: Duration::from_secs(7 * 24 * 60 * 60),
            tokens_per_connection: 2,
            migration: true,
            preferred_address: (None, None),
            max_incoming: 4096,
        }
    }

    /// Those of these versions that a connection can use. A client must not hear
    /// of others: it would take the difference for an attack.
    pub(crate) fn accepted(&self, versions: &[Version]) -> Vec<Version> {
        let versions = versions.iter().copied();
        versions.filter(|version| self.accepts(*version)).collect()
    }

    /// Whether a connection can use this version.
    pub(crate) fn accepts(&self, version: Version) -> bool {
        self.versions.acceptable.contains(&version) && self.implements(version)
    }

    /// Whether a client that started in this version may get another one.
    pub(crate) fn may_change_from(&self, version: Version) -> bool {
        let mut others = self.versions.acceptable.iter();
        others.any(|other| {
            *other != version && version.is_compatible_with(*other) && self.implements(*other)
        })
    }

    /// Whether the transport and TLS have this version.
    fn implements(&self, version: Version) -> bool {
        version.is_supported() && self.crypto.supports_version(version)
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("versions", &self.versions)
            .field("transport", &self.transport)
            .field("migration", &self.migration)
            .field("preferred_address", &self.preferred_address)
            .finish_non_exhaustive()
    }
}

/// The configuration of an outgoing connection.
#[derive(Clone)]
#[non_exhaustive]
pub struct ClientConfig {
    /// The TLS configuration.
    pub crypto: Arc<dyn ClientCrypto>,
    /// The versions of QUIC to use, by descending preference. The server
    /// decides among them if they are compatible with the
    /// [first one](Self::first_version). The transport and
    /// the TLS configuration must implement them all. The default is version 1.
    ///
    /// [Reserved](Version::is_reserved) versions may be among them. They are
    /// never used; they keep servers from relying on the versions they know.
    pub versions: Vec<Version>,
    /// The version to start in, which must be one of
    /// [`versions`](Self::versions). The default is version 1.
    ///
    /// If a server does not have it, the client starts again in the best version
    /// that both have. That costs a round trip, so the best one is
    /// that which most servers have, not the preferred one (RFC 9368 §2.5).
    pub first_version: Version,
    /// How the connection behaves.
    pub transport: Arc<TransportConfig>,
    /// A token from [`Event::NewToken`] of an earlier connection to the same
    /// server. It can save a round trip. Using a token twice lets observers
    /// link the connections (RFC 9000 §8.1.3).
    ///
    /// It is of use only if [`first_version`](Self::first_version) is the
    /// version of QUIC that the earlier connection had in the end, which the
    /// token tells (RFC 9369 §5).
    ///
    /// [`Event::NewToken`]: crate::Event::NewToken
    pub token: Vec<u8>,
}

impl ClientConfig {
    /// The default configuration with this TLS configuration.
    pub fn new(crypto: Arc<dyn ClientCrypto>) -> Self {
        Self {
            crypto,
            versions: alloc::vec![Version::V1],
            first_version: Version::V1,
            transport: Arc::default(),
            token: Vec::new(),
        }
    }

    /// A version that makes the configuration unusable.
    pub(crate) fn unusable_version(&self) -> Option<Version> {
        let is_usable =
            |version: Version| version.is_supported() && self.crypto.supports_version(version);
        if !self.versions.contains(&self.first_version) || !is_usable(self.first_version) {
            return Some(self.first_version);
        }
        let mut versions = self.versions.iter().copied();
        versions.find(|version| !version.is_reserved() && !is_usable(*version))
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("versions", &self.versions)
            .field("first_version", &self.first_version)
            .field("transport", &self.transport)
            .field("has_token", &!self.token.is_empty())
            .finish_non_exhaustive()
    }
}
