//! Connections of the transport with real sessions.

use core::any::Any;
use core::net::SocketAddr;
use core::num::NonZeroU32;
use core::time::Duration;

use bluequic_core::{
    self as quic, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Event, Instant,
    StreamEvent, StreamId, VarInt,
};

use super::*;
use crate::{Random, ResetKey, TokenKey};

#[cfg(feature = "extended-key-update")]
mod extended;

const SERVER: &str = "198.51.100.1:443";
/// The addresses of the client's sockets, by [`quic::SocketId`].
const CLIENT: [&str; 2] = ["192.0.2.1:50000", "203.0.113.1:50000"];

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

pub(super) struct Host {
    endpoint: quic::Endpoint,
    pub(super) connection: Option<(ConnectionHandle, quic::Connection)>,
    pub(super) events: Vec<Event>,
    pub(super) received: Vec<u8>,
}

impl Host {
    fn conn(&mut self) -> &mut quic::Connection {
        &mut self.connection.as_mut().unwrap().1
    }
}

struct Packet {
    arrives: Instant,
    from_client: bool,
    /// Which socket of the client it is from or for.
    socket: usize,
    data: Vec<u8>,
}

/// Two endpoints whose datagrams all arrive, after ten milliseconds.
pub(super) struct Pair {
    pub(super) client: Host,
    pub(super) server: Host,
    client_transport: Arc<quic::TransportConfig>,
    pub(super) now: Instant,
    in_flight: Vec<Packet>,
    pub(super) retry: bool,
    /// The bytes the client sent from each socket.
    sent: [usize; 2],
}

impl Pair {
    pub(super) fn new(server: ServerConfig) -> Self {
        Self::with(Arc::new(server), |_| {})
    }

    /// Both sides have the same configuration of the transport.
    pub(super) fn with_transport(
        server: ServerConfig,
        transport: Arc<quic::TransportConfig>,
    ) -> Self {
        let mut pair = Self::with(Arc::new(server), |config| {
            config.transport = transport.clone();
        });
        pair.client_transport = transport;
        pair
    }

    pub(super) fn with(
        server: Arc<dyn ServerCrypto>,
        change: impl FnOnce(&mut quic::ServerConfig),
    ) -> Self {
        let provider = native::default_provider();
        let endpoint = |server| {
            let random = Arc::new(Random::new(&provider));
            let reset_key = Arc::new(ResetKey::new(&provider, &[1; 32]).unwrap());
            let config = quic::EndpointConfig::new(random, reset_key);
            Host {
                endpoint: quic::Endpoint::new(Arc::new(config), server),
                connection: None,
                events: Vec::new(),
                received: Vec::new(),
            }
        };
        let token_key = Arc::new(TokenKey::new(&provider, &[2; 32]).unwrap());
        let mut config = quic::ServerConfig::new(server, token_key);
        change(&mut config);
        Self {
            client: endpoint(None),
            server: endpoint(Some(Arc::new(config))),
            client_transport: Arc::default(),
            now: Instant::from_origin(Duration::from_secs(1)),
            in_flight: Vec::new(),
            retry: false,
            sent: [0; 2],
        }
    }

    fn connect(&mut self, client: &ClientConfig, name: &str) {
        let mut config = quic::ClientConfig::new(Arc::new(client.clone()));
        config.transport = self.client_transport.clone();
        self.connect_with(config, name);
    }

    pub(super) fn connect_with(&mut self, config: quic::ClientConfig, name: &str) {
        let endpoint = &mut self.client.endpoint;
        let connected = endpoint.connect(
            self.now,
            config,
            quic::SocketId::default(),
            address(SERVER),
            name,
        );
        self.client.connection = Some(connected.unwrap());
        self.client.events.clear();
    }

    pub(super) fn client(&mut self) -> &mut quic::Connection {
        self.client.conn()
    }

    pub(super) fn run(&mut self, time: Duration) {
        let end = self.now + time;
        loop {
            self.drive(true);
            self.drive(false);
            let hosts = [&self.client, &self.server];
            let connections = hosts.iter().filter_map(|host| host.connection.as_ref());
            let timeouts = connections.filter_map(|(_, connection)| connection.poll_timeout());
            let arrivals = self.in_flight.iter().map(|packet| packet.arrives);
            let Some(next) = timeouts.chain(arrivals).min().filter(|next| *next <= end) else {
                self.now = end;
                return;
            };
            self.now = self.now.max(next);
            let packets = self.in_flight.iter();
            let due = packets
                .take_while(|packet| packet.arrives <= self.now)
                .count();
            for packet in self.in_flight.drain(..due).collect::<Vec<_>>() {
                self.deliver(packet);
            }
            for host in [&mut self.client, &mut self.server] {
                if let Some((_, connection)) = &mut host.connection
                    && connection.poll_timeout().is_some_and(|at| at <= self.now)
                {
                    connection.handle_timeout(self.now);
                }
            }
        }
    }

    fn deliver(&mut self, packet: Packet) {
        let now = self.now;
        let mut local = quic::LocalAddress::default();
        let (host, from) = if packet.from_client {
            (&mut self.server, CLIENT[packet.socket])
        } else {
            local.socket = quic::SocketId(packet.socket as u64);
            (&mut self.client, SERVER)
        };
        let (endpoint, mut out) = (&mut host.endpoint, Vec::new());
        match endpoint.handle_datagram(now, address(from), local, None, &packet.data, &mut out) {
            Some(DatagramEvent::Connection(handle, event)) => {
                if let Some((current, connection)) = &mut host.connection
                    && *current == handle
                {
                    connection.handle_event(now, event);
                }
            }
            Some(DatagramEvent::Incoming(incoming)) if self.retry && incoming.may_retry() => {
                endpoint.retry(incoming, now, &mut out).unwrap();
                self.in_flight.push(Packet {
                    arrives: now,
                    from_client: !packet.from_client,
                    data: out,
                    ..packet
                });
            }
            Some(DatagramEvent::Incoming(incoming)) => {
                host.connection = Some(endpoint.accept(incoming, now).unwrap());
                host.events.clear();
            }
            Some(DatagramEvent::Response(_)) => self.in_flight.push(Packet {
                arrives: now,
                from_client: !packet.from_client,
                data: out,
                ..packet
            }),
            None => {}
        }
    }

    fn drive(&mut self, is_client: bool) {
        let host = if is_client {
            &mut self.client
        } else {
            &mut self.server
        };
        let Some((handle, connection)) = &mut host.connection else {
            return;
        };
        loop {
            while let Some(event) = connection.poll_endpoint_event() {
                if let Some(event) = host.endpoint.handle_event(*handle, event) {
                    connection.handle_event(self.now, event);
                }
            }
            while let Some(event) = connection.poll() {
                let mut readable = None;
                match &event {
                    Event::Stream(StreamEvent::Opened { dir }) => {
                        readable = connection.accept(*dir);
                    }
                    Event::Stream(StreamEvent::Readable { id }) => readable = Some(*id),
                    _ => {}
                }
                let mut buffer = vec![0; 100_000];
                while let Some(id) = readable
                    && let Ok(len @ 1..) = connection.read(id, &mut buffer)
                {
                    host.received.extend_from_slice(&buffer[..len]);
                }
                host.events.push(event);
            }
            let mut out = Vec::new();
            let Some(transmit) = connection.poll_transmit(self.now, &mut out, 1) else {
                return;
            };
            let socket = if is_client {
                let socket = transmit.socket.0 as usize;
                self.sent[socket] += out.len();
                socket
            } else {
                let client = |text: &&str| address(text) == transmit.destination;
                CLIENT.iter().position(client).unwrap()
            };
            self.in_flight.push(Packet {
                arrives: self.now + Duration::from_millis(10),
                from_client: is_client,
                socket,
                data: out,
            });
        }
    }
}

pub(super) fn write(connection: &mut quic::Connection, data: &[u8]) -> StreamId {
    let id = connection.open(Dir::Bidi).unwrap();
    assert_eq!(connection.write(id, data), Ok(data.len()));
    connection.finish(id).unwrap();
    id
}

#[test]
fn a_connection_carries_data_and_changes_its_keys() {
    let (client, server) = configs();
    let mut pair = Pair::new(server);
    pair.retry = true;
    pair.connect(&client, "localhost");
    pair.run(Duration::from_millis(200));
    for events in [&pair.client.events, &pair.server.events] {
        assert_eq!(events[..2], [Event::Connected, Event::HandshakeConfirmed]);
    }
    let now = pair.now;
    assert!(pair.client().update_keys(now));
    let data: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
    let id = write(pair.client(), &data);
    pair.run(Duration::from_secs(1));
    assert!(pair.server.received == data);
    let finished = Event::Stream(StreamEvent::Finished { id });
    assert!(pair.client.events.contains(&finished));

    let session: &dyn Any = pair.client().session();
    let session = session.downcast_ref::<TlsSession>().unwrap();
    assert_eq!(session.alpn_protocol(), Some(ALPN));
    let now = pair.now;
    pair.client().close(now, VarInt::from_u32(3), b"done");
    pair.run(Duration::from_millis(20));
    let lost = Event::Lost(ConnectionError::ClosedByApplication {
        code: VarInt::from_u32(3),
        reason: b"done".to_vec(),
    });
    assert_eq!(pair.server.events.last(), Some(&lost));
}

#[test]
fn a_resumed_connection_sends_early_data() {
    let (client, server) = zero_rtt_configs();
    let mut pair = Pair::new(server);
    for retry in [false, true] {
        pair.retry = false;
        pair.connect(&client, "localhost");
        pair.run(Duration::from_millis(200));
        pair.retry = retry;
        pair.connect(&client, "localhost");
        pair.server.received.clear();
        write(pair.client(), b"early");
        pair.run(Duration::from_millis(if retry { 30 } else { 10 }));
        assert_eq!(pair.server.received, b"early");
        pair.run(Duration::from_millis(200));
        assert_eq!(
            pair.client.events[..2],
            [Event::Connected, Event::HandshakeConfirmed]
        );
    }
}

pub(super) fn with_paths(max_paths: u32) -> Arc<quic::TransportConfig> {
    let mut transport = quic::TransportConfig::default();
    transport.max_paths = NonZeroU32::new(max_paths);
    Arc::new(transport)
}

/// Opens a path from the client's second socket and sends data both ways.
pub(super) fn use_second_path(pair: &mut Pair) {
    assert!(pair.client().is_multipath());
    let (now, mut local) = (pair.now, quic::LocalAddress::default());
    local.socket = quic::SocketId(1);
    let opened = pair.client().open_path(now, local, address(SERVER));
    let id = opened.unwrap();
    pair.run(Duration::from_millis(100));
    let opened = Event::Path(quic::PathEvent::Opened { id });
    assert!(pair.client.events.contains(&opened) && pair.server.events.contains(&opened));

    let data: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
    // The second time with other keys.
    for updates_keys in [false, true] {
        let now = pair.now;
        assert!(!updates_keys || pair.client().update_keys(now));
        pair.sent = [0; 2];
        for host in [&mut pair.client, &mut pair.server] {
            host.received.clear();
            write(host.conn(), &data);
        }
        pair.run(Duration::from_secs(1));
        assert!(pair.client.received == data && pair.server.received == data);
        assert!(
            pair.sent.iter().all(|sent| *sent > 20_000),
            "{:?}",
            pair.sent
        );
    }
    for host in [&pair.client, &pair.server] {
        let is_lost = |event: &Event| matches!(event, Event::Lost(_));
        assert!(!host.events.iter().any(is_lost), "{:?}", host.events);
    }
}

/// RFC 10069, with the nonce of its §2.4.
#[test]
fn a_connection_uses_several_paths() {
    let (client, server) = configs();
    let mut pair = Pair::with_transport(server, with_paths(2));
    pair.connect(&client, "localhost");
    pair.run(Duration::from_millis(200));
    use_second_path(&mut pair);
}

#[test]
fn a_resumed_connection_uses_several_paths() {
    let (client, server) = zero_rtt_configs();
    let mut pair = Pair::with_transport(server, with_paths(2));
    pair.connect(&client, "localhost");
    pair.run(Duration::from_millis(200));
    pair.connect(&client, "localhost");
    pair.server.received.clear();
    write(pair.client(), b"early");
    pair.run(Duration::from_millis(10));
    assert_eq!(pair.server.received, b"early");
    pair.run(Duration::from_millis(200));
    use_second_path(&mut pair);
}

/// What an earlier connection negotiated does not count (RFC 10069 §2.1).
#[test]
fn a_resumed_connection_needs_a_new_offer_of_paths() {
    let (client, server) = zero_rtt_configs();
    let mut before = Pair::with_transport(server.clone(), with_paths(2));
    before.connect(&client, "localhost");
    before.run(Duration::from_millis(200));
    assert!(before.client().is_multipath());

    // The server offers none any more.
    let mut pair = Pair::new(server);
    pair.client_transport = with_paths(2);
    pair.connect(&client, "localhost");
    write(pair.client(), b"early");
    pair.run(Duration::from_millis(200));
    assert_eq!(pair.server.received, b"early");
    let session: &dyn Any = pair.client().session();
    let session = session.downcast_ref::<TlsSession>().unwrap();
    assert_eq!(session.zero_rtt_accepted(), Some(true));
    assert!(!pair.client().is_multipath());
}

#[test]
fn a_certificate_for_another_name_is_refused() {
    let (client, server) = configs();
    let mut pair = Pair::new(server);
    pair.connect(&client, "other.test");
    pair.run(Duration::from_millis(100));
    let is_refusal = |error: &TransportError| {
        assert_eq!(error.code, alert(AlertDescription::BadCertificate));
        true
    };
    assert!(matches!(
        &pair.client.events[..],
        [Event::Lost(ConnectionError::Transport(error))] if is_refusal(error)
    ));
    assert!(matches!(
        &pair.server.events[..],
        [Event::Lost(ConnectionError::ClosedByPeer(error))] if is_refusal(error)
    ));
}
