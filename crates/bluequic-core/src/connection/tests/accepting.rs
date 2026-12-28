//! The time between accepting a client and answering it.

use super::*;
use crate::datagram::Transmit;

/// An endpoint with clients that wait for its decision.
struct Server {
    endpoint: Endpoint,
    now: Instant,
}

impl Server {
    fn new(config: ServerConfig) -> Self {
        Self {
            endpoint: Endpoint::new(Arc::new(endpoint_config(2)), Some(Arc::new(config))),
            now: Instant::from_origin(ms(1000)),
        }
    }

    fn deliver(&mut self, port: u16, data: &[u8]) -> Option<DatagramEvent> {
        let from = SocketAddr::new(address(CLIENT).ip(), port);
        let mut out = Vec::new();
        self.endpoint.handle_datagram(
            self.now,
            from,
            LocalAddress::default(),
            None,
            data,
            &mut out,
        )
    }

    /// Accepts a client that sent these datagrams.
    fn accept(&mut self, port: u16, datagrams: &[Vec<u8>]) -> (ConnectionHandle, Connection) {
        let (first, more) = datagrams.split_first().unwrap();
        let event = self.deliver(port, first);
        let Some(DatagramEvent::Incoming(incoming)) = event else {
            panic!("{event:?}");
        };
        for datagram in more {
            assert!(self.deliver(port, datagram).is_none());
        }
        self.endpoint.accept(incoming, self.now).unwrap()
    }

    /// Whether the endpoint lets another client wait.
    fn has_room(&mut self, port: u16, data: &[u8]) -> bool {
        match self.deliver(port, data) {
            Some(DatagramEvent::Incoming(incoming)) => {
                self.endpoint.ignore(incoming);
                true
            }
            Some(DatagramEvent::Response(_)) => false,
            event => panic!("{event:?}"),
        }
    }

    /// Hands all events of a connection to the endpoint.
    fn settle(&mut self, handle: ConnectionHandle, connection: &mut Connection) {
        while let Some(event) = connection.poll_endpoint_event() {
            if let Some(event) = self.endpoint.handle_event(handle, event) {
                connection.handle_event(self.now, event);
            }
        }
    }
}

fn transmit(connection: &mut Connection, now: Instant) -> Option<(Transmit, Vec<u8>)> {
    let mut out = Vec::new();
    let transmit = connection.poll_transmit(now, &mut out, 1)?;
    Some((transmit, out))
}

/// The first datagrams of a client with this configuration, which writes
/// `early` bytes at once.
fn first_datagrams(config: ClientConfig, early: usize) -> Vec<Vec<u8>> {
    let mut network = Network::new(server_config());
    network.connect(config);
    if early > 0 {
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(early));
    }
    let now = network.now;
    let datagrams = core::iter::from_fn(|| transmit(network.client.conn(), now));
    datagrams.map(|(_, data)| data).collect()
}

fn has_read_hello(connection: &Connection) -> bool {
    connection.session().peer_transport_parameters().is_some()
}

#[test]
fn accepting_a_client_leaves_tls_to_the_connection() {
    let mut server = Server::new(server_config());
    let now = server.now;
    let (_, mut connection) = server.accept(1, &first_datagrams(client_config(), 0));
    assert!(!has_read_hello(&connection) && !connection.is_closed());
    // Nothing to send yet, not even an acknowledgment, but something to do.
    assert!(transmit(&mut connection, now).is_none());
    assert_eq!(connection.open(Dir::Uni), None);
    assert!(connection.poll_timeout().unwrap() <= now);

    connection.handle_timeout(now);
    assert!(has_read_hello(&connection));
    let available = Event::Stream(StreamEvent::Available { dir: Dir::Uni });
    assert_eq!(connection.poll(), Some(available));
    assert!(connection.open(Dir::Uni).is_some());
    let (sent, _) = transmit(&mut connection, now).unwrap();
    assert_eq!(sent.size, 1200);
    assert!(connection.poll_timeout().unwrap() > now);
}

/// Whichever call comes first, the ClientHello is read before anything else.
#[test]
fn a_handshake_starts_with_any_input() {
    let mut server = Server::new(server_config());
    let now = server.now;
    let first = first_datagrams(client_config(), 0);
    let (_, mut connection) = server.accept(1, &first);
    let event = server.deliver(1, &first[0]);
    let Some(DatagramEvent::Connection(_, event)) = event else {
        panic!("{event:?}");
    };
    connection.handle_event(now, event);
    assert!(has_read_hello(&connection));

    let (_, mut connection) = server.accept(2, &first);
    connection.resume_handshake(now);
    assert!(has_read_hello(&connection));
}

#[test]
fn early_data_that_waited_is_read_after_the_hello() {
    let (config, client, _) = handshake::zero_rtt_configs();
    let datagrams = first_datagrams(client, 10_000);
    assert!(datagrams.len() > 5, "{}", datagrams.len());
    let mut server = Server::new(config);
    let (_, mut connection) = server.accept(1, &datagrams);
    assert_eq!(connection.accept(Dir::Bidi), None);
    connection.handle_timeout(server.now);
    let id = connection.accept(Dir::Bidi).unwrap();
    let mut data = vec![0; 20_000];
    let len = connection.read(id, &mut data).unwrap();
    assert_eq!(data[..len], pattern(10_000));
}

/// Accepting is cheap, so it must not get around the limit on clients that
/// cost memory before they are answered.
#[test]
fn accepted_clients_count_until_their_handshake_starts() {
    let mut config = server_config();
    config.max_incoming = 2;
    let mut server = Server::new(config);
    let now = server.now;
    let first = first_datagrams(client_config(), 0);
    // The first one sent its packet twice.
    let twice = [first.clone(), first.clone()].concat();
    let (handle, mut connection) = server.accept(1, &twice);
    let (other_handle, mut other) = server.accept(2, &first);
    assert_eq!(server.endpoint.waiting_bytes(), 3 * 1200);
    assert!(!server.has_room(3, &first[0]));

    connection.handle_timeout(now);
    server.settle(handle, &mut connection);
    assert_eq!(server.endpoint.waiting_bytes(), 1200);
    assert!(server.has_room(3, &first[0]));

    // One that is closed before never starts.
    other.close(now, VarInt::from_u32(7), b"no");
    server.settle(other_handle, &mut other);
    assert_eq!(server.endpoint.waiting_bytes(), 0);
    assert!(!has_read_hello(&other));
    let (sent, _) = transmit(&mut other, now).unwrap();
    assert!(sent.size > 0);
    let end = other.poll_timeout().unwrap();
    other.handle_timeout(end);
    server.settle(other_handle, &mut other);
    assert!(!has_read_hello(&other));
    assert_eq!(server.endpoint.connection_count(), 1);
}
