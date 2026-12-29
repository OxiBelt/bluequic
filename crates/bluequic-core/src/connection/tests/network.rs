//! The simulation.

use super::*;
use crate::datagram::{LocalAddress, SocketId, Transmit};

/// What the server does with a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Accept,
    /// Retry if possible, then accept.
    Retry,
    Refuse,
    Ignore,
}

pub(super) struct Packet {
    pub(super) arrives: Instant,
    pub(super) from: SocketAddr,
    pub(super) to: SocketAddr,
    pub(super) ecn: Option<EcnCodepoint>,
    pub(super) data: Vec<u8>,
}

/// An endpoint with its connections.
pub(super) struct Host {
    pub(super) endpoint: Endpoint,
    pub(super) connections: BTreeMap<ConnectionHandle, Connection>,
    pub(super) events: Vec<Event>,
    pub(super) decision: Decision,
    pub(super) validated: Vec<bool>,
    pub(super) errors: Vec<ConnectionError>,
    /// Data that arrived on streams, and whether its end did.
    pub(super) received: BTreeMap<StreamId, (Vec<u8>, bool)>,
    /// Data to write once the stream takes it.
    to_write: BTreeMap<StreamId, Vec<u8>>,
}

impl Host {
    fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            connections: BTreeMap::new(),
            events: Vec::new(),
            decision: Decision::Accept,
            validated: Vec::new(),
            errors: Vec::new(),
            received: BTreeMap::new(),
            to_write: BTreeMap::new(),
        }
    }

    /// The only connection.
    pub(super) fn conn(&mut self) -> &mut Connection {
        assert_eq!(self.connections.len(), 1);
        self.connections.values_mut().next().unwrap()
    }

    /// Writes data and the end of a stream as far as possible, and the rest
    /// later.
    pub(super) fn send(&mut self, id: StreamId, data: Vec<u8>) {
        self.to_write.insert(id, data);
        self.write(id);
    }

    fn write(&mut self, id: StreamId) {
        let Some(mut data) = self.to_write.remove(&id) else {
            return;
        };
        let connection = self.connections.values_mut().next_back().unwrap();
        let mut written = 0;
        while written < data.len() {
            match connection.write(id, &data[written..]) {
                Ok(len) => written += len,
                Err(WriteError::Blocked) => {
                    data.drain(..written);
                    self.to_write.insert(id, data);
                    return;
                }
                Err(_) => return,
            }
        }
        connection.finish(id).unwrap();
    }

    fn on_event(&mut self, handle: ConnectionHandle, event: Event) {
        let connection = self.connections.get_mut(&handle).unwrap();
        let (mut readable, mut writable) = (None, None);
        match event {
            Event::Stream(StreamEvent::Opened { dir }) => {
                while let Some(id) = connection.accept(dir) {
                    self.received.insert(id, (Vec::new(), false));
                }
            }
            Event::Stream(StreamEvent::Readable { id }) => readable = Some(id),
            Event::Stream(StreamEvent::Writable { id }) => writable = Some(id),
            _ => {}
        }
        if let Some(id) = readable {
            let (data, is_done) = self.received.entry(id).or_default();
            let mut buffer = vec![0; 5000];
            loop {
                match connection.read(id, &mut buffer) {
                    Ok(0) => {
                        *is_done = true;
                        break;
                    }
                    Ok(len) => data.extend_from_slice(&buffer[..len]),
                    Err(_) => break,
                }
            }
        }
        if let Some(id) = writable {
            self.write(id);
        }
        self.events.push(event);
    }

    pub(super) fn is_lost(&self) -> Option<&ConnectionError> {
        self.events.iter().find_map(|event| match event {
            Event::Lost(error) => Some(error),
            _ => None,
        })
    }
}

/// What happens to a datagram on the way.
type Fate<'a> = dyn FnMut(&mut Packet) -> bool + 'a;

pub(super) struct Network {
    pub(super) now: Instant,
    pub(super) client: Host,
    pub(super) server: Host,
    pub(super) latency: Duration,
    /// Larger datagrams do not arrive.
    pub(super) mtu: usize,
    /// How much of a larger datagram the router sends back, if it does.
    pub(super) quoted: Option<usize>,
    /// Larger datagrams do not even leave the host.
    pub(super) interface_mtu: usize,
    in_flight: Vec<Packet>,
    /// The address of the client as the server sees it.
    pub(super) client_address: SocketAddr,
    /// The addresses of further sockets, from [`SocketId`] 1 on. These do not
    /// tell to which address a datagram went.
    pub(super) client_sockets: Vec<SocketAddr>,
    pub(super) server_sockets: Vec<SocketAddr>,
    /// How many datagrams the client and the server sent, and the bytes.
    pub(super) sent: [(usize, usize); 2],
    pub(super) max_datagrams: usize,
    pub(super) segments: usize,
}

impl Network {
    pub(super) fn new(server_config: ServerConfig) -> Self {
        Self::with(endpoint_config(1), endpoint_config(2), Some(server_config))
    }

    pub(super) fn with(
        client: EndpointConfig,
        server: EndpointConfig,
        server_config: Option<ServerConfig>,
    ) -> Self {
        let client = Endpoint::new(Arc::new(client), None);
        let server = Endpoint::new(Arc::new(server), server_config.map(Arc::new));
        Self {
            now: Instant::from_origin(ms(1000)),
            client: Host::new(client),
            server: Host::new(server),
            latency: ms(10),
            mtu: 1500,
            quoted: None,
            interface_mtu: usize::MAX,
            in_flight: Vec::new(),
            client_address: address(CLIENT),
            client_sockets: Vec::new(),
            server_sockets: Vec::new(),
            sent: [(0, 0); 2],
            max_datagrams: 1,
            segments: 0,
        }
    }

    pub(super) fn connect(&mut self, config: ClientConfig) -> ConnectionHandle {
        let (socket, remote) = (SocketId::default(), address(SERVER));
        let endpoint = &mut self.client.endpoint;
        let result = endpoint.connect(self.now, config, socket, remote, "server.test");
        let (handle, connection) = result.unwrap();
        self.client.connections.insert(handle, connection);
        handle
    }

    /// Two endpoints with a confirmed connection.
    pub(super) fn connected(server: ServerConfig, client: ClientConfig) -> Self {
        let mut network = Self::new(server);
        network.connect(client);
        network.run(ms(200));
        assert_eq!(
            network.client.events[..2],
            [Event::Connected, Event::HandshakeConfirmed]
        );
        assert_eq!(
            network.server.events[..2],
            [Event::Connected, Event::HandshakeConfirmed]
        );
        network
    }

    pub(super) fn run(&mut self, time: Duration) {
        self.run_with(time, &mut |_| true);
    }

    /// Runs for some time. `fate` can change a datagram or lose it.
    pub(super) fn run_with(&mut self, time: Duration, fate: &mut Fate<'_>) {
        let end = self.now + time;
        self.run_until(end, fate, &mut |_| false);
        self.now = end;
    }

    /// Runs until `is_done` or `end`, and returns whether it is done.
    pub(super) fn run_until(
        &mut self,
        end: Instant,
        fate: &mut Fate<'_>,
        is_done: &mut dyn FnMut(&mut Self) -> bool,
    ) -> bool {
        let mut steps = 0;
        loop {
            self.drive(true, fate);
            self.drive(false, fate);
            if is_done(self) {
                return true;
            }
            let hosts = [&self.client, &self.server];
            let connections = hosts.iter().flat_map(|host| host.connections.values());
            let timeouts = connections.filter_map(Connection::poll_timeout);
            let arrivals = self.in_flight.iter().map(|packet| packet.arrives);
            let Some(next) = timeouts.chain(arrivals).min().filter(|next| *next <= end) else {
                return false;
            };
            // Timers may be due at once, but time must go on.
            steps = if next <= self.now { steps + 1 } else { 0 };
            assert!(
                steps < 100,
                "a timer stays due: {:?}",
                self.client.connections
            );
            self.now = self.now.max(next);
            self.deliver();
            for host in [&mut self.client, &mut self.server] {
                for connection in host.connections.values_mut() {
                    if connection.poll_timeout().is_some_and(|at| at <= self.now) {
                        connection.handle_timeout(self.now);
                    }
                }
            }
        }
    }

    fn deliver(&mut self) {
        let now = self.now;
        let (due, later) = core::mem::take(&mut self.in_flight)
            .into_iter()
            .partition(|packet| packet.arrives <= now);
        self.in_flight = later;
        for packet in due {
            self.deliver_packet(packet);
        }
    }

    pub(super) fn deliver_packet(&mut self, packet: Packet) {
        let now = self.now;
        // The client is behind a NAT, which knows only its last address.
        let to_client = self.is_client(packet.to);
        let (host, sockets) = if to_client {
            (&mut self.client, &self.client_sockets)
        } else if packet.to.ip() == address(CLIENT).ip() {
            return;
        } else {
            (&mut self.server, &self.server_sockets)
        };
        let index = sockets.iter().position(|address| *address == packet.to);
        let local = match index {
            Some(index) => LocalAddress {
                socket: SocketId(index as u64 + 1),
                ip: None,
            },
            None => LocalAddress {
                socket: SocketId(0),
                ip: Some(packet.to.ip()),
            },
        };
        let mut out = Vec::new();
        let data = &packet.data;
        let endpoint = &mut host.endpoint;
        let event = endpoint.handle_datagram(now, packet.from, local, packet.ecn, data, &mut out);
        let transmit = match event {
            Some(DatagramEvent::Connection(handle, event)) => {
                let connection = host.connections.get_mut(&handle).unwrap();
                connection.handle_event(now, event);
                None
            }
            Some(DatagramEvent::Incoming(incoming)) => host.decide(incoming, now, &mut out),
            Some(DatagramEvent::Response(transmit)) => Some(transmit),
            None => None,
        };
        if let Some(transmit) = transmit {
            assert!(transmit.size < 3 * packet.data.len());
            self.put(packet.to, transmit, &out, &mut |_| true);
        }
    }

    fn drive(&mut self, is_client: bool, fate: &mut Fate<'_>) {
        let mut out = Vec::new();
        let (now, max_datagrams) = (self.now, self.max_datagrams);
        loop {
            let host = if is_client {
                &mut self.client
            } else {
                &mut self.server
            };
            let mut transmits = Vec::new();
            let mut drained = Vec::new();
            let handles: Vec<_> = host.connections.keys().copied().collect();
            for handle in handles {
                let connection = host.connections.get_mut(&handle).unwrap();
                while let Some(event) = connection.poll_endpoint_event() {
                    if event.is_drained() {
                        drained.push(handle);
                    }
                    if let Some(event) = host.endpoint.handle_event(handle, event) {
                        connection.handle_event(now, event);
                    }
                }
                while let Some(transmit) = connection.poll_transmit(now, &mut out, max_datagrams) {
                    assert_eq!(transmit.size, out.len());
                    let size = transmit.segment_size.unwrap_or(transmit.size);
                    if size > self.interface_mtu {
                        connection.handle_datagram_too_large(&transmit);
                        continue;
                    }
                    transmits.push((transmit, out.clone()));
                }
                while let Some(event) = host.connections.get_mut(&handle).unwrap().poll() {
                    host.on_event(handle, event);
                }
            }
            for handle in &drained {
                host.connections.remove(handle);
            }
            if transmits.is_empty() && drained.is_empty() {
                return;
            }
            for (transmit, data) in transmits {
                let (first, others) = if is_client {
                    (self.client_address, &self.client_sockets)
                } else {
                    (address(SERVER), &self.server_sockets)
                };
                let from = match transmit.socket {
                    SocketId(0) => first,
                    SocketId(id) => others[id as usize - 1],
                };
                self.put(from, transmit, &data, fate);
            }
        }
    }

    /// Hands an ICMP message to a host. Returns whether it is for a connection.
    pub(super) fn tell_too_big(
        &mut self,
        is_client: bool,
        remote: SocketAddr,
        mtu: usize,
        quoted: &[u8],
    ) -> bool {
        let host = if is_client {
            &mut self.client
        } else {
            &mut self.server
        };
        let event = (host.endpoint).handle_packet_too_big(remote, mtu as u32, quoted);
        let Some((handle, event)) = event else {
            return false;
        };
        let connection = host.connections.get_mut(&handle).unwrap();
        connection.handle_event(self.now, event);
        true
    }

    fn is_client(&self, address: SocketAddr) -> bool {
        address == self.client_address || self.client_sockets.contains(&address)
    }

    fn put(&mut self, from: SocketAddr, transmit: Transmit, data: &[u8], fate: &mut Fate<'_>) {
        let from = SocketAddr::new(transmit.source_ip.unwrap_or(from.ip()), from.port());
        let segment = transmit.segment_size.unwrap_or(transmit.size);
        self.segments = self.segments.max(data.len().div_ceil(segment));
        let is_client = self.is_client(from);
        for data in data.chunks(segment) {
            let sent = &mut self.sent[usize::from(!is_client)];
            *sent = (sent.0 + 1, sent.1 + data.len());
            let mut packet = Packet {
                arrives: self.now + self.latency,
                from,
                to: transmit.destination,
                ecn: transmit.ecn,
                data: data.to_vec(),
            };
            if data.len() > self.mtu {
                if let Some(len) = self.quoted {
                    let quoted = &data[..len.min(data.len())];
                    self.tell_too_big(is_client, packet.to, self.mtu + 28, quoted);
                }
            } else if fate(&mut packet) {
                self.in_flight.push(packet);
            }
        }
    }
}

impl Host {
    fn decide(&mut self, incoming: Incoming, now: Instant, out: &mut Vec<u8>) -> Option<Transmit> {
        self.validated.push(incoming.is_address_validated());
        match self.decision {
            Decision::Retry if incoming.may_retry() => self.endpoint.retry(incoming, now, out),
            Decision::Refuse => self.endpoint.refuse(incoming, out),
            Decision::Ignore => {
                self.endpoint.ignore(incoming);
                None
            }
            Decision::Accept | Decision::Retry => {
                match self.endpoint.accept(incoming, now) {
                    Ok((handle, connection)) => {
                        self.connections.insert(handle, connection);
                    }
                    Err(error) => self.errors.push(error),
                }
                None
            }
        }
    }
}

/// The ID of the client's bidirectional stream with this index.
pub(super) fn bidi(index: u64) -> StreamId {
    StreamId::new(Side::Client, Dir::Bidi, index).unwrap()
}

/// The ID of the server's unidirectional stream with this index.
pub(super) fn uni(index: u64) -> StreamId {
    StreamId::new(Side::Server, Dir::Uni, index).unwrap()
}
