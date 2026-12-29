//! HTTP/3 over the QUIC connections of `bluequic-core`, on a network that
//! loses datagrams. The TLS session is the one without security.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use bluequic_core::testing::TestCrypto;
use bluequic_core::{
    ClientConfig, ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig, Instant, LocalAddress,
    ServerConfig, Side, SocketId, StreamId, TransportConfig,
};
use bluequic_http3::{
    Config, Connection, ErrorCode, Event, PushId, ReceiveError, Received, Request, Response,
    SendError, bluequic_core,
};

const CLIENT: &str = "192.0.2.1:50000";
const SERVER: &str = "198.51.100.1:443";

/// What a side still has to send, and what it received.
#[derive(Debug, Default)]
struct Task {
    unsent: VecDeque<u8>,
    /// Whether the header section was sent.
    has_begun: bool,
    is_finished: bool,
    parts: Vec<Received>,
    content: Vec<u8>,
}

struct Host {
    endpoint: Endpoint,
    quic: Option<(ConnectionHandle, bluequic_core::Connection)>,
    http: Connection,
    tasks: BTreeMap<StreamId, Task>,
    events: Vec<Event>,
}

/// Content that shows if a part of it is at the wrong place.
fn content(id: StreamId, side: Side) -> VecDeque<u8> {
    let len = 50_000 + 7 * id.into_u64() as usize;
    let first = usize::from(side.is_server());
    (first..first + len).map(|i| (i ^ (i >> 8)) as u8).collect()
}

/// The request that a server pushes.
fn pushed() -> Request {
    Request::new("GET", "https", "server.test", "/pushed")
}

impl Host {
    fn new(side: Side, seed: u64, server: Option<ServerConfig>) -> Self {
        let crypto = || Arc::new(TestCrypto::new(seed));
        let config = EndpointConfig::new(crypto(), crypto());
        Self {
            endpoint: Endpoint::new(Arc::new(config), server.map(Arc::new)),
            quic: None,
            http: Connection::new(side, Config::default()),
            tasks: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    /// Passes the events on, and does what they permit.
    fn work(&mut self) {
        let Some((_, quic)) = &mut self.quic else {
            return;
        };
        while let Some(event) = quic.poll() {
            if let bluequic_core::Event::Stream(event) = event {
                self.http.handle_event(quic, event);
            }
        }
        while let Some(event) = self.http.poll() {
            match &event {
                Event::Incoming { id } => {
                    self.tasks.insert(*id, Task::default());
                }
                Event::Pushed { id, .. } => {
                    let task = Task {
                        is_finished: true,
                        ..Task::default()
                    };
                    self.tasks.insert(*id, task);
                }
                Event::Failed(error) => panic!("{error}"),
                _ => {}
            }
            self.events.push(event);
        }
        let mut pushes = Vec::new();
        for (id, task) in &mut self.tasks {
            loop {
                let mut buffer = [0; 3000];
                match self.http.receive(quic, *id, &mut buffer) {
                    Ok(Received::Data(len)) => task.content.extend_from_slice(&buffer[..len]),
                    Ok(Received::Request(request)) => {
                        let response = Response::new(200);
                        let promise = self.http.promise_push(quic, *id, &pushed());
                        if let Ok(push_id) = promise {
                            let stream = self.http.send_push(quic, push_id, &response);
                            pushes.push(stream.unwrap());
                        }
                        self.http.send_response(quic, *id, &response).unwrap();
                        task.unsent = content(*id, Side::Server);
                        task.has_begun = true;
                        task.parts.push(Received::Request(request));
                    }
                    Ok(part) => task.parts.push(part),
                    Err(ReceiveError::Blocked | ReceiveError::Closed) => break,
                    Err(error) => panic!("{error}"),
                }
            }
            while !task.unsent.is_empty() {
                let data = task.unsent.make_contiguous();
                match self.http.send_data(quic, *id, data) {
                    Ok(len) => drop(task.unsent.drain(..len)),
                    Err(SendError::Blocked) => break,
                    Err(error) => panic!("{error}"),
                }
            }
            if task.unsent.is_empty() && !task.is_finished && task.has_begun {
                self.http.finish(quic, *id).unwrap();
                task.is_finished = true;
            }
        }
        for id in pushes {
            let task = Task {
                unsent: content(id, Side::Server),
                has_begun: true,
                // Nothing is received on the stream.
                parts: vec![Received::End],
                ..Task::default()
            };
            self.tasks.insert(id, task);
        }
    }
}

struct Datagram {
    arrives: Instant,
    to_server: bool,
    data: Vec<u8>,
}

struct Network {
    now: Instant,
    client: Host,
    server: Host,
    in_flight: Vec<Datagram>,
    sent: usize,
    /// One of so many datagrams is lost.
    loss: usize,
}

impl Network {
    fn new(transport: &TransportConfig, loss: usize) -> Self {
        let crypto = |seed| Arc::new(TestCrypto::new(seed));
        let mut server = ServerConfig::new(crypto(3), crypto(3));
        server.transport = Arc::new(transport.clone());
        let mut config = ClientConfig::new(crypto(4));
        config.transport = Arc::new(transport.clone());
        let now = Instant::from_origin(Duration::from_secs(1));
        let mut client = Host::new(Side::Client, 1, None);
        let (socket, remote) = (SocketId::default(), SERVER.parse().unwrap());
        let (handle, mut quic) = client
            .endpoint
            .connect(now, config, socket, remote, "server.test")
            .unwrap();
        client.http.start(&mut quic);
        client.quic = Some((handle, quic));
        Self {
            now,
            client,
            server: Host::new(Side::Server, 2, Some(server)),
            in_flight: Vec::new(),
            sent: 0,
            loss,
        }
    }

    fn drive(&mut self, to_server: bool) {
        let host = if to_server {
            &mut self.client
        } else {
            &mut self.server
        };
        host.work();
        let Some((handle, quic)) = &mut host.quic else {
            return;
        };
        while let Some(event) = quic.poll_endpoint_event() {
            if let Some(event) = host.endpoint.handle_event(*handle, event) {
                quic.handle_event(self.now, event);
            }
        }
        let mut data = Vec::new();
        while quic.poll_transmit(self.now, &mut data, 1).is_some() {
            self.sent += 1;
            if !self.sent.is_multiple_of(self.loss) {
                self.in_flight.push(Datagram {
                    arrives: self.now + Duration::from_millis(10),
                    to_server,
                    data: data.clone(),
                });
            }
        }
    }

    fn deliver(&mut self, datagram: &Datagram) {
        let (host, from, to) = if datagram.to_server {
            (&mut self.server, CLIENT, SERVER)
        } else {
            (&mut self.client, SERVER, CLIENT)
        };
        let from = from.parse().unwrap();
        let to: std::net::SocketAddr = to.parse().unwrap();
        let local = LocalAddress {
            socket: SocketId::default(),
            ip: Some(to.ip()),
        };
        let mut out = Vec::new();
        let (now, data) = (self.now, &datagram.data);
        let event = host
            .endpoint
            .handle_datagram(now, from, local, None, data, &mut out);
        match event {
            Some(DatagramEvent::Connection(_, event)) => {
                let (_, quic) = host.quic.as_mut().unwrap();
                quic.handle_event(now, event);
            }
            Some(DatagramEvent::Incoming(incoming)) => {
                let accepted = host.endpoint.accept(incoming, now);
                let Ok((handle, mut quic)) = accepted else {
                    panic!("not accepted");
                };
                host.http.start(&mut quic);
                host.quic = Some((handle, quic));
            }
            _ => {}
        }
    }

    /// Runs until `is_done` or nothing happens for a minute.
    fn run_until(&mut self, is_done: impl Fn(&Self) -> bool) {
        let end = self.now + Duration::from_secs(60);
        loop {
            self.drive(true);
            self.drive(false);
            if is_done(self) {
                return;
            }
            let quics = [&self.client, &self.server];
            let quics = quics.into_iter().filter_map(|host| host.quic.as_ref());
            let timeouts = quics.filter_map(|(_, quic)| quic.poll_timeout());
            let arrivals = self.in_flight.iter().map(|datagram| datagram.arrives);
            let next = timeouts.chain(arrivals).min().unwrap();
            assert!(next < end, "not done in time");
            self.now = self.now.max(next);
            let now = self.now;
            let in_flight = std::mem::take(&mut self.in_flight);
            let (due, later) = in_flight.into_iter().partition(|it| it.arrives <= now);
            self.in_flight = later;
            let due: Vec<Datagram> = due;
            for datagram in &due {
                self.deliver(datagram);
            }
            for host in [&mut self.client, &mut self.server] {
                if let Some((_, quic)) = &mut host.quic
                    && quic.poll_timeout().is_some_and(|at| at <= now)
                {
                    quic.handle_timeout(now);
                }
            }
        }
    }

    fn request(&mut self, priority: &str) -> StreamId {
        let mut request = Request::new("POST", "https", "server.test", "/");
        request.fields.push("priority", priority).unwrap();
        let (_, quic) = self.client.quic.as_mut().unwrap();
        let id = self.client.http.send_request(quic, &request).unwrap();
        let task = Task {
            unsent: content(id, Side::Client),
            has_begun: true,
            ..Task::default()
        };
        self.client.tasks.insert(id, task);
        id
    }
}

#[test]
fn many_requests_survive_loss_and_small_windows() {
    let mut transport = TransportConfig::default();
    transport.stream_receive_window = 5_000u32.into();
    transport.receive_window = 20_000u32.into();
    for loss in [usize::MAX, 13] {
        let mut network = Network::new(&transport, loss);
        network.run_until(|it| it.client.events.contains(&Event::Settings));
        let ids: Vec<StreamId> = (0..20).map(|_| network.request("i")).collect();
        network.run_until(|it| {
            let ended = |task: &Task| task.is_finished && task.parts.last() == Some(&Received::End);
            let mut tasks = it.client.tasks.values().chain(it.server.tasks.values());
            tasks.all(ended)
        });
        for id in ids {
            let expected = content(id, Side::Server);
            assert!(expected == network.client.tasks[&id].content);
            let task = &network.server.tasks[&id];
            assert!(content(id, Side::Client) == task.content);
            assert!(matches!(
                task.parts[..],
                [Received::Request(_), Received::End]
            ));
        }
        assert!(network.client.http.is_idle() && network.server.http.is_idle());
    }
}

#[test]
fn a_graceful_shutdown_ends_with_no_error() {
    let mut network = Network::new(&TransportConfig::default(), usize::MAX);
    network.run_until(|it| it.client.events.contains(&Event::Settings));
    let id = network.request("");
    network.run_until(|it| it.server.tasks.contains_key(&id));
    let (_, quic) = network.server.quic.as_mut().unwrap();
    network.server.http.shutdown(quic);
    network.run_until(|it| {
        it.server.http.is_idle() && it.server.events.contains(&Event::Finished { id })
    });
    let now = network.now;
    let (_, quic) = network.server.quic.as_mut().unwrap();
    quic.close(now, ErrorCode::NO_ERROR.into(), b"");
    network.run_until(|it| {
        let (_, quic) = it.client.quic.as_ref().unwrap();
        quic.is_closed()
    });
    let task = &network.client.tasks[&id];
    assert_eq!(task.parts.last(), Some(&Received::End));
    let goaway = |event: &Event| matches!(event, Event::GoAway { .. });
    assert!(network.client.events.iter().any(goaway));
}

#[test]
fn pushes_arrive_in_spite_of_loss() {
    let mut network = Network::new(&TransportConfig::default(), 11);
    network.run_until(|it| it.client.events.contains(&Event::Settings));
    let (_, quic) = network.client.quic.as_mut().unwrap();
    let max = PushId(4u32.into());
    network.client.http.allow_pushes(quic, max);
    let permitted = Event::PushAvailable { max };
    network.run_until(|it| it.server.events.contains(&permitted));
    let ids: Vec<StreamId> = (0..8).map(|_| network.request("")).collect();
    network.run_until(|it| {
        let ended = |task: &Task| task.is_finished && task.parts.last() == Some(&Received::End);
        let mut tasks = it.client.tasks.values().chain(it.server.tasks.values());
        // The requests and the pushes.
        it.client.tasks.len() == 8 + 5 && tasks.all(ended)
    });
    let tasks = &network.client.tasks;
    for (id, task) in tasks {
        assert!(content(*id, Side::Server) == task.content);
    }
    let promises = ids.iter().flat_map(|id| &tasks[id].parts);
    let is_promise = |part: &&Received| match part {
        Received::PushPromise { request, .. } => *request == pushed(),
        _ => false,
    };
    assert_eq!(promises.filter(is_promise).count(), 5);
}

/// Urgent responses arrive before others, and of two that are not incremental
/// the first request is answered first.
#[test]
fn responses_arrive_by_priority() {
    let mut network = Network::new(&TransportConfig::default(), usize::MAX);
    network.run_until(|it| it.client.events.contains(&Event::Settings));
    let ids = ["u=6", "u=2", "u=2", "u=1"].map(|priority| network.request(priority));
    for id in [ids[3], ids[1], ids[2], ids[0]] {
        network.run_until(|it| it.client.tasks[&id].parts.last() == Some(&Received::End));
        network.client.tasks.remove(&id);
        // The others are not complete.
        for task in network.client.tasks.values() {
            assert_ne!(task.parts.last(), Some(&Received::End));
        }
    }
}
