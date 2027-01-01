//! The events of HTTP/3 in the logs of two connections that talk to each other
//! without loss. The TLS session is the one without security.

#![cfg(feature = "qlog")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use bluequic_core::qlog::{self, Importance};
use bluequic_core::testing::TestCrypto;
use bluequic_core::{
    ClientConfig, ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig, Instant, LocalAddress,
    ServerConfig, Side, SocketId, StreamId,
};
use bluequic_http3::qlog::HTTP3_SCHEMA;
use bluequic_http3::{
    Config, Connection, ErrorCode, Event, Fields, Priority, PushId, ReceiveError, Received,
    Request, Response, Settings, bluequic_core,
};

const CLIENT: &str = "192.0.2.1:50000";
const SERVER: &str = "198.51.100.1:443";

struct Host {
    endpoint: Endpoint,
    quic: Option<(ConnectionHandle, bluequic_core::Connection)>,
    http: Connection,
    events: Vec<Event>,
}

impl Host {
    fn new(side: Side, log: &qlog::Config, http: Config) -> Self {
        let seed = 1 + u64::from(side.is_server());
        let crypto = || Arc::new(TestCrypto::new(seed));
        let mut config = EndpointConfig::new(crypto(), crypto());
        config.qlog = Some(log.clone());
        let server = side
            .is_server()
            .then(|| Arc::new(ServerConfig::new(crypto(), crypto())));
        Self {
            endpoint: Endpoint::new(Arc::new(config), server),
            quic: None,
            http: Connection::new(side, http),
            events: Vec::new(),
        }
    }

    /// Both state machines.
    fn both(&mut self) -> (&mut bluequic_core::Connection, &mut Connection) {
        (&mut self.quic.as_mut().unwrap().1, &mut self.http)
    }

    fn work(&mut self) {
        let Some((_, quic)) = &mut self.quic else {
            return;
        };
        while let Some(event) = quic.poll() {
            if let bluequic_core::Event::Stream(event) = event {
                self.http.handle_event(quic, event);
            }
        }
        self.events.extend(std::iter::from_fn(|| self.http.poll()));
    }

    /// Receives all that is there of a message.
    fn receive(&mut self, id: StreamId) -> Result<Vec<Received>, ReceiveError> {
        let mut parts = Vec::new();
        let (quic, http) = self.both();
        loop {
            match http.receive(quic, id, &mut [0; 100]) {
                Ok(part) => parts.push(part),
                Err(ReceiveError::Blocked | ReceiveError::Closed) => return Ok(parts),
                Err(error) => return Err(error),
            }
        }
    }

    /// The events of HTTP/3 since the last call: their types and data.
    fn records(&mut self) -> Vec<String> {
        let quic = self.both().0;
        // HTTP/3 does not tell the time of its events, but this does.
        let now = Instant::from_origin(Duration::from_secs(1000));
        quic.qlog(now);
        let mut log = Vec::new();
        quic.take_qlog(&mut log);
        let log = String::from_utf8(log).unwrap();
        let events = log.split_terminator('\n').filter_map(|record| {
            let (_, event) = record.split_once(r#","name":"http3:"#)?;
            let (name, data) = event.split_once(r#"","data":"#)?;
            Some(format!("{name} {}", data.strip_suffix('}')?))
        });
        events.collect()
    }

    /// The records of one type.
    fn records_of(&mut self, name: &str) -> Vec<String> {
        let records = self.records();
        let data = |record: &String| Some(record.strip_prefix(name)?.trim_start().to_owned());
        records.iter().filter_map(data).collect()
    }
}

struct Network {
    now: Instant,
    client: Host,
    server: Host,
}

fn log_all() -> qlog::Config {
    let mut config = qlog::Config::default();
    config.importance = Importance::Extra;
    config.event_schemas = vec![HTTP3_SCHEMA.into()];
    config
}

impl Network {
    fn new(log: &qlog::Config, client: Config, server: Config) -> Self {
        let now = Instant::from_origin(Duration::from_secs(1));
        let mut client = Host::new(Side::Client, log, client);
        let config = ClientConfig::new(Arc::new(TestCrypto::new(4)));
        let (socket, remote) = (SocketId::default(), SERVER.parse().unwrap());
        let connected = client
            .endpoint
            .connect(now, config, socket, remote, "server.test");
        let (handle, mut quic) = connected.unwrap();
        client.http.start(&mut quic);
        client.quic = Some((handle, quic));
        let server = Host::new(Side::Server, log, server);
        let mut network = Self {
            now,
            client,
            server,
        };
        network.run();
        network
    }

    /// A connection with pushes and frames without a meaning.
    fn connected(log: &qlog::Config) -> Self {
        let mut client = Config::default();
        client.max_push_id = Some(PushId(5u32.into()));
        client.grease = Some(2);
        Self::new(log, client, Config::default())
    }

    /// Lets both sides talk for ten round trips.
    fn run(&mut self) {
        for turn in 0..20 {
            let to_server = turn % 2 == 0;
            let (from, to) = if to_server {
                (&mut self.client, &mut self.server)
            } else {
                (&mut self.server, &mut self.client)
            };
            from.work();
            let mut datagrams = Vec::new();
            if let Some((handle, quic)) = &mut from.quic {
                quic.handle_timeout(self.now);
                while let Some(event) = quic.poll_endpoint_event() {
                    if let Some(event) = from.endpoint.handle_event(*handle, event) {
                        quic.handle_event(self.now, event);
                    }
                }
                let mut data = Vec::new();
                while quic.poll_transmit(self.now, &mut data, 1).is_some() {
                    datagrams.push(std::mem::take(&mut data));
                }
            }
            self.now += Duration::from_millis(30);
            for data in datagrams {
                to.on_datagram(self.now, &data, to_server);
            }
            to.work();
        }
    }

    /// Sends a request without content, and has it received.
    fn request(&mut self, request: &Request) -> StreamId {
        let (quic, http) = self.client.both();
        let id = http.send_request(quic, request).unwrap();
        http.finish(quic, id).unwrap();
        self.run();
        assert!(!self.server.receive(id).unwrap().is_empty());
        id
    }
}

impl Host {
    fn on_datagram(&mut self, now: Instant, data: &[u8], to_server: bool) {
        let (from, to) = if to_server {
            (CLIENT, SERVER)
        } else {
            (SERVER, CLIENT)
        };
        let to: std::net::SocketAddr = to.parse().unwrap();
        let local = LocalAddress {
            socket: SocketId::default(),
            ip: Some(to.ip()),
        };
        let from = from.parse().unwrap();
        let mut out = Vec::new();
        match (self.endpoint).handle_datagram(now, from, local, None, data, &mut out) {
            Some(DatagramEvent::Connection(_, event)) => self.both().0.handle_event(now, event),
            Some(DatagramEvent::Incoming(incoming)) => {
                let Ok((handle, mut quic)) = self.endpoint.accept(incoming, now) else {
                    panic!("not accepted");
                };
                self.http.start(&mut quic);
                self.quic = Some((handle, quic));
            }
            _ => {}
        }
    }
}

fn get(path: &str) -> Request {
    Request::new("GET", "https", "server.test", path)
}

const SETTINGS: &str = r#""settings":[{"name":"settings_max_field_section_size","value":65536},{"name":"settings_qpack_max_table_capacity","value":4096},{"name":"settings_qpack_blocked_streams","value":16}"#;
const PARAMETERS: &str =
    r#""max_field_section_size":65536,"max_table_capacity":4096,"blocked_streams_count":16"#;

#[test]
fn a_log_starts_with_streams_and_settings() {
    let mut client = Config::default();
    client.max_push_id = Some(PushId(5u32.into()));
    client.grease = Some(2);
    // Those that RFC 9220 and RFC 9297 define, and an unknown one.
    let extensions = [(0x08, 1), (0x33, 1), (0x4d, 7)];
    client.extension_settings = extensions
        .map(|(id, value)| (id.into(), value.into()))
        .into();
    let mut network = Network::new(&log_all(), client, Config::default());

    let extensions = r#",{"name":"settings_enable_connect_protocol","value":1},{"name":"settings_h3_datagram","value":1},{"name":"unknown","identifier":77,"value":7},{"name":"reserved","identifier":95,"value":2}]"#;
    let parameters = format!(r#"{PARAMETERS},"extended_connect":1,"h3_datagram":1"#);
    let created = [
        // The peer leaves reserved settings out.
        format!(
            r#"parameters_set {{"initiator":"local",{parameters},"unknown_settings":[{{"name":"unknown","identifier":77,"value":7}},{{"name":"reserved","identifier":95,"value":2}}]}}"#
        ),
        r#"stream_type_set {"initiator":"local","stream_id":2,"stream_type":"control"}"#.into(),
        format!(
            r#"frame_created {{"stream_id":2,"frame":{{"frame_type":"settings",{SETTINGS}{extensions},"raw":{{"length":22,"payload_length":20}}}}}}"#
        ),
        r#"frame_created {"stream_id":2,"frame":{"frame_type":"reserved","frame_type_value":95,"raw":{"length":5,"payload_length":2}}}"#.into(),
        r#"frame_created {"stream_id":2,"frame":{"frame_type":"max_push_id","push_id":5,"raw":{"length":3,"payload_length":1}}}"#.into(),
        r#"stream_type_set {"initiator":"local","stream_id":6,"stream_type":"qpack_encode"}"#.into(),
        r#"stream_type_set {"initiator":"local","stream_id":10,"stream_type":"qpack_decode"}"#.into(),
    ];
    assert_eq!(network.client.records()[..created.len()], created);

    let parsed = [
        r#"stream_type_set {"initiator":"remote","stream_id":2,"stream_type":"control"}"#.into(),
        format!(
            r#"frame_parsed {{"stream_id":2,"frame":{{"frame_type":"settings",{SETTINGS}{extensions},"raw":{{"payload_length":20}}}}}}"#
        ),
        format!(
            r#"parameters_set {{"initiator":"remote",{parameters},"unknown_settings":[{{"name":"unknown","identifier":77,"value":7}}]}}"#
        ),
        r#"frame_parsed {"stream_id":2,"frame":{"frame_type":"reserved","frame_type_value":95,"raw":{"payload_length":2}}}"#.into(),
        r#"frame_parsed {"stream_id":2,"frame":{"frame_type":"max_push_id","push_id":5,"raw":{"payload_length":1}}}"#.into(),
        r#"stream_type_set {"initiator":"remote","stream_id":6,"stream_type":"qpack_encode"}"#.into(),
        r#"stream_type_set {"initiator":"remote","stream_id":10,"stream_type":"qpack_decode"}"#.into(),
    ];
    let records = network.server.records();
    assert_eq!(records[records.len() - parsed.len()..], parsed);
}

#[test]
fn remembered_settings_are_logged() {
    let mut client = Config::default();
    let mut settings = Settings::default();
    settings.max_field_section_size = Some(1000u32.into());
    client.remembered_settings = Some(settings);
    let mut network = Network::new(&log_all(), client, Config::default());
    let expected =
        [r#"{"max_field_section_size":1000,"max_table_capacity":0,"blocked_streams_count":0}"#];
    assert_eq!(
        network.client.records_of("parameters_restored"),
        expected.map(String::from)
    );
}

/// A request with fields, content and trailers, seen from both sides.
#[test]
fn messages_show_their_frames() {
    let mut log = log_all();
    log.application_data = true;
    let mut network = Network::new(&log, Config::default(), Config::default());
    let (quic, http) = network.client.both();
    let mut request = Request::new("POST", "https", "server.test", "/a");
    // Not UTF-8, and something that must not be in a log.
    request.fields.push("x-raw", [b'a', 0xff]).unwrap();
    request.fields.push_sensitive("cookie", "secret").unwrap();
    let id = http.send_request(quic, &request).unwrap();
    http.send_data(quic, id, &[7; 100]).unwrap();
    let mut trailers = Fields::new();
    trailers.push("x-end", "\"1\"").unwrap();
    http.send_trailers(quic, id, &trailers).unwrap();
    http.finish(quic, id).unwrap();
    network.run();
    network.server.receive(id).unwrap();

    let headers = r#""frame_type":"headers","headers":[{"name":":method","value":"POST"},{"name":":scheme","value":"https"},{"name":":authority","value":"server.test"},{"name":":path","value":"/a"},{"name":"x-raw","value_bytes":"61ff"},{"name":"cookie"}]"#;
    let trailers = r#""frame_type":"headers","headers":[{"name":"x-end","value":"\"1\""}]"#;
    let mut lengths = Vec::new();
    for (host, name) in [
        (&mut network.client, "frame_created"),
        (&mut network.server, "frame_parsed"),
    ] {
        let mut frames = host.records_of(name);
        frames.retain(|frame| frame.starts_with(r#"{"stream_id":0,"#));
        assert_eq!(frames.len(), 3);
        assert!(frames[0].contains(headers) && frames[2].contains(trailers));
        assert!(frames[1].contains(r#""frame_type":"data""#));
        let payload = |frame: &String| {
            let (_, len) = frame.split_once(r#""payload_length":"#).unwrap();
            len.trim_end_matches('}').parse::<usize>().unwrap()
        };
        lengths.push(frames.iter().map(payload).collect::<Vec<_>>());
    }
    assert_eq!(lengths[0], lengths[1]);
    assert_eq!(lengths[0][1], 100);
}

/// Whoever turns a log on does not expect passwords in it.
#[test]
fn values_of_fields_stay_out_of_the_log() {
    let mut network = Network::connected(&log_all());
    let mut request = get("/token/hunter2");
    request.fields.push("authorization", "hunter2").unwrap();
    let id = network.request(&request);
    let (quic, http) = network.server.both();
    let mut response = Response::new(200);
    response.fields.push("set-cookie", "hunter2").unwrap();
    http.promise_push(quic, id, &get("/hunter2")).unwrap();
    http.send_response(quic, id, &response).unwrap();
    http.send_data(quic, id, b"hunter2").unwrap();
    network.run();
    network.client.receive(id).unwrap();
    for host in [&mut network.client, &mut network.server] {
        let records = host.records().join("\n");
        for (name, count) in [
            (r#"{"name":"authorization"}"#, 1),
            (r#"{"name":"set-cookie"}"#, 1),
            (r#"{"name":":path"}"#, 2),
            (r#"{"name":":status","value":"200"}"#, 1),
        ] {
            assert_eq!(records.matches(name).count(), count, "{name}");
        }
        assert!(!records.contains("hunter2"));
    }
}

#[test]
fn priorities_have_a_cause() {
    let mut network = Network::connected(&log_all());
    let mut request = get("/");
    request.fields.push("priority", "u=1").unwrap();
    let id = network.request(&request);
    let (quic, http) = network.server.both();
    let mut response = Response::new(200);
    response.fields.push("priority", "i").unwrap();
    http.send_response(quic, id, &response).unwrap();
    let (quic, http) = network.client.both();
    http.set_priority(quic, id, Priority::new(0, false))
        .unwrap();
    network.run();
    let (quic, http) = network.server.both();
    for _ in 0..2 {
        // The second time changes nothing.
        http.set_priority(quic, id, Priority::default()).unwrap();
    }
    assert_eq!(
        network.client.records_of("priority_updated"),
        [
            r#"{"stream_id":0,"new":"u=1","trigger":"local","reason":"local_policy"}"#,
            r#"{"stream_id":0,"old":"u=1","new":"u=0","trigger":"local","reason":"local_policy"}"#,
        ]
    );
    let records = network.server.records();
    let update = r#"frame_parsed {"stream_id":2,"frame":{"frame_type":"priority_update","stream_id":0,"priority_field_value":"u=0","raw":{"payload_length":4}}}"#;
    assert!(records.iter().any(|record| record == update));
    let updates = records.iter().filter(|r| r.starts_with("priority_updated"));
    assert_eq!(
        updates.collect::<Vec<_>>(),
        [
            r#"priority_updated {"stream_id":0,"new":"u=1","trigger":"client_signal_received","reason":"client_signal_only"}"#,
            r#"priority_updated {"stream_id":0,"old":"u=1","new":"u=1, i","trigger":"local","reason":"client_server_merged"}"#,
            r#"priority_updated {"stream_id":0,"old":"u=1, i","new":"u=0","trigger":"client_signal_received","reason":"client_signal_only"}"#,
            r#"priority_updated {"stream_id":0,"old":"u=0","new":"u=3","trigger":"local","reason":"local_policy"}"#,
        ]
    );
}

#[test]
fn pushes_are_claimed_or_abandoned() {
    let mut network = Network::connected(&log_all());
    let id = network.request(&get("/"));
    let (quic, http) = network.server.both();
    let pushes = [0, 1, 2].map(|_| http.promise_push(quic, id, &get("/style")).unwrap());
    let streams = [0, 1].map(|i| {
        let stream = http.send_push(quic, pushes[i], &Response::new(200));
        http.finish(quic, *stream.as_ref().unwrap()).unwrap();
        stream.unwrap()
    });
    network.run();
    let client = &mut network.client;
    client.receive(id).unwrap();
    client.receive(streams[0]).unwrap();
    let (quic, http) = client.both();
    http.stop(quic, streams[1], ErrorCode::REQUEST_CANCELLED);
    http.cancel_push(quic, pushes[2]);
    // It is over already.
    http.cancel_push(quic, pushes[0]);
    network.run();
    // A push that ends before its promise is read counts once too.
    let late = network.request(&get("/late"));
    let (quic, http) = network.server.both();
    let push = http.promise_push(quic, late, &get("/style")).unwrap();
    let stream = http.send_push(quic, push, &Response::new(200)).unwrap();
    http.finish(quic, stream).unwrap();
    network.run();
    network.client.receive(stream).unwrap();
    let (quic, http) = network.client.both();
    http.cancel_push(quic, push);

    let records = network.client.records();
    let of = |name| records.iter().filter_map(move |r| r.strip_prefix(name));
    assert_eq!(
        of("push_resolved ").collect::<Vec<_>>(),
        [
            r#"{"push_id":0,"decision":"claimed"}"#,
            r#"{"push_id":1,"decision":"abandoned"}"#,
            r#"{"push_id":2,"decision":"abandoned"}"#,
            r#"{"push_id":3,"decision":"claimed"}"#,
        ]
    );
    let opened = format!(
        r#"{{"initiator":"remote","stream_id":{},"stream_type":"push","associated_push_id":1}}"#,
        streams[1].into_u64()
    );
    assert!(of("stream_type_set ").any(|record| record == opened));
    let created = r#"{"stream_id":2,"frame":{"frame_type":"cancel_push","push_id":2,"raw":{"length":3,"payload_length":1}}}"#;
    assert!(of("frame_created ").any(|record| record == created));
    let cancel = r#"{"frame_type":"cancel_push","push_id":2,"raw":{"payload_length":1}}"#;
    let parsed = network.server.records_of("frame_parsed");
    assert!(parsed.iter().any(|record| record.contains(cancel)));
}

/// A push has a priority from its promise on, which a client can change.
#[test]
fn pushes_have_priorities() {
    let mut network = Network::connected(&log_all());
    let id = network.request(&get("/"));
    let (quic, http) = network.server.both();
    let mut request = get("/style");
    request.fields.push("priority", "u=5").unwrap();
    let push = http.promise_push(quic, id, &request).unwrap();
    let stream = http.send_push(quic, push, &Response::new(200)).unwrap();
    network.run();
    let client = &mut network.client;
    client.receive(id).unwrap();
    let (quic, http) = client.both();
    http.set_priority(quic, stream, Priority::new(2, false))
        .unwrap();
    network.run();
    // Nobody asked for a priority of the request.
    let default = r#"{"stream_id":0,"new":"u=3","trigger":"other","reason":"other"}"#;
    assert_eq!(
        network.client.records_of("priority_updated"),
        [
            default,
            r#"{"push_id":0,"new":"u=5","trigger":"other","reason":"other"}"#,
            r#"{"push_id":0,"old":"u=5","new":"u=2","trigger":"local","reason":"local_policy"}"#,
        ]
    );
    let records = network.server.records();
    let update = r#""priority_update","push_id":0,"priority_field_value":"u=2""#;
    assert!(records.iter().any(|record| record.contains(update)));
    let updates = records
        .iter()
        .filter_map(|r| r.strip_prefix("priority_updated "));
    assert_eq!(
        updates.collect::<Vec<_>>(),
        [
            default,
            r#"{"push_id":0,"new":"u=5","trigger":"local","reason":"local_policy"}"#,
            r#"{"push_id":0,"old":"u=5","new":"u=2","trigger":"client_signal_received","reason":"client_signal_only"}"#,
        ]
    );
}

/// One frame of a peer does not take the room of all other events.
#[test]
fn a_log_has_room_for_few_settings() {
    let mut client = Config::default();
    client.extension_settings = (100..1100u32).map(|id| (id.into(), 0u32.into())).collect();
    let mut network = Network::new(&log_all(), client, Config::default());
    let records = network.server.records();
    let count = |record: &String| record.matches("identifier").count();
    let counts: Vec<usize> = records.iter().map(count).filter(|n| *n > 0).collect();
    // Three of the settings in the frame have a name.
    assert_eq!(counts, [29, 32]);
}

/// What the peer sends without a meaning, or with a wrong one.
#[test]
fn unknown_types_have_their_numbers() {
    let mut network = Network::connected(&log_all());
    let (quic, _) = network.client.both();
    let mut stream = |data: &[u8], dir| {
        let id = quic.open(dir).unwrap();
        quic.write(id, data).unwrap();
        id.into_u64()
    };
    let unknown = stream(&[0x3f, 1, 2], bluequic_core::Dir::Uni);
    let reserved = stream(&[0x21, 1, 2], bluequic_core::Dir::Uni);
    // An unknown frame, then settings, which end the connection.
    let request = stream(&[0x3f, 1, 9, 0x04, 0], bluequic_core::Dir::Bidi);
    network.run();
    let id = StreamId::from_u64(request).unwrap();
    assert!(network.server.receive(id).unwrap().is_empty());
    network.run();
    let failed = |event: &Event| matches!(event, Event::Failed(_));
    assert!(network.server.events.iter().any(failed));

    let records = network.server.records();
    for expected in [
        format!(
            r#"stream_type_set {{"initiator":"remote","stream_id":{unknown},"stream_type":"unknown","stream_type_value":63}}"#
        ),
        format!(
            r#"stream_type_set {{"initiator":"remote","stream_id":{reserved},"stream_type":"reserved","stream_type_value":33}}"#
        ),
        format!(
            r#"stream_type_set {{"initiator":"remote","stream_id":{request},"stream_type":"request"}}"#
        ),
        format!(
            r#"frame_parsed {{"stream_id":{request},"frame":{{"frame_type":"unknown","frame_type_value":63,"raw":{{"payload_length":1}}}}}}"#
        ),
    ] {
        assert!(records.contains(&expected), "{expected}");
    }
}

/// A client cannot push. Neither is a frame logged that has no valid payload.
#[test]
fn errors_do_not_become_other_events() {
    let mut network = Network::connected(&log_all());
    let (quic, _) = network.client.both();
    let id = quic.open(bluequic_core::Dir::Uni).unwrap();
    quic.write(id, &[0x01, 0]).unwrap();
    network.run();
    let id = id.into_u64();
    let expected = format!(r#"{{"initiator":"remote","stream_id":{id},"stream_type":"push"}}"#);
    let types = network.server.records_of("stream_type_set");
    assert_eq!(types.last(), Some(&expected));

    let mut network = Network::connected(&log_all());
    // GOAWAY with a byte too much, on the control stream.
    let (quic, _) = network.client.both();
    let control = StreamId::from_u64(2).unwrap();
    quic.write(control, &[0x07, 2, 4, 4]).unwrap();
    network.run();
    let failed = |event: &Event| matches!(event, Event::Failed(_));
    assert!(network.server.events.iter().any(failed));
    let frames = network.server.records_of("frame_parsed");
    assert!(!frames.iter().any(|frame| frame.contains("goaway")));
}

#[test]
fn a_log_leaves_out_what_is_not_important_enough() {
    for (importance, names) in [
        (Importance::Core, &["frame_created", "frame_parsed"][..]),
        (
            Importance::Base,
            &[
                "frame_created",
                "frame_parsed",
                "parameters_set",
                "priority_updated",
                "stream_type_set",
            ],
        ),
    ] {
        let mut log = log_all();
        log.importance = importance;
        let mut network = Network::connected(&log);
        network.request(&get("/"));
        let records = network.client.records();
        let mut found: Vec<&str> = records
            .iter()
            .filter_map(|record| record.split(' ').next())
            .collect();
        found.sort_unstable();
        found.dedup();
        assert_eq!(found, names);
    }
}
