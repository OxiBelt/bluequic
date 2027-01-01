//! Events of streams and of what stops them.

use super::*;

/// The states of a stream as `<side> <state>`.
fn stream_states(log: &[Json], id: StreamId) -> Vec<String> {
    let mut last = BTreeMap::new();
    let updates = data(log, "quic:stream_state_updated").into_iter();
    let updates = updates.filter(|u| u["stream_id"].number() as u64 == id.into_u64());
    let states = updates.map(|update| {
        let (side, new) = (update["stream_side"].text(), update["new"].text());
        let old = last.insert(side, new).unwrap_or("idle");
        assert_eq!(update["old"].text(), old);
        let trigger = update.get("trigger").map(Json::text).unwrap_or_default();
        alloc::format!("{side} {new} {trigger}")
    });
    states.collect()
}

/// How the data of a stream went from one layer to another: its length and what
/// was said about its end. The offsets must have no gaps.
fn moved<'a>(log: &'a [Json], id: StreamId, to: &str) -> (u64, Vec<&'a str>) {
    let (mut offset, mut ends) = (0, Vec::new());
    for data in data(log, "quic:stream_data_moved") {
        if data["stream_id"].number() as u64 == id.into_u64() && data["to"].text() == to {
            assert_ne!(data["from"].text(), to);
            assert_eq!(data["offset"].number() as u64, offset);
            offset += data["raw"]["length"].number() as u64;
            ends.extend(data.get("additional_info").map(Json::text));
        }
    }
    (offset, ends)
}

#[test]
fn streams_are_logged_from_both_sides() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.run(ms(200));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(12_000));
    network.run(ms(200));
    network.server.send(id, pattern(3000));
    network.run(ms(200));
    let [client, server] = both(&mut network);
    let states = [
        "sending open local",
        "receiving open local",
        "sending closed ",
        "receiving closed ",
    ];
    assert_eq!(stream_states(&client, id), states);
    let states = [
        "sending open remote",
        "receiving open remote",
        "receiving closed ",
        "sending closed ",
    ];
    assert_eq!(stream_states(&server, id), states);
    let fin = vec!["fin_set"];
    assert_eq!(moved(&client, id, "transport"), (12_000, fin.clone()));
    assert_eq!(moved(&server, id, "application"), (12_000, fin.clone()));
    assert_eq!(moved(&server, id, "transport"), (3000, fin.clone()));
    assert_eq!(moved(&client, id, "application"), (3000, fin));
}

#[test]
fn a_reset_goes_through_all_layers() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.run(ms(200));
    let code = VarInt::from_u32(4);
    let client = network.client.conn();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, b"abc").unwrap();
    client.reset(id, code).unwrap();
    // Neither call does anything.
    assert!(client.reset(id, code).is_err() && client.write(id, b"d").is_err());
    network.run(ms(100));
    let [client, server] = both(&mut network);
    let reset = vec!["stream_reset"];
    assert_eq!(moved(&client, id, "transport"), (3, reset.clone()));
    assert_eq!(moved(&server, id, "application"), (0, reset));
    let states = ["sending open local", "sending closed "];
    assert_eq!(stream_states(&client, id), states);
    let states = ["receiving open remote", "receiving closed "];
    assert_eq!(stream_states(&server, id), states);
}

/// draft-ietf-quic-reliable-stream-reset.
#[test]
fn a_partial_reset_follows_its_data() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.run(ms(200));
    let code = VarInt::from_u32(4);
    let client = network.client.conn();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &pattern(3000)).unwrap();
    client.reset_at(id, code, 2000).unwrap();
    // This is still the same reset.
    client.reset_at(id, code, 1000).unwrap();
    network.run(ms(200));
    let [client, server] = both(&mut network);
    let reset = vec!["stream_reset"];
    assert_eq!(moved(&client, id, "transport"), (3000, reset.clone()));
    assert_eq!(moved(&server, id, "application"), (1000, reset));
}

/// RFC 9221.
#[test]
fn datagrams_are_logged_from_both_sides() {
    let mut server = server_config();
    server.transport = transport(|config| config.datagram_receive_buffer = 2000);
    let mut network = network(server, &Config::default());
    network.connect(client_config());
    network.run(ms(200));
    let client = network.client.conn();
    for len in [900, 901, 902] {
        client.send_datagram(&vec![0; len], 0).unwrap();
    }
    network.run(ms(100));
    let server = network.server.conn();
    while server.read_datagram().is_some() {}
    // The path gets too small for one that waits.
    let client = network.client.conn();
    let max = client.max_datagram_payload().unwrap();
    client.send_datagram(&vec![0; max], 0).unwrap();
    client.disable_mtu_discovery();
    network.run(ms(100));

    let logs = both(&mut network);
    let moved = logs.each_ref().map(|log| {
        let events = data(log, "quic:datagram_data_moved");
        let events = events.iter().map(|event| {
            let (from, to) = (event["from"].text(), event["to"].text());
            (from, to, event["raw"]["length"].number() as usize)
        });
        events.collect::<Vec<_>>()
    });
    let sent = |len| ("application", "transport", len);
    assert_eq!(moved[0], [900, 901, 902, max].map(sent));
    let read = |len| ("transport", "application", len);
    assert_eq!(moved[1], [901, 902].map(read));
    let dropped = logs.each_ref().map(|log| {
        let [event] = data(log, "quic:datagram_dropped")[..] else {
            panic!("{log:?}");
        };
        let (direction, trigger) = (event["direction"].text(), event["trigger"].text());
        (direction, trigger, event["raw"]["length"].number() as usize)
    });
    assert_eq!(dropped[0], ("sending", "too_large", max));
    assert_eq!(dropped[1], ("receiving", "buffer_full", 900));
}

#[test]
fn streams_that_refused_early_data_was_on_are_closed() {
    let (mut server, client, _) = handshake::zero_rtt_configs();
    server.transport = transport(|config| config.receive_window = VarInt::from_u32(5000));
    let mut network = network(server, &Config::default());
    network.connect(client);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(4000));
    network.run(ms(100));
    assert_eq!(network.client.events[0], Event::ZeroRttRejected);
    let log = records(&take(network.client.conn()));
    let states = [
        "sending open local",
        "receiving open local",
        "sending closed ",
        "receiving closed ",
    ];
    assert_eq!(stream_states(&log, id), states);
}

#[test]
fn a_full_buffer_for_datagrams_is_logged_once() {
    let mut server = server_config();
    server.transport = transport(|config| config.datagram_receive_buffer = 1 << 20);
    let mut client = client_config();
    client.transport = transport(|config| config.datagram_send_buffer = 3000);
    let config = Config {
        importance: Importance::Extra,
        ..Config::default()
    };
    let mut network = network(server, &config);
    network.connect(client);
    network.run(ms(200));
    let client = network.client.conn();
    while client.send_datagram(&[0; 1000], 0).is_ok() {}
    assert!(client.send_datagram(&[0; 1000], 0).is_err());
    network.run(ms(100));
    let [client, _] = both(&mut network);
    let blocked = data(&client, "quic:datagram_data_blocked_updated");
    let blocked: Vec<_> = blocked.iter().map(|event| event["new"].text()).collect();
    assert_eq!(blocked, ["blocked", "unblocked"]);
}

/// The times at which data was blocked and unblocked again, by reason.
fn blocks<'a>(log: &'a [Json], name: &str) -> BTreeMap<&'a str, usize> {
    let (mut state, mut counts) = ("unblocked", BTreeMap::new());
    for update in data(log, name) {
        assert_eq!(update["old"].text(), state);
        // One reason can follow another.
        state = update["new"].text();
        let count = usize::from(state == "blocked");
        *counts.entry(update["reason"].text()).or_default() += count;
    }
    assert_eq!(state, "unblocked");
    counts
}

#[test]
fn what_stops_data_has_a_reason() {
    for (stream_window, window) in [(3000, 100_000), (100_000, 4000), (100_000, 100_000)] {
        let mut server = server_config();
        server.transport = transport(|config| {
            config.stream_receive_window = VarInt::from_u32(stream_window);
            config.receive_window = VarInt::from_u32(window);
        });
        let config = Config {
            importance: Importance::Extra,
            ..Config::default()
        };
        let mut network = network(server, &config);
        network.connect(client_config());
        network.run(ms(200));
        let id = network.client.conn().open(Dir::Uni).unwrap();
        network.client.send(id, pattern(60_000));
        network.run(ms(5000));
        assert_eq!(network.server.received[&id], (pattern(60_000), true));
        let [client, _] = both(&mut network);
        let of_stream = blocks(&client, "quic:stream_data_blocked_updated");
        assert_eq!(
            of_stream.contains_key("stream_flow_control"),
            stream_window == 3000
        );
        let of_connection = blocks(&client, "quic:connection_data_blocked_updated");
        let has = |reason| of_connection.contains_key(reason);
        assert_eq!(has("connection_flow_control"), window == 4000);
        assert_eq!(has("congestion_control"), stream_window == window);
        assert_eq!(has("pacing"), stream_window == window);
    }
}

/// Otherwise the changes of streams would pile up.
#[test]
fn a_stopped_log_forgets_streams() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.run(ms(200));
    let client = network.client.conn();
    client.stop_qlog();
    let id = client.open(Dir::Bidi).unwrap();
    client.write(id, b"abc").unwrap();
    assert!(client.streams.log.take().is_empty());
    assert!(take(client).is_empty());
}

/// Calls that do not tell the time must not fill the memory either.
#[test]
fn a_log_that_nobody_takes_stays_small_without_a_time() {
    let config = Config {
        max_buffer: 10_000,
        ..Config::default()
    };
    let mut network = network(server_config(), &config);
    network.connect(client_config());
    network.run(ms(200));
    let now = network.now;
    let client = network.client.conn();
    take(client);
    let id = client.open(Dir::Bidi).unwrap();
    for _ in 0..1000 {
        client.write(id, b"x").unwrap();
    }
    assert!(client.streams.log.take().is_empty());
    let capacity = client.qlog(now).unwrap().capacity();
    assert!(capacity <= 40_000, "{capacity}");
    let log = records(&take(client));
    let events = data(&log, "quic:stream_data_moved").len();
    assert!((20..200).contains(&events), "{events}");
    assert_eq!(data(&log, "loglevel:warning").len(), 1);
}
