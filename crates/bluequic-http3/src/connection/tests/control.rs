//! The unidirectional streams and QPACK between the two sides.

use super::*;

const SETTINGS: &[u8] = &[0x00, 0x04, 0x00];

/// The error of a side after one unidirectional stream with these bytes.
fn error_of(side: Side, bytes: &[u8]) -> Option<ErrorCode> {
    let mut raw = Raw::new(side, Config::default());
    raw.open(Dir::Uni, bytes);
    raw.peer.error()
}

fn after_settings(frame: &[u8]) -> Vec<u8> {
    [SETTINGS, frame].concat()
}

#[test]
fn both_sides_send_their_settings_first() {
    for side in [Side::Client, Side::Server] {
        let config = Config {
            grease: Some(6),
            ..Config::default()
        };
        let mut raw = Raw::new(side, config.clone());
        raw.deliver();
        let [control, encoder, decoder] =
            [0, 1, 2].map(|index| StreamId::new(side, Dir::Uni, index).unwrap());
        let mut expected = vec![0x00];
        expected.extend(frame(ty::SETTINGS, &config.settings().encode()));
        // A frame without meaning follows.
        let bytes = raw.read(control);
        assert_eq!(bytes[..expected.len()], expected);
        assert_eq!(bytes[expected.len()..], [0x40, 0xdb, 2, 0, 0]);
        assert_eq!(raw.read(encoder), [0x02]);
        assert_eq!(raw.read(decoder), [0x03]);
        assert_eq!(raw.peer.quic.sending[&control].priority, 8);
    }
}

#[test]
fn errors_of_the_control_stream() {
    let unexpected = ErrorCode::FRAME_UNEXPECTED;
    let cases = [
        (vec![0x00, 0x07, 1, 0], ErrorCode::MISSING_SETTINGS),
        (vec![0x00, 0x21, 0], ErrorCode::MISSING_SETTINGS),
        (after_settings(&[0x04, 0]), unexpected),
        (after_settings(&[0x00, 0]), unexpected),
        (after_settings(&[0x01, 0]), unexpected),
        (after_settings(&[0x05, 0]), unexpected),
        (after_settings(&[0x02, 0]), unexpected),
        (after_settings(&[0x06, 0]), unexpected),
        (after_settings(&[0x08, 0]), unexpected),
        (after_settings(&[0x09, 0]), unexpected),
        // Too short and too long.
        (after_settings(&[0x07, 0]), ErrorCode::FRAME_ERROR),
        (after_settings(&[0x07, 1, 0x40]), ErrorCode::FRAME_ERROR),
        (after_settings(&[0x07, 2, 0, 0]), ErrorCode::FRAME_ERROR),
        (after_settings(&[0x03, 1, 0]), ErrorCode::ID_ERROR),
        (vec![0x00, 0x04, 1, 0x06], ErrorCode::FRAME_ERROR),
        (vec![0x00, 0x04, 2, 0x02, 0], ErrorCode::SETTINGS_ERROR),
        (
            vec![0x00, 0x04, 4, 0x06, 0, 0x06, 0],
            ErrorCode::SETTINGS_ERROR,
        ),
        (vec![0x00, 0x04, 0x80, 1, 0, 0], ErrorCode::EXCESSIVE_LOAD),
    ];
    for (bytes, code) in cases {
        for side in [Side::Client, Side::Server] {
            assert_eq!(error_of(side, &bytes), Some(code), "{bytes:?}");
        }
    }
    let max_push_id = |max| after_settings(&[0x0d, 1, 5, 0x0d, 1, max]);
    assert_eq!(error_of(Side::Client, &max_push_id(5)), Some(unexpected));
    assert_eq!(error_of(Side::Server, &max_push_id(5)), None);
    let error = error_of(Side::Server, &max_push_id(4));
    assert_eq!(error, Some(ErrorCode::ID_ERROR));
    // Unknown frames mean nothing, whatever their size.
    let unknown = after_settings(&frame(0x21, &[0; 20_000]));
    assert_eq!(error_of(Side::Client, &unknown), None);
}

#[test]
fn errors_of_stream_creation() {
    let creation = ErrorCode::STREAM_CREATION_ERROR;
    assert_eq!(error_of(Side::Server, &[0x01, 0]), Some(creation));
    let error = error_of(Side::Client, &[0x01, 0]);
    assert_eq!(error, Some(ErrorCode::ID_ERROR));
    for ty in [0x00, 0x02, 0x03] {
        let mut raw = Raw::new(Side::Server, Config::default());
        raw.open(Dir::Uni, &[ty]);
        assert_eq!(raw.peer.error(), None);
        raw.open(Dir::Uni, &[ty]);
        assert_eq!(raw.peer.error(), Some(creation));
    }
    let mut raw = Raw::new(Side::Client, Config::default());
    raw.open(Dir::Bidi, &[0x40]);
    assert_eq!(raw.peer.error(), Some(creation));
}

#[test]
fn unknown_streams_are_stopped() {
    let mut raw = Raw::new(Side::Server, Config::default());
    let id = raw.open(Dir::Uni, &[0x40, 0x41, 1, 2, 3]);
    let code = ErrorCode::STREAM_CREATION_ERROR.into();
    assert_eq!(raw.peer.quic.stopped[&id], code);
    // These end before the type is known.
    let id = raw.open(Dir::Uni, &[0x40]);
    raw.finish(id);
    let id = raw.open(Dir::Uni, &[]);
    raw.other.reset(id, varint(1)).unwrap();
    raw.deliver();
    assert_eq!(raw.peer.events(), []);
    assert!(raw.peer.http.incoming.is_empty());
}

#[test]
fn critical_streams_must_stay_open() {
    let closed = Some(ErrorCode::CLOSED_CRITICAL_STREAM);
    for bytes in [SETTINGS, &[0x02], &[0x03]] {
        for is_reset in [false, true] {
            let mut raw = Raw::new(Side::Server, Config::default());
            let id = raw.open(Dir::Uni, bytes);
            if is_reset {
                raw.other.reset(id, varint(1)).unwrap();
                raw.deliver();
            } else {
                raw.finish(id);
            }
            assert_eq!(raw.peer.error(), closed);
        }
    }
    for index in 0..3 {
        let mut raw = Raw::new(Side::Server, Config::default());
        raw.deliver();
        let id = StreamId::new(Side::Server, Dir::Uni, index).unwrap();
        raw.other.stop(id, varint(1)).unwrap();
        quic::deliver_stops(&mut raw.other, &mut raw.peer.quic);
        raw.peer.handle_events();
        assert_eq!(raw.peer.error(), closed);
    }
}

/// The transport may permit streams only after the handshake.
#[test]
fn critical_streams_open_when_the_peer_permits_them() {
    let mut raw = Raw {
        peer: Peer::new(Side::Client, Config::default()),
        other: Quic::new(Side::Server),
    };
    raw.peer.quic.set_limit(Dir::Uni, 0);
    raw.peer.start();
    assert!(raw.peer.quic.sending.is_empty());
    raw.peer.quic.set_limit(Dir::Uni, 1);
    raw.peer.handle_events();
    assert_eq!(raw.peer.quic.sending.len(), 1);
    raw.peer.quic.set_limit(Dir::Uni, 3);
    raw.deliver();
    assert_eq!(raw.peer.quic.sending.len(), 3);
    assert_eq!(raw.read(stream(6)), [0x02]);
}

/// Streams that opened before the state machine existed are read.
#[test]
fn start_takes_streams_that_are_there() {
    let mut pair = Pair {
        client: Peer::new(Side::Client, Config::default()),
        server: Peer::new(Side::Server, Config::default()),
    };
    pair.client.start();
    let id = pair.client.send_request(&get("/"));
    deliver(&mut pair.client.quic, &mut pair.server.quic);
    pair.server.quic.events.clear();
    pair.server.start();
    let events = pair.server.events();
    assert_eq!(events, [Event::Settings, Event::Incoming { id }]);
    assert!(pair.server.receive(id).is_ok());
}

/// Sends a request whose section refers to the dynamic table, and returns
/// what is on its way.
fn compressed_pair() -> (Pair, StreamId, Request) {
    let mut pair = Pair::default();
    let mut request = get("/");
    request.fields.push("user-agent", "test").unwrap();
    let id = pair.client.send_request(&request);
    (pair, id, request)
}

#[test]
fn a_section_waits_for_the_dynamic_table() {
    let (mut pair, id, request) = compressed_pair();
    let (client, server) = (&mut pair.client.quic, &mut pair.server.quic);
    // The request overtakes the instructions.
    quic::deliver_stream(client, server, id, usize::MAX);
    pair.server.handle_events();
    assert_eq!(pair.server.receive(id), Err(ReceiveError::Blocked));
    pair.server.events();
    pair.run();
    assert_eq!(pair.server.events(), [Event::Readable { id }]);
    assert_eq!(pair.server.receive(id), Ok(Received::Request(request)));
    // The acknowledgment is accepted.
    pair.run();
    assert_eq!(pair.client.error(), None);
}

#[test]
fn a_waiting_section_can_be_given_up() {
    let (mut pair, id, _) = compressed_pair();
    let (client, server) = (&mut pair.client.quic, &mut pair.server.quic);
    quic::deliver_stream(client, server, id, usize::MAX);
    pair.server.handle_events();
    assert_eq!(pair.server.receive(id), Err(ReceiveError::Blocked));
    pair.server.events();
    let server = &mut pair.server;
    let code = ErrorCode::NO_ERROR;
    server.http.stop(&mut server.quic, id, code);
    server.http.reset(&mut server.quic, id, code);
    pair.run();
    assert_eq!(pair.server.events(), []);
    let events = [Event::Readable { id }, Event::Stopped { id, code }];
    assert_eq!(pair.client.events(), events);
}

#[test]
fn a_reset_while_the_section_waits_is_noticed() {
    let (mut pair, id, _) = compressed_pair();
    let (client, server) = (&mut pair.client.quic, &mut pair.server.quic);
    quic::deliver_stream(client, server, id, usize::MAX);
    pair.server.handle_events();
    assert_eq!(pair.server.receive(id), Err(ReceiveError::Blocked));
    let code = ErrorCode::REQUEST_CANCELLED;
    let client = &mut pair.client;
    client.http.reset(&mut client.quic, id, code);
    pair.server.events();
    quic::deliver_stream(&mut client.quic, &mut pair.server.quic, id, usize::MAX);
    pair.server.handle_events();
    assert_eq!(pair.server.events(), [Event::Readable { id }]);
    assert_eq!(pair.server.receive(id), Err(ReceiveError::Reset(code)));
}

/// No instruction may wait for flow control while a section needs it.
#[test]
fn a_blocked_encoder_stream_makes_no_section_wait() {
    let (client, server) = (Config::default(), Config::default());
    let mut pair = Pair {
        client: Peer::new(Side::Client, client),
        server: Peer::new(Side::Server, server),
    };
    pair.client.start();
    let encoder_stream = stream(6);
    // The type of the stream, and the capacity that will follow.
    pair.client
        .quic
        .sending
        .get_mut(&encoder_stream)
        .unwrap()
        .credit = 0;
    pair.server.start();
    pair.run();
    assert_eq!(pair.client.events(), [Event::Settings]);
    let mut request = get("/");
    request.fields.push("user-agent", "test").unwrap();
    let id = pair.client.send_request(&request);
    pair.run();
    assert_eq!(pair.server.receive(id), Ok(Received::Request(request)));
    pair.client.quic.add_credit(encoder_stream, 100);
    pair.client.handle_events();
    pair.run();
    assert_eq!(pair.server.error(), None);
}

#[test]
fn a_blocked_decoder_stream_does_not_grow_without_bound() {
    let mut raw = Raw::new(Side::Server, Config::default());
    let decoder_stream = StreamId::new(Side::Server, Dir::Uni, 2).unwrap();
    raw.peer
        .quic
        .sending
        .get_mut(&decoder_stream)
        .unwrap()
        .credit = 0;
    // Set the capacity, insert an entry and duplicate it all the time.
    let start = [0x02, 0x3f, 0x81, 0x1f, 0x41, b'a', 0x01, b'b'];
    let id = raw.open(Dir::Uni, &start);
    for _ in 0..=64 << 10 {
        raw.other.add_credit(id, 1);
        raw.write(id, &[0x00]);
        if let Some(error) = raw.peer.error() {
            assert_eq!(error, ErrorCode::EXCESSIVE_LOAD);
            assert!(raw.peer.http.incoming.is_empty());
            return;
        }
    }
    panic!("no error");
}

fn remembered(max_field_section_size: u32, capacity: u32) -> Config {
    let settings = Settings {
        max_field_section_size: Some(max_field_section_size.into()),
        qpack_max_table_capacity: capacity.into(),
        qpack_blocked_streams: 16u32.into(),
        others: Vec::new(),
    };
    Config {
        remembered_settings: Some(settings),
        ..Config::default()
    }
}

/// A 0-RTT request uses the settings of the earlier connection.
#[test]
fn zero_rtt_uses_the_remembered_settings() {
    let mut pair = Pair {
        client: Peer::new(Side::Client, remembered(300, 4096)),
        server: Peer::new(Side::Server, Config::default()),
    };
    pair.client.start();
    pair.server.start();
    let mut request = get("/");
    request.fields.push("user-agent", "test").unwrap();
    let id = pair.client.send_request(&request);
    // It uses the dynamic table.
    assert!(pair.client.quic.queued(stream(6)) > "test".len());
    let mut large = request.clone();
    large.fields.push("x", "a".repeat(200)).unwrap();
    let client = &mut pair.client;
    let sent = client.http.send_request(&mut client.quic, &large);
    assert_eq!(sent, Err(SendError::TooLarge));
    pair.run();
    assert_eq!(pair.server.receive(id), Ok(Received::Request(request)));
    pair.run();
    assert_eq!(pair.client.error(), None);
}

#[test]
fn settings_must_fit_those_of_the_zero_rtt_data() {
    let cases = [
        (remembered(1 << 20, 4096), ErrorCode::SETTINGS_ERROR),
        (remembered(200, 5000), ErrorCode::QPACK_DECODER_STREAM_ERROR),
    ];
    for (config, code) in cases {
        let mut pair = Pair {
            client: Peer::new(Side::Client, config),
            server: Peer::new(Side::Server, Config::default()),
        };
        pair.server.start();
        pair.client.start();
        pair.run();
        assert_eq!(pair.client.error(), Some(code));
    }
}
