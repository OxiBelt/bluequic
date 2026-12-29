//! GOAWAY.

use super::*;

#[test]
fn a_server_shuts_down_without_losing_requests() {
    let mut pair = Pair::default();
    let first = pair.client.send_request(&get("/1"));
    pair.client.finish(first);
    pair.run();
    let server = &mut pair.server;
    server.http.announce_shutdown(&mut server.quic);
    // This one is sent before the client knows, and served.
    let second = pair.client.send_request(&get("/2"));
    pair.client.finish(second);
    pair.run();
    let events = pair.client.events();
    let id = varint((1 << 62) - 4);
    assert!(events.contains(&Event::GoAway { id }));
    let client = &mut pair.client;
    let sent = client.http.send_request(&mut client.quic, &get("/3"));
    assert_eq!(sent, Err(SendError::GoingAway));

    let server = &mut pair.server;
    server.http.shutdown(&mut server.quic);
    // It does not go up again.
    server.http.announce_shutdown(&mut server.quic);
    server.http.shutdown(&mut server.quic);
    pair.run();
    assert_eq!(pair.client.events(), [Event::GoAway { id: varint(8) }]);
    for id in [first, second] {
        assert_eq!(pair.server.receive_all(id).0.len(), 2);
        pair.server.send_response(id, 200);
        pair.server.finish(id);
    }
    assert!(pair.server.http.is_idle());
    pair.run();
    for id in [first, second] {
        assert_eq!(pair.client.receive_all(id).0.len(), 2);
    }
    assert!(pair.client.http.is_idle());
}

#[test]
fn a_request_that_crosses_the_goaway_is_rejected() {
    let mut pair = Pair::default();
    let server = &mut pair.server;
    server.http.shutdown(&mut server.quic);
    let id = pair.client.send_request(&get("/"));
    assert_eq!(pair.client.send_data(id, b"x"), Ok(1));
    pair.run();
    let code = ErrorCode::REQUEST_REJECTED.into();
    assert_eq!(pair.server.events(), []);
    assert_eq!(pair.server.quic.stopped[&id], code);
    assert_eq!(pair.server.quic.resets[&id], code);
    assert_eq!(pair.client.receive(id), Err(ReceiveError::Rejected));
    assert_eq!(pair.client.receive(id), Err(ReceiveError::Closed));
    assert!(pair.client.http.is_idle());
}

/// The client need not wait for the server to refuse each request.
#[test]
fn a_goaway_rejects_later_requests() {
    let (mut raw, control) = Raw::with_control(Side::Client);
    let served = raw.peer.send_request(&get("/"));
    let rejected = raw.peer.send_request(&get("/"));
    raw.write(control, &[0x07, 1, 4]);
    let events = [
        Event::GoAway { id: varint(4) },
        Event::Stopped {
            id: rejected,
            code: ErrorCode::REQUEST_REJECTED,
        },
        Event::Readable { id: rejected },
    ];
    assert_eq!(raw.peer.events(), events);
    let sent = raw.peer.send_data(rejected, b"x");
    assert_eq!(sent, Err(SendError::GoingAway));
    let code = ErrorCode::REQUEST_CANCELLED.into();
    assert_eq!(raw.peer.quic.resets[&rejected], code);
    assert_eq!(raw.peer.receive(rejected), Err(ReceiveError::Rejected));
    assert_eq!(raw.peer.receive(served), Err(ReceiveError::Blocked));
    assert_eq!(raw.peer.send_data(served, b"x"), Ok(1));
}

#[test]
fn a_rejected_request_is_known_by_its_code() {
    let mut raw = Raw::new(Side::Client, Config::default());
    let id = raw.peer.send_request(&get("/"));
    raw.deliver();
    let code = ErrorCode::REQUEST_REJECTED.into();
    raw.other.reset(id, code).unwrap();
    raw.deliver();
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Rejected));
    assert!(raw.peer.http.is_idle());
}

#[test]
fn invalid_goaway_frames_end_the_connection() {
    // Not a request stream, and higher than the last one.
    for bytes in [&[0x07, 1, 5][..], &[0x07, 1, 4, 0x07, 1, 8]] {
        let (mut raw, control) = Raw::with_control(Side::Client);
        raw.write(control, bytes);
        assert_eq!(raw.peer.error(), Some(ErrorCode::ID_ERROR));
    }
    // A client sends push IDs.
    let (mut raw, control) = Raw::with_control(Side::Server);
    raw.write(control, &[0x07, 1, 5, 0x07, 1, 5]);
    let event = Event::GoAway { id: varint(5) };
    assert_eq!(raw.peer.events(), [event]);
    raw.write(control, &[0x07, 1, 6]);
    assert_eq!(raw.peer.error(), Some(ErrorCode::ID_ERROR));
}
