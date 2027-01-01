//! Priorities of responses.

use super::*;
use crate::priority::Priority;

const URGENT: Priority = Priority::new(1, false);
const LAZY: Priority = Priority::new(6, true);

fn with_priority(path: &str, priority: &str) -> Request {
    let mut request = get(path);
    request.fields.push("priority", priority).unwrap();
    request
}

/// The priority and turns that the transport has for a stream.
fn scheduled(peer: &Peer, id: StreamId) -> (i32, bool) {
    let tx = &peer.quic.sending[&id];
    (tx.priority, tx.incremental)
}

fn update(ty: u64, id: u8, value: &str) -> Vec<u8> {
    frame(ty, &[&[id], value.as_bytes()].concat())
}

#[test]
fn a_response_has_the_priority_of_the_request() {
    let mut pair = Pair::default();
    let plain = pair.client.send_request(&get("/"));
    let urgent = pair.client.send_request(&with_priority("/", "u=1"));
    let lazy = pair.client.send_request(&with_priority("/", "u=6, i"));
    assert_eq!(pair.client.http.priority(lazy), Some(LAZY));
    pair.run();
    let expected = [
        (plain, Priority::default(), (4, false)),
        (urgent, URGENT, (6, false)),
        (lazy, LAZY, (1, true)),
    ];
    for (id, priority, transport) in expected {
        assert!(pair.server.receive(id).is_ok());
        assert_eq!(pair.server.http.priority(id), Some(priority));
        assert_eq!(scheduled(&pair.server, id), transport);
    }
    assert_eq!(pair.server.http.priority(stream(400)), None);
}

#[test]
fn a_client_changes_the_priority() {
    let mut pair = Pair::default();
    let id = pair.client.send_request(&with_priority("/", "u=1"));
    pair.client.finish(id);
    pair.run();
    pair.server.receive_all(id);
    pair.server.events();
    let client = &mut pair.client;
    let set =
        |client: &mut Peer, id, priority| client.http.set_priority(&mut client.quic, id, priority);
    assert_eq!(set(client, id, LAZY), Ok(()));
    pair.run();
    let priority = LAZY;
    let event = Event::Reprioritized { id, priority };
    assert_eq!(pair.server.events(), [event]);
    assert_eq!(scheduled(&pair.server, id), (1, true));
    // The default goes as an empty value.
    assert_eq!(set(&mut pair.client, id, Priority::default()), Ok(()));
    pair.run();
    assert_eq!(scheduled(&pair.server, id), (4, false));

    pair.server.send_response(id, 200);
    pair.server.finish(id);
    pair.run();
    pair.client.receive_all(id);
    assert_eq!(set(&mut pair.client, id, LAZY), Err(SendError::Closed));
    // One that is late has no effect.
    let server = &mut pair.server;
    server.events();
    assert_eq!(set(server, id, LAZY), Err(SendError::Closed));
}

/// Frames on the control stream can overtake the request.
#[test]
fn an_update_before_the_request_overrides_it() {
    let mut pair = Pair::default();
    let id = pair.client.send_request(&with_priority("/", "u=1"));
    let client = &mut pair.client;
    client
        .http
        .set_priority(&mut client.quic, id, LAZY)
        .unwrap();
    let control = stream(2);
    quic::deliver_stream(&mut client.quic, &mut pair.server.quic, control, usize::MAX);
    pair.server.handle_events();
    assert_eq!(pair.server.events(), []);
    pair.run();
    assert_eq!(pair.server.http.priority(id), Some(LAZY));
    assert!(pair.server.receive(id).is_ok());
    assert_eq!(pair.server.http.priority(id), Some(LAZY));
    assert_eq!(scheduled(&pair.server, id), (1, true));
}

#[test]
fn a_server_changes_the_priority() {
    let mut pair = Pair::default();
    let id = pair.client.send_request(&with_priority("/", "u=6, i"));
    pair.run();
    let server = &mut pair.server;
    server.receive(id).unwrap();
    server
        .http
        .set_priority(&mut server.quic, id, URGENT)
        .unwrap();
    assert_eq!(scheduled(server, id), (6, false));
    server
        .http
        .set_priority(&mut server.quic, id, LAZY)
        .unwrap();
    // The response says nothing about `i`, and an interim one nothing at all.
    let mut response = Response::new(103);
    response.fields.push("priority", "u=0").unwrap();
    let mut send = |response: &Response| {
        let sent = server.http.send_response(&mut server.quic, id, response);
        sent.unwrap();
        scheduled(server, id)
    };
    assert_eq!(send(&response), (1, true));
    response.status = 200;
    assert_eq!(send(&response), (7, true));
}

/// A tunnel shares the bandwidth, whatever the client says.
#[test]
fn a_tunnel_does_not_hold_others_up() {
    let mut pair = Pair::default();
    let id = pair
        .client
        .send_request(&Request::connect("example.com:443"));
    pair.run();
    pair.server.receive(id).unwrap();
    assert_eq!(pair.server.http.priority(id), Some(Priority::default()));
    assert_eq!(scheduled(&pair.server, id), (4, true));
    // A refusal is a response like others.
    pair.server.send_response(id, 403);
    assert_eq!(scheduled(&pair.server, id), (4, false));
}

#[test]
fn invalid_updates_end_the_connection() {
    let id_error = ErrorCode::ID_ERROR;
    let cases = [
        (frame(ty::PRIORITY_UPDATE, &[]), ErrorCode::FRAME_ERROR),
        (frame(ty::PRIORITY_UPDATE, &[0x40]), ErrorCode::FRAME_ERROR),
        (update(ty::PRIORITY_UPDATE, 1, "u=1"), id_error),
        (update(ty::PRIORITY_UPDATE, 2, "u=1"), id_error),
        // The limit is 100 streams: the last one is 396.
        (frame(ty::PRIORITY_UPDATE, &[0x41, 0x90]), id_error),
        (update(ty::PRIORITY_UPDATE_PUSH, 0, "u=1"), id_error),
    ];
    for (bytes, code) in cases {
        let (mut raw, control) = Raw::with_control(Side::Server);
        raw.write(control, &bytes);
        assert_eq!(raw.peer.error(), Some(code), "{bytes:?}");
    }
    // Only a client sends them, and only there.
    let unexpected = Some(ErrorCode::FRAME_UNEXPECTED);
    for ty in [ty::PRIORITY_UPDATE, ty::PRIORITY_UPDATE_PUSH] {
        let bytes = update(ty, 0, "u=1");
        let (mut raw, control) = Raw::with_control(Side::Client);
        raw.write(control, &bytes);
        assert_eq!(raw.peer.error(), unexpected);
        let mut raw = Raw::new(Side::Server, Config::default());
        let id = raw.open(Dir::Bidi, &bytes);
        assert_eq!(raw.peer.receive(id), Err(ReceiveError::Closed));
        assert_eq!(raw.peer.error(), unexpected);
    }
}

#[test]
fn updates_that_say_nothing_useful_are_ignored() {
    let (mut raw, control) = Raw::with_control(Side::Server);
    let id = raw.open(Dir::Bidi, &request_frame());
    raw.write(control, &update(ty::PRIORITY_UPDATE, 0, "u=1, ("));
    raw.write(control, &update(ty::PRIORITY_UPDATE, 0, "u=9, i=5, x"));
    assert_eq!(raw.peer.http.priority(id), Some(Priority::default()));
    // The stream is over.
    let code = ErrorCode::NO_ERROR;
    raw.peer.http.stop(&mut raw.peer.quic, id, code);
    raw.peer.http.reset(&mut raw.peer.quic, id, code);
    raw.write(control, &update(ty::PRIORITY_UPDATE, 0, "u=1"));
    assert!(raw.peer.http.early_priorities.is_empty());
    // After a shutdown, no request follows.
    raw.peer.http.shutdown(&mut raw.peer.quic);
    raw.write(control, &update(ty::PRIORITY_UPDATE, 4, "u=1"));
    assert!(raw.peer.http.early_priorities.is_empty());
    let reprioritized = |event: &Event| matches!(event, Event::Reprioritized { .. });
    assert!(!raw.peer.events().iter().any(reprioritized));
}
