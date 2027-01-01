//! Server push.

use super::*;
use crate::priority::Priority;

fn push(id: u64) -> PushId {
    PushId(varint(id))
}

/// A pair whose client permits pushes up to this ID.
fn pair(max: u64) -> Pair {
    let config = Config {
        max_push_id: Some(push(max)),
        ..Config::default()
    };
    let mut pair = Pair {
        client: Peer::new(Side::Client, config),
        server: Peer::new(Side::Server, Config::default()),
    };
    pair.client.start();
    pair.server.start();
    pair.run();
    assert_eq!(pair.client.events(), [Event::Settings]);
    let expected = [Event::Settings, Event::PushAvailable { max: push(max) }];
    assert_eq!(pair.server.events(), expected);
    pair
}

impl Peer {
    fn promise(&mut self, id: StreamId, request: &Request) -> Result<PushId, SendError> {
        self.http.promise_push(&mut self.quic, id, request)
    }

    fn send_push(&mut self, push_id: PushId, status: u16) -> Result<StreamId, SendError> {
        let response = Response::new(status);
        self.http.send_push(&mut self.quic, push_id, &response)
    }

    fn cancel_push(&mut self, push_id: PushId) {
        self.http.cancel_push(&mut self.quic, push_id);
    }
}

/// A pair with an open request that the server received.
fn pair_with_request(max: u64) -> (Pair, StreamId) {
    let mut pair = pair(max);
    let id = pair.client.send_request(&get("/"));
    pair.run();
    pair.server.receive(id).unwrap();
    pair.server.events();
    (pair, id)
}

fn goaway(peer: &mut Peer) {
    peer.http.shutdown(&mut peer.quic);
}

#[test]
fn a_push_arrives_with_its_promise() {
    let (mut pair, id) = pair_with_request(0);
    let mut pushed = get("/style.css");
    pushed.fields.push("priority", "u=1").unwrap();
    let push_id = pair.server.promise(id, &pushed).unwrap();
    assert_eq!(push_id, push(0));
    assert_eq!(pair.server.promise(id, &pushed), Err(SendError::Blocked));
    pair.server.send_response(id, 200);
    pair.server.finish(id);
    let stream = pair.server.send_push(push_id, 103).unwrap();
    assert_eq!(pair.server.quic.sending[&stream].priority, 6);
    assert_eq!(
        pair.server.send_push(push_id, 200),
        Err(SendError::OutOfOrder)
    );
    pair.server.send_response(stream, 200);
    assert_eq!(pair.server.send_data(stream, b"body"), Ok(4));
    pair.server.finish(stream);
    pair.run();
    let events = pair.client.events();
    assert!(events.contains(&Event::Pushed {
        push_id,
        id: stream
    }));
    let request = pushed;
    let expected = [
        Received::PushPromise { push_id, request },
        Received::Response(Response::new(200)),
        Received::End,
    ];
    assert_eq!(pair.client.receive_all(id).0, expected);
    let urgent = Some(Priority::new(1, false));
    assert_eq!(pair.client.http.priority(stream), urgent);
    let (parts, content) = pair.client.receive_all(stream);
    let expected = [
        Received::Response(Response::new(103)),
        Received::Response(Response::new(200)),
        Received::End,
    ];
    assert_eq!(parts, expected);
    assert_eq!(content, b"body");
    pair.client.finish(id);
    pair.run();
    pair.server.receive_all(id);
    assert!(pair.client.http.is_idle() && pair.server.http.is_idle());

    // The client permits another one. A lower limit has no effect.
    for max in [1, 0] {
        let client = &mut pair.client;
        client.http.allow_pushes(&mut client.quic, push(max));
    }
    pair.run();
    let events = pair.server.events();
    assert!(events.contains(&Event::PushAvailable { max: push(1) }));
    assert_eq!(pair.client.error(), None);
}

#[test]
fn only_a_server_pushes_and_only_what_is_safe() {
    let (mut pair, id) = pair_with_request(5);
    let out_of_order = Err(SendError::OutOfOrder);
    assert_eq!(pair.client.promise(id, &get("/")), out_of_order);
    let mut post = get("/");
    post.method = "POST".into();
    let mut with_content = get("/");
    with_content.fields.push("content-length", "1").unwrap();
    let mut without_authority = get("/");
    without_authority.authority = None;
    without_authority.fields.push("host", "a").unwrap();
    for request in [post, with_content, without_authority] {
        let result = pair.server.promise(id, &request);
        assert!(matches!(result, Err(SendError::Invalid(_))));
    }
    assert_eq!(pair.server.send_push(push(0), 200), Err(SendError::Closed));
    // Not without a request.
    pair.server.send_response(id, 200);
    pair.server.finish(id);
    let result = pair.server.promise(id, &get("/"));
    assert_eq!(result, Err(SendError::Closed));
    // Not on a push stream.
    let id = pair.client.send_request(&get("/"));
    pair.run();
    let push_id = pair.server.promise(id, &get("/")).unwrap();
    let stream = pair.server.send_push(push_id, 200).unwrap();
    assert_eq!(pair.server.promise(stream, &get("/")), out_of_order);
}

#[test]
fn a_push_waits_for_a_stream() {
    let (mut pair, id) = pair_with_request(0);
    let push_id = pair.server.promise(id, &get("/")).unwrap();
    let server = &mut pair.server;
    server.quic.set_limit(Dir::Uni, 3);
    assert_eq!(server.send_push(push_id, 200), Err(SendError::Blocked));
    server.quic.set_limit(Dir::Uni, 4);
    server.handle_events();
    assert_eq!(server.events(), [Event::Available]);
    assert!(server.send_push(push_id, 200).is_ok());
    // Nobody waits any more.
    server.quic.open(Dir::Uni);
    server.quic.set_limit(Dir::Uni, 5);
    server.handle_events();
    assert_eq!(server.events(), []);
}

/// The stream of a push can overtake the promise.
#[test]
fn a_push_can_be_complete_before_its_promise() {
    let (mut pair, id) = pair_with_request(0);
    let mut request = get("/");
    request.method = "HEAD".into();
    let push_id = pair.server.promise(id, &request).unwrap();
    let mut response = Response::new(200);
    response.fields.push("content-length", "5").unwrap();
    let server = &mut pair.server;
    let stream = server.http.send_push(&mut server.quic, push_id, &response);
    let stream = stream.unwrap();
    let sent = server.send_data(stream, b"x");
    assert_eq!(sent, Err(SendError::OutOfOrder));
    server.finish(stream);
    quic::deliver_stream(&mut server.quic, &mut pair.client.quic, stream, usize::MAX);
    pair.client.handle_events();
    // A HEAD request is not known yet.
    let expected = [Received::Response(response), Received::End];
    assert_eq!(pair.client.receive_all(stream).0, expected);
    pair.run();
    let promise = Received::PushPromise { push_id, request };
    assert_eq!(pair.client.receive_all(id).0, [promise]);
    assert_eq!(pair.client.error(), None);
}

#[test]
fn a_server_cancels_a_push() {
    let (mut pair, id) = pair_with_request(1);
    let unsent = pair.server.promise(id, &get("/1")).unwrap();
    let sent = pair.server.promise(id, &get("/2")).unwrap();
    let stream = pair.server.send_push(sent, 200).unwrap();
    pair.run();
    pair.client.events();
    assert_eq!(pair.client.receive_all(id).0.len(), 2);
    assert_eq!(pair.client.receive_all(stream).0.len(), 1);
    pair.server.cancel_push(unsent);
    pair.server.cancel_push(unsent);
    pair.server.cancel_push(sent);
    pair.run();
    let events = pair.client.events();
    let cancelled = Event::PushCancelled { push_id: unsent };
    let expected = [cancelled, Event::Readable { id: stream }];
    assert_eq!(events, expected);
    let code = ErrorCode::REQUEST_CANCELLED;
    assert_eq!(pair.client.receive(stream), Err(ReceiveError::Reset(code)));
    assert_eq!(pair.server.send_push(unsent, 200), Err(SendError::Closed));
    assert_eq!(pair.server.send_data(stream, b"x"), Err(SendError::Closed));
    assert_eq!(pair.server.events(), []);
}

#[test]
fn a_client_cancels_a_push() {
    let (mut pair, id) = pair_with_request(2);
    let unsent = pair.server.promise(id, &get("/1")).unwrap();
    let sent = pair.server.promise(id, &get("/2")).unwrap();
    let late = pair.server.promise(id, &get("/3")).unwrap();
    let stream = pair.server.send_push(sent, 200).unwrap();
    pair.run();
    pair.client.events();
    assert_eq!(pair.client.receive_all(id).0.len(), 3);
    // One that was not promised is not mentioned to the server.
    for push_id in [unsent, sent, late, late, push(7)] {
        pair.client.cancel_push(push_id);
    }
    // This one crosses the cancellation.
    let late_stream = pair.server.send_push(late, 200).unwrap();
    pair.run();
    let code = ErrorCode::REQUEST_CANCELLED;
    let events = pair.server.events();
    for push_id in [unsent, late] {
        assert!(events.contains(&Event::PushCancelled { push_id }));
    }
    assert!(events.contains(&Event::Stopped { id: stream, code }));
    assert_eq!(events.len(), 3);
    assert_eq!(pair.client.events(), []);
    assert_eq!(pair.server.send_push(unsent, 200), Err(SendError::Closed));
    let sent = pair.server.send_data(late_stream, b"x");
    assert_eq!(sent, Err(SendError::Closed));
    assert_eq!(pair.server.http.streams.len(), 1);
    assert_eq!(pair.client.http.streams.len(), 1);
}

#[test]
fn a_client_that_shuts_down_takes_no_more_pushes() {
    let (mut pair, id) = pair_with_request(9);
    let known = pair.server.promise(id, &get("/1")).unwrap();
    pair.run();
    pair.client.receive_all(id);
    let crossing = pair.server.promise(id, &get("/2")).unwrap();
    goaway(&mut pair.client);
    pair.run();
    assert_eq!(pair.client.receive_all(id).0, []);
    let events = [
        Event::GoAway { id: varint(1) },
        Event::PushCancelled { push_id: crossing },
    ];
    assert_eq!(pair.server.events(), events);
    let promised = pair.server.promise(id, &get("/3"));
    assert_eq!(promised, Err(SendError::GoingAway));
    assert!(pair.server.send_push(known, 200).is_ok());
}

/// Even if the GOAWAY frame excludes no ID that would be used.
#[test]
fn nothing_is_promised_after_a_goaway() {
    let (mut pair, id) = pair_with_request(9);
    let client = &mut pair.client;
    client.http.announce_shutdown(&mut client.quic);
    // The same limit again is no news.
    client.quic.write(stream(2), &[0x0d, 1, 9]).unwrap();
    pair.run();
    let events = pair.server.events();
    assert!(matches!(events[..], [Event::GoAway { .. }]));
    let promised = pair.server.promise(id, &get("/"));
    assert_eq!(promised, Err(SendError::GoingAway));
}

#[test]
fn a_client_changes_the_priority_of_a_push() {
    let (mut pair, id) = pair_with_request(0);
    let push_id = pair.server.promise(id, &get("/1")).unwrap();
    let stream = pair.server.send_push(push_id, 200).unwrap();
    pair.run();
    let priority = Priority::new(6, true);
    let set = |client: &mut Peer| {
        let set = client.http.set_priority(&mut client.quic, stream, priority);
        set.unwrap();
    };
    // The promise was not received yet.
    set(&mut pair.client);
    pair.run();
    assert_eq!(pair.server.events(), []);
    pair.client.receive(id).unwrap();
    set(&mut pair.client);
    pair.run();
    let event = Event::Reprioritized {
        id: stream,
        priority,
    };
    assert_eq!(pair.server.events(), [event]);
    assert_eq!(pair.server.quic.sending[&stream].priority, 1);
}

/// A client with a request, and the control stream of its server.
fn raw_client(max: Option<u64>) -> (Raw, StreamId, StreamId) {
    let config = Config {
        max_push_id: max.map(push),
        ..Config::default()
    };
    let mut raw = Raw::new(Side::Client, config);
    let control = raw.open(Dir::Uni, &[0x00, 0x04, 0x00]);
    let id = raw.peer.send_request(&get("/"));
    raw.deliver();
    raw.peer.events();
    (raw, id, control)
}

/// A PUSH_PROMISE frame.
fn promise(push_id: u8, method: &str, path: &str) -> Vec<u8> {
    let section = headers(&[
        (":method", method),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
    ]);
    // Without the header of the HEADERS frame.
    let payload = [&[push_id], &section[2..]].concat();
    frame(ty::PUSH_PROMISE, &payload)
}

#[test]
fn a_promise_can_come_twice_if_it_is_the_same() {
    let (mut raw, id, _) = raw_client(Some(3));
    let same = promise(2, "GET", "/a");
    raw.write(id, &[&same[..], &same].concat());
    assert_eq!(raw.peer.receive_all(id).0.len(), 2);
    raw.write(id, &promise(2, "GET", "/b"));
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Closed));
    let error = Some(ErrorCode::GENERAL_PROTOCOL_ERROR);
    assert_eq!(raw.peer.error(), error);
}

/// The client cancels what a server must not push, and goes on.
#[test]
fn unsafe_promises_are_cancelled() {
    let (mut raw, id, _) = raw_client(Some(3));
    let control = stream(2);
    raw.read(control);
    raw.write(id, &promise(0, "POST", "/"));
    raw.write(id, &promise(1, "GET", "no slash"));
    raw.write(id, &promise(2, "GET", "/"));
    let (parts, _) = raw.peer.receive_all(id);
    assert!(matches!(parts[..], [Received::PushPromise { .. }]));
    raw.deliver();
    assert_eq!(raw.read(control), [0x03, 1, 0, 0x03, 1, 1]);
    // Its stream is of no interest.
    raw.peer.events();
    let push_stream = raw.open(Dir::Uni, &[0x01, 0]);
    let code = ErrorCode::REQUEST_CANCELLED.into();
    assert_eq!(raw.peer.quic.stopped[&push_stream], code);
    assert_eq!(raw.peer.events(), []);
}

#[test]
fn push_streams_with_a_wrong_id_end_the_connection() {
    for (max, bytes) in [
        (None, &[&[0x01, 0][..]][..]),
        (Some(1), &[&[0x01, 2]]),
        (Some(1), &[&[0x01, 1], &[0x01, 1]]),
    ] {
        let (mut raw, _, _) = raw_client(max);
        for bytes in bytes {
            assert_eq!(raw.peer.error(), None);
            raw.open(Dir::Uni, bytes);
        }
        assert_eq!(raw.peer.error(), Some(ErrorCode::ID_ERROR));
    }
    // One that ends before its push ID is no error.
    let (mut raw, _, _) = raw_client(Some(1));
    let id = raw.open(Dir::Uni, &[0x01]);
    raw.finish(id);
    assert_eq!(raw.peer.error(), None);
}

#[test]
fn a_used_push_id_stays_used() {
    let (mut raw, id, _) = raw_client(Some(9));
    for push_id in 0..3 {
        raw.write(id, &promise(push_id, "GET", "/"));
        raw.peer.receive(id).unwrap();
        let stream = raw.open(Dir::Uni, &[0x01, push_id]);
        raw.write(stream, &headers(&[(":status", "200")]));
        raw.finish(stream);
        raw.peer.receive_all(stream);
    }
    // Nothing is left of them.
    let pushes = alloc::format!("{:?}", raw.peer.http.pushes);
    assert!(pushes.contains("known: {}"), "{pushes}");
    // Another promise is ignored, another stream is not.
    raw.write(id, &promise(1, "GET", "/other"));
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Blocked));
    raw.peer.events();
    raw.open(Dir::Uni, &[0x01, 1]);
    assert_eq!(raw.peer.error(), Some(ErrorCode::ID_ERROR));
}

#[test]
fn frames_about_pushes_with_a_wrong_id_end_the_connection() {
    let id_error = Some(ErrorCode::ID_ERROR);
    // A client without permission, and above the limit.
    for (max, push_id) in [(None, 0), (Some(1), 2)] {
        let (mut raw, id, _) = raw_client(max);
        raw.write(id, &promise(push_id, "GET", "/"));
        assert_eq!(raw.peer.receive(id), Err(ReceiveError::Closed));
        assert_eq!(raw.peer.error(), id_error);
        let (mut raw, _, control) = raw_client(max);
        raw.write(control, &[0x03, 1, push_id]);
        assert_eq!(raw.peer.error(), id_error);
    }
    // A client learns of a cancellation before the promise.
    let (mut raw, id, control) = raw_client(Some(1));
    raw.write(control, &[0x03, 1, 1, 0x03, 1, 1]);
    let cancelled = Event::PushCancelled { push_id: push(1) };
    assert_eq!(raw.peer.events(), [cancelled]);
    raw.write(id, &promise(1, "GET", "/"));
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Blocked));
    // A server that promised nothing.
    for bytes in [&[0x03, 1, 0][..], &[0x80, 0x0f, 0x07, 0x01, 1, 0]] {
        let (mut raw, control) = Raw::with_control(Side::Server);
        raw.write(control, &[0x0d, 1, 5]);
        assert_eq!(raw.peer.error(), None);
        raw.write(control, bytes);
        assert_eq!(raw.peer.error(), id_error);
    }
}

#[test]
fn promises_at_the_wrong_place_end_the_connection() {
    // On a push stream, without an ID, and in a tunnel.
    let (mut raw, _, _) = raw_client(Some(1));
    let id = raw.open(Dir::Uni, &[0x01, 1]);
    raw.write(id, &promise(0, "GET", "/"));
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Closed));
    assert_eq!(raw.peer.error(), Some(ErrorCode::FRAME_UNEXPECTED));

    let (mut raw, id, _) = raw_client(Some(1));
    raw.write(id, &frame(ty::PUSH_PROMISE, &[0x40]));
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Closed));
    assert_eq!(raw.peer.error(), Some(ErrorCode::FRAME_ERROR));

    let (mut raw, _, _) = raw_client(Some(1));
    let connect = Request::connect("example.com:443");
    let id = raw.peer.send_request(&connect);
    raw.deliver();
    raw.write(id, &headers(&[(":status", "200")]));
    raw.write(id, &promise(0, "GET", "/"));
    raw.peer.receive(id).unwrap();
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Closed));
    assert_eq!(raw.peer.error(), Some(ErrorCode::FRAME_UNEXPECTED));
}

/// A reader of a push stream learns that the promise came to nothing.
#[test]
fn an_unsafe_promise_ends_a_stream_that_is_there() {
    let (mut raw, id, _) = raw_client(Some(3));
    let push_stream = raw.open(Dir::Uni, &[0x01, 0]);
    assert_eq!(raw.peer.receive(push_stream), Err(ReceiveError::Blocked));
    raw.peer.events();
    raw.write(id, &promise(0, "POST", "/"));
    raw.peer.events();
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::Blocked));
    let events = [
        Event::PushCancelled { push_id: push(0) },
        Event::Readable { id: push_stream },
    ];
    assert_eq!(raw.peer.events(), events);
    assert_eq!(raw.peer.receive(push_stream), Err(ReceiveError::Closed));
}

/// A push that never gets a stream does not keep later ones in memory.
#[test]
fn cancelled_pushes_are_forgotten() {
    let (mut raw, id, control) = raw_client(Some(9));
    // By the server, and by the client.
    raw.write(control, &[0x03, 1, 0]);
    raw.write(id, &promise(1, "GET", "/"));
    raw.peer.receive(id).unwrap();
    raw.peer.cancel_push(push(1));
    for push_id in 2..5 {
        raw.write(id, &promise(push_id, "GET", "/"));
        raw.peer.receive(id).unwrap();
        let stream = raw.open(Dir::Uni, &[0x01, push_id]);
        raw.write(stream, &headers(&[(":status", "200")]));
        raw.finish(stream);
        raw.peer.receive_all(stream);
    }
    let pushes = alloc::format!("{:?}", raw.peer.http.pushes);
    assert!(pushes.contains("known: {}"), "{pushes}");
    // Their streams may still come, once each.
    raw.peer.events();
    for push_id in [1, 0] {
        let stream = raw.open(Dir::Uni, &[0x01, push_id]);
        let code = ErrorCode::REQUEST_CANCELLED.into();
        assert_eq!(raw.peer.quic.stopped[&stream], code);
        assert_eq!(raw.peer.events(), []);
    }
    raw.open(Dir::Uni, &[0x01, 1]);
    assert_eq!(raw.peer.error(), Some(ErrorCode::ID_ERROR));
}

/// Once the promise is there, only a HEAD request excuses missing content.
#[test]
fn a_pushed_response_has_the_content_it_announces() {
    for (method, promise_first, is_valid) in [
        ("GET", true, false),
        ("GET", false, false),
        ("HEAD", true, true),
        ("HEAD", false, true),
    ] {
        let (mut raw, id, _) = raw_client(Some(0));
        let response = headers(&[(":status", "200"), ("content-length", "5")]);
        if promise_first {
            raw.write(id, &promise(0, method, "/"));
            raw.peer.receive(id).unwrap();
        }
        let stream = raw.open(Dir::Uni, &[&[0x01, 0], &response[..]].concat());
        raw.peer.receive(stream).unwrap();
        if !promise_first {
            raw.write(id, &promise(0, method, "/"));
            raw.peer.receive(id).unwrap();
        }
        raw.finish(stream);
        assert_eq!(raw.peer.receive(stream).is_ok(), is_valid);
    }
}

/// Nor does the response to HEAD have content, whenever the promise comes.
#[test]
fn a_pushed_response_to_head_has_no_content() {
    const DATA: &[u8] = &[0, 3, 1, 2, 3];
    for promise_at in 0..3 {
        let (mut raw, id, _) = raw_client(Some(0));
        let stream = raw.open(Dir::Uni, &[0x01, 0]);
        let response = headers(&[(":status", "200"), ("content-length", "3")]);
        for (at, part) in [&response, DATA, &[]].into_iter().enumerate() {
            if at == promise_at {
                raw.write(id, &promise(0, "HEAD", "/"));
                raw.peer.receive(id).unwrap();
            }
            raw.write(stream, part);
            if at == 0 {
                raw.peer.receive(stream).unwrap();
            }
            if at == 1 && promise_at == 2 {
                assert!(raw.peer.receive(stream).is_ok());
            }
        }
        raw.finish(stream);
        let result = raw.peer.receive(stream);
        assert!(matches!(result, Err(ReceiveError::Malformed(_))));
    }
}

/// An ID is used up by its stream, also if the push is cancelled then.
#[test]
fn a_cancelled_push_stream_cannot_come_again() {
    let (mut raw, _, _) = raw_client(Some(3));
    raw.open(Dir::Uni, &[0x01, 0]);
    raw.peer.cancel_push(push(0));
    raw.open(Dir::Uni, &[0x01, 0]);
    assert_eq!(raw.peer.error(), Some(ErrorCode::ID_ERROR));
}

/// Ignored promises do not use up the stack.
#[test]
fn many_ignored_promises_are_skipped() {
    let (mut raw, id, control) = raw_client(Some(0));
    raw.write(control, &[0x03, 1, 0]);
    let one = promise(0, "GET", "/");
    let many: Vec<u8> = one
        .iter()
        .copied()
        .cycle()
        .take(one.len() * 20_000)
        .collect();
    raw.write(id, &many);
    raw.write(id, &headers(&[(":status", "200")]));
    assert!(matches!(raw.peer.receive(id), Ok(Received::Response(_))));
}
