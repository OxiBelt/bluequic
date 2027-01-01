//! Requests and responses.

use super::*;

/// A request with content and trailers, interim and final responses.
#[test]
fn request_and_response_arrive_in_order() {
    let mut pair = Pair::default();
    let mut request = Request::new("POST", "https", "example.com", "/upload");
    request.fields.push("content-length", "5").unwrap();
    let id = pair.client.send_request(&request);
    assert_eq!(pair.client.send_data(id, b"hel"), Ok(3));
    assert_eq!(pair.client.send_data(id, b""), Ok(0));
    assert_eq!(pair.client.send_data(id, b"lo"), Ok(2));
    let mut trailers = Fields::new();
    trailers.push("checksum", "abc").unwrap();
    let quic = &mut pair.client.quic;
    pair.client.http.send_trailers(quic, id, &trailers).unwrap();
    pair.client.finish(id);
    pair.run();
    assert_eq!(
        pair.server.events(),
        [Event::Incoming { id }, Event::Readable { id }]
    );
    let (parts, content) = pair.server.receive_all(id);
    let expected = [
        Received::Request(request),
        Received::Trailers(trailers),
        Received::End,
    ];
    assert_eq!(parts, expected);
    assert_eq!(content, b"hello");
    assert_eq!(pair.server.receive(id), Err(ReceiveError::Closed));

    pair.server.send_response(id, 103);
    pair.server.send_response(id, 200);
    assert_eq!(pair.server.send_data(id, b"world"), Ok(5));
    assert!(!pair.server.http.is_idle());
    pair.server.finish(id);
    assert!(pair.server.http.is_idle());
    pair.run();
    assert_eq!(pair.server.events(), [Event::Finished { id }]);
    let (parts, content) = pair.client.receive_all(id);
    let expected = [
        Received::Response(Response::new(103)),
        Received::Response(Response::new(200)),
        Received::End,
    ];
    assert_eq!(parts, expected);
    assert_eq!(content, b"world");
    assert!(pair.client.http.is_idle());
    // One event of the request that was finished, one of the response.
    let events = pair.client.events();
    assert_eq!(events, [Event::Finished { id }, Event::Readable { id }]);
}

#[test]
fn calls_out_of_order_are_refused() {
    let mut pair = Pair::default();
    let id = pair.client.send_request(&get("/"));
    pair.client.finish(id);
    assert_eq!(pair.client.send_data(id, b"x"), Err(SendError::Closed));
    let quic = &mut pair.client.quic;
    let response = Response::new(200);
    let sent = pair.client.http.send_response(quic, id, &response);
    assert_eq!(sent, Err(SendError::Closed));
    pair.run();

    let server = &mut pair.server;
    let quic = &mut server.quic;
    let sent = server.http.send_request(quic, &get("/"));
    assert_eq!(sent, Err(SendError::OutOfOrder));
    assert_eq!(server.send_data(id, b"x"), Err(SendError::OutOfOrder));
    let quic = &mut server.quic;
    let finished = server.http.finish(quic, id);
    assert_eq!(finished, Err(SendError::OutOfOrder));
    server.send_response(id, 100);
    assert_eq!(server.send_data(id, b"x"), Err(SendError::OutOfOrder));
    server.send_response(id, 200);
    let quic = &mut server.quic;
    let sent = server.http.send_response(quic, id, &response);
    assert_eq!(sent, Err(SendError::OutOfOrder));
    let sent = server.http.send_trailers(quic, id, &Fields::new());
    assert_eq!(sent, Ok(()));
    assert_eq!(server.send_data(id, b"x"), Err(SendError::OutOfOrder));
    server.finish(id);
    let unknown = stream(400);
    assert_eq!(server.send_data(unknown, b"x"), Err(SendError::Closed));
    assert_eq!(server.receive(unknown), Err(ReceiveError::Closed));
    // These do nothing.
    let quic = &mut server.quic;
    server.http.stop(quic, unknown, ErrorCode::NO_ERROR);
    server.http.reset(quic, unknown, ErrorCode::NO_ERROR);
}

#[test]
fn an_invalid_message_is_not_sent() {
    let mut pair = Pair::default();
    let mut request = get("no slash");
    let sent = |pair: &mut Pair, request: &Request| {
        pair.client
            .http
            .send_request(&mut pair.client.quic, request)
    };
    assert!(matches!(
        sent(&mut pair, &request),
        Err(SendError::Invalid(_))
    ));
    request.path = Some("/".into());
    assert_eq!(sent(&mut pair, &request), Ok(stream(0)));
}

/// Neither the request nor the response side may exceed what the other
/// declared.
#[test]
fn a_section_above_the_limit_of_the_peer_is_not_sent() {
    let config = Config {
        max_field_section_size: 200,
        ..Config::default()
    };
    let mut pair = Pair::new(Config::default(), config);
    let mut request = get("/");
    request.fields.push("x", "a".repeat(100)).unwrap();
    let client = &mut pair.client;
    let sent = client.http.send_request(&mut client.quic, &request);
    assert_eq!(sent, Err(SendError::TooLarge));
    assert!(client.http.is_idle());
}

#[test]
fn a_section_above_the_limit_ends_the_request_but_not_the_response() {
    let config = Config {
        max_field_section_size: 300,
        ..Config::default()
    };
    // One is too large by the length of the frame, one after decoding.
    for size in [1000, 200] {
        let mut raw = Raw::new(Side::Server, config.clone());
        let value = "a".repeat(size);
        let lines = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
            ("x", value.as_str()),
        ];
        let id = raw.open(Dir::Bidi, &headers(&lines));
        assert_eq!(raw.peer.receive(id), Err(ReceiveError::TooLarge));
        assert_eq!(raw.peer.quic.stopped[&id], ErrorCode::NO_ERROR.into());
        raw.peer.send_response(id, 431);
        raw.peer.finish(id);
        assert!(raw.peer.http.is_idle());
    }
}

#[test]
fn a_response_above_the_limit_ends_the_request() {
    let config = Config {
        max_field_section_size: 200,
        ..Config::default()
    };
    let mut raw = Raw::new(Side::Client, config);
    let id = raw.peer.send_request(&get("/"));
    raw.deliver();
    raw.other.accept(Dir::Bidi);
    let value = "a".repeat(400);
    raw.write(id, &headers(&[(":status", "200"), ("x", &value)]));
    assert_eq!(raw.peer.receive(id), Err(ReceiveError::TooLarge));
    let code = ErrorCode::REQUEST_CANCELLED.into();
    assert_eq!(raw.peer.quic.stopped[&id], code);
    assert_eq!(raw.peer.quic.resets[&id], code);
    assert!(raw.peer.http.is_idle());
}

/// What a server makes of a request stream with these bytes, which then ends.
fn request_error(bytes: &[u8]) -> (Result<(), ReceiveError>, Option<ErrorCode>, Raw) {
    let mut raw = Raw::new(Side::Server, Config::default());
    let id = raw.open(Dir::Bidi, bytes);
    raw.finish(id);
    let result = loop {
        match raw.peer.receive(id) {
            Ok(Received::End) => break Ok(()),
            Ok(_) => {}
            Err(error) => break Err(error),
        }
    };
    let error = raw.peer.error();
    (result, error, raw)
}

#[test]
fn malformed_requests_end_the_stream_only() {
    let with_length = |length: &'static str, rest: &[u8]| {
        let mut bytes = headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
            ("content-length", length),
        ]);
        bytes.extend_from_slice(rest);
        bytes
    };
    let data = frame(ty::DATA, b"hello");
    let cases = [
        headers(&[(":method", "GET")]),
        with_length("4", &data),
        with_length("6", &data),
        with_length("x", &data),
        [request_frame(), headers(&[(":path", "/")])].concat(),
    ];
    for bytes in cases {
        let (result, error, raw) = request_error(&bytes);
        assert!(matches!(result, Err(ReceiveError::Malformed(_))));
        assert_eq!(error, None);
        assert_eq!(
            raw.peer.quic.resets[&stream(0)],
            ErrorCode::MESSAGE_ERROR.into()
        );
        assert!(raw.peer.http.is_idle());
    }
    assert_eq!(request_error(&with_length("5", &data)).0, Ok(()));
}

#[test]
fn an_incomplete_request_is_aborted() {
    for bytes in [&[][..], &frame(0x21, b"unknown")] {
        let (result, error, raw) = request_error(bytes);
        assert!(matches!(result, Err(ReceiveError::Malformed(_))));
        assert_eq!(error, None);
        let code = ErrorCode::REQUEST_INCOMPLETE.into();
        assert_eq!(raw.peer.quic.resets[&stream(0)], code);
    }
}

#[test]
fn frames_that_are_wrong_on_a_request_stream_end_the_connection() {
    let request = request_frame();
    let trailers = headers(&[("a", "b")]);
    let data = frame(ty::DATA, b"x");
    let connect = headers(&[(":method", "CONNECT"), (":authority", "example.com:443")]);
    let mut cases = [
        (data.clone(), ErrorCode::FRAME_UNEXPECTED),
        (
            [&request[..], &trailers, &data].concat(),
            ErrorCode::FRAME_UNEXPECTED,
        ),
        (
            [&request[..], &trailers, &trailers].concat(),
            ErrorCode::FRAME_UNEXPECTED,
        ),
        (
            [&connect[..], &data, &trailers].concat(),
            ErrorCode::FRAME_UNEXPECTED,
        ),
        // It ends inside a type, a length, a header section and content.
        ([&request[..], &[0x40]].concat(), ErrorCode::FRAME_ERROR),
        ([&request[..], &[0x00]].concat(), ErrorCode::FRAME_ERROR),
        (request[..5].to_vec(), ErrorCode::FRAME_ERROR),
        (
            [&request[..], &[0x00, 5, 1]].concat(),
            ErrorCode::FRAME_ERROR,
        ),
        // An empty section has no prefix, and there is no table.
        (
            frame(ty::HEADERS, &[]),
            ErrorCode::QPACK_DECOMPRESSION_FAILED,
        ),
        (
            frame(ty::HEADERS, &[0, 0, 0x80]),
            ErrorCode::QPACK_DECOMPRESSION_FAILED,
        ),
    ]
    .to_vec();
    for ty in [2, 3, 4, 5, 6, 7, 8, 9, 0x0d] {
        let bytes = [&request[..], &frame(ty, &[0])].concat();
        cases.push((bytes, ErrorCode::FRAME_UNEXPECTED));
    }
    for (bytes, code) in cases {
        let (result, error, mut raw) = request_error(&bytes);
        assert_eq!(result, Err(ReceiveError::Closed));
        assert_eq!(error, Some(code), "{bytes:?}");
        // Nothing works any more.
        let quic = &mut raw.peer.quic;
        let sent = raw
            .peer
            .http
            .send_response(quic, stream(0), &Response::new(200));
        assert_eq!(sent, Err(SendError::Closed));
        assert_eq!(raw.peer.events(), []);
    }
}

#[test]
fn unknown_frames_are_skipped() {
    let unknown = frame(0x21, &[7; 9000]);
    let bytes = [
        &unknown[..],
        &request_frame(),
        &unknown,
        &frame(ty::DATA, b""),
        &frame(ty::DATA, b"x"),
        &unknown,
        &headers(&[("a", "b")]),
        &unknown,
    ];
    let mut raw = Raw::new(Side::Server, Config::default());
    // One byte at a time.
    let id = raw.open(Dir::Bidi, &[]);
    let mut parts = Vec::new();
    for byte in bytes.concat() {
        raw.write(id, &[byte]);
        parts.extend(raw.peer.receive(id));
    }
    raw.finish(id);
    parts.extend(raw.peer.receive(id));
    assert!(matches!(
        parts[..],
        [
            Received::Request(_),
            Received::Data(1),
            Received::Trailers(_),
            Received::End
        ]
    ));
}

/// What a client makes of a response to a request with this method.
fn respond(method: &str, frames: &[Vec<u8>]) -> Result<(), ReceiveError> {
    let mut raw = Raw::new(Side::Client, Config::default());
    let mut request = get("/");
    request.method = method.into();
    if method == "CONNECT" {
        request = Request::connect("example.com:443");
    }
    let id = raw.peer.send_request(&request);
    raw.deliver();
    raw.write(id, &frames.concat());
    raw.finish(id);
    loop {
        match raw.peer.receive(id) {
            Ok(Received::End) => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
    }
}

#[test]
fn content_length_of_a_response_depends_on_the_request() {
    let header = |status| headers(&[(":status", status), ("content-length", "5")]);
    let data = frame(ty::DATA, b"hello");
    let is_malformed = |result| matches!(result, Err(ReceiveError::Malformed(_)));
    assert_eq!(respond("GET", &[header("200"), data.clone()]), Ok(()));
    assert!(is_malformed(respond("GET", &[header("200")])));
    assert_eq!(respond("HEAD", &[header("200")]), Ok(()));
    assert!(is_malformed(respond(
        "HEAD",
        &[header("200"), data.clone()]
    )));
    assert_eq!(respond("GET", &[header("304")]), Ok(()));
    assert!(is_malformed(respond("GET", &[header("204"), data.clone()])));
    // A tunnel has no length, a refusal does.
    let both = [data.clone(), data.clone()].concat();
    assert_eq!(respond("CONNECT", &[header("200"), both.clone()]), Ok(()));
    assert!(is_malformed(respond("CONNECT", &[header("403"), both])));
    // Only interim responses, or none.
    assert!(is_malformed(respond("GET", &[])));
    assert!(is_malformed(respond(
        "GET",
        &[headers(&[(":status", "100")])]
    )));
}

#[test]
fn a_response_without_content_takes_none() {
    for (method, status) in [("HEAD", 200), ("GET", 204), ("GET", 304)] {
        let mut pair = Pair::default();
        let mut request = get("/");
        request.method = method.into();
        let id = pair.client.send_request(&request);
        pair.run();
        assert_eq!(pair.server.receive(id), Ok(Received::Request(request)));
        pair.server.send_response(id, status);
        assert_eq!(pair.server.send_data(id, b""), Ok(0));
        let sent = pair.server.send_data(id, b"x");
        assert_eq!(sent, Err(SendError::OutOfOrder));
    }
}

#[test]
fn a_tunnel_carries_data_both_ways() {
    let mut pair = Pair::default();
    let id = pair
        .client
        .send_request(&Request::connect("example.com:443"));
    assert_eq!(pair.client.send_data(id, b"ping"), Ok(4));
    let quic = &mut pair.client.quic;
    let trailers = pair.client.http.send_trailers(quic, id, &Fields::new());
    assert_eq!(trailers, Err(SendError::OutOfOrder));
    pair.run();
    assert_eq!(pair.server.receive_all(id).1, b"ping");
    pair.server.send_response(id, 200);
    assert_eq!(pair.server.send_data(id, b"pong"), Ok(4));
    let quic = &mut pair.server.quic;
    let trailers = pair.server.http.send_trailers(quic, id, &Fields::new());
    assert_eq!(trailers, Err(SendError::OutOfOrder));
    pair.run();
    assert_eq!(pair.client.receive_all(id).1, b"pong");
}

#[test]
fn a_stopped_stream_takes_nothing_more() {
    let mut pair = Pair::default();
    let id = pair.client.send_request(&get("/"));
    pair.run();
    assert!(pair.server.receive(id).is_ok());
    pair.server.events();
    let client = &mut pair.client;
    client
        .http
        .stop(&mut client.quic, id, ErrorCode::REQUEST_CANCELLED);
    client
        .http
        .reset(&mut client.quic, id, ErrorCode::REQUEST_CANCELLED);
    assert!(client.http.is_idle());
    pair.run();
    let code = ErrorCode::REQUEST_CANCELLED;
    let events = pair.server.events();
    assert!(events.contains(&Event::Stopped { id, code }));
    assert_eq!(pair.server.receive(id), Err(ReceiveError::Reset(code)));
    assert_eq!(pair.server.send_data(id, b"x"), Err(SendError::Closed));
    assert!(pair.server.http.is_idle());
}

/// Content that the transport takes in small pieces arrives whole.
/// The transport may report both before the application looks.
#[test]
fn a_blocked_sender_learns_that_the_stream_was_stopped() {
    let mut pair = Pair::default();
    let id = pair.client.send_request(&get("/"));
    pair.client.finish(id);
    pair.run();
    pair.server.receive_all(id);
    pair.server.quic.sending.get_mut(&id).unwrap().credit = 100;
    pair.server.send_response(id, 200);
    let server = &mut pair.server;
    let quic = &mut server.quic;
    while server.http.send_data(quic, id, &[0; 200]).is_ok() {}
    server.events();
    let code = ErrorCode::REQUEST_CANCELLED;
    pair.client.http.stop(&mut pair.client.quic, id, code);
    pair.server.quic.add_credit(id, 1);
    quic::deliver_stops(&mut pair.client.quic, &mut pair.server.quic);
    assert_eq!(pair.server.quic.events.len(), 2);
    pair.run();
    assert_eq!(pair.server.events(), [Event::Stopped { id, code }]);
    assert!(pair.server.http.is_idle());
}

#[test]
fn blocked_content_goes_on() {
    let mut pair = Pair::default();
    pair.client.quic.initial_credit = 0;
    let id = pair.client.send_request(&get("/"));
    // Not even the header went out.
    assert_eq!(pair.client.send_data(id, b"x"), Err(SendError::Blocked));
    let content: Vec<u8> = (0..20_000u32).map(|n| n as u8).collect();
    let mut left = &content[..];
    let mut received = Vec::new();
    for credit in (1..).step_by(7) {
        pair.client.quic.add_credit(id, credit);
        pair.run();
        received.extend(pair.server.receive_all(id).1);
        for event in pair.client.events() {
            if event == (Event::Writable { id }) {
                while !left.is_empty()
                    && let Ok(len) = pair.client.send_data(id, left)
                {
                    assert!(len > 0);
                    left = &left[len..];
                }
            }
        }
        if left.is_empty() {
            break;
        }
    }
    // The end waits for the rest.
    pair.client.finish(id);
    pair.client.quic.add_credit(id, 1 << 20);
    pair.run();
    received.extend(pair.server.receive_all(id).1);
    assert!(received == content);
    assert_eq!(pair.server.receive(id), Err(ReceiveError::Closed));
}

/// The end that waits for flow control survives further calls.
#[test]
fn a_finished_message_is_sent_whatever_comes_later() {
    let mut pair = Pair::default();
    pair.client.quic.initial_credit = 0;
    let id = pair.client.send_request(&get("/"));
    assert_eq!(pair.client.send_data(id, b"x"), Err(SendError::Blocked));
    pair.client.finish(id);
    let client = &mut pair.client;
    let again = client.http.finish(&mut client.quic, id);
    assert_eq!(again, Err(SendError::Closed));
    assert_eq!(client.send_data(id, b"x"), Err(SendError::Closed));
    pair.client.quic.add_credit(id, 1000);
    pair.run();
    let expected = [Received::Request(get("/")), Received::End];
    assert_eq!(pair.server.receive_all(id).0, expected);
    // There is nothing to write any more.
    assert_eq!(pair.client.events(), [Event::Finished { id }]);
}

#[test]
fn a_request_waits_for_a_stream() {
    let mut pair = Pair::default();
    pair.client.quic.set_limit(Dir::Bidi, 0);
    let client = &mut pair.client;
    let sent = client.http.send_request(&mut client.quic, &get("/"));
    assert_eq!(sent, Err(SendError::Blocked));
    client.quic.set_limit(Dir::Bidi, 1);
    client.handle_events();
    assert_eq!(client.events(), [Event::Available]);
    client.send_request(&get("/"));
}

#[test]
fn an_empty_buffer_receives_all_but_content() {
    let mut pair = Pair::default();
    let id = pair.client.send_request(&get("/"));
    assert_eq!(pair.client.send_data(id, b"x"), Ok(1));
    pair.client.finish(id);
    pair.run();
    let server = &mut pair.server;
    let mut receive = |out: &mut [u8]| server.http.receive(&mut server.quic, id, out);
    assert!(matches!(receive(&mut []), Ok(Received::Request(_))));
    assert_eq!(receive(&mut []), Ok(Received::Data(0)));
    assert_eq!(receive(&mut [0]), Ok(Received::Data(1)));
    assert_eq!(receive(&mut []), Ok(Received::End));
}
