//! HTTP/3 between a client and a server on a simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::sync::Arc;
use std::time::Duration;

use bluequic_tokio::bluequic::{ConnectionError as Lost, TransportConfig, VarInt};
use bluequic_tokio::http3::bluequic_http3::{
    Config, ErrorCode, Fields, Priority, PushId, Received, Request, Response,
};
use bluequic_tokio::http3::{
    Client, ConnectionError, IncomingRequest, MessageReceiver, MessageSender, PushEvent,
    ReceiveError, SendError, Server, StartError,
};
use bluequic_tokio::{Connection, Endpoint};
use network::Conditions;
use peers::*;
use tokio::io::AsyncWriteExt;
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(1);

fn get(path: &str) -> Request {
    let mut request = Request::new("GET", "https", "localhost", path);
    request.fields.push("user-agent", "bluequic").unwrap();
    request.fields.push("accept", "*/*").unwrap();
    request
}

fn trailers(value: &str) -> Fields {
    let mut fields = Fields::new();
    fields.push("x-checksum", value).unwrap();
    fields
}

/// HTTP/3 on both ends of a connection.
async fn start(pair: &Pair, client: Config, server: Config) -> (Client, Server) {
    let (client_quic, server_quic) = pair.connect(client_config()).await;
    (
        Client::new(client_quic, client).unwrap(),
        Server::new(server_quic, server).unwrap(),
    )
}

async fn started(pair: &Pair) -> (Client, Server) {
    start(pair, Config::default(), Config::default()).await
}

/// Sends a request without content.
async fn request(client: &Client, path: &str) -> (MessageSender, MessageReceiver) {
    let (mut sender, receiver) = client.send_request(&get(path)).await.unwrap();
    sender.finish().await.unwrap();
    (sender, receiver)
}

async fn accept(server: &Server) -> (Request, MessageSender, MessageReceiver) {
    server.accept().await.unwrap().receive().await.unwrap()
}

/// Receives the content to the end of the message.
async fn content(receiver: &mut MessageReceiver) -> Result<Vec<u8>, ReceiveError> {
    let (mut all, mut buf) = (Vec::new(), vec![0; 10_000]);
    while let Some(len) = receiver.recv_data(&mut buf).await? {
        all.extend_from_slice(&buf[..len]);
    }
    Ok(all)
}

/// Sends a whole response.
async fn respond(sender: &mut MessageSender, data: &[u8]) -> Result<(), SendError> {
    sender.send_response(&Response::new(200)).await?;
    sender.send_data(data).await?;
    sender.finish().await
}

/// Answers a request with its own content and trailers.
async fn echo_request(incoming: IncomingRequest) {
    // The client may give up at any point.
    let _ = try_echo(incoming).await;
}

async fn try_echo(incoming: IncomingRequest) -> Result<(), Box<dyn std::error::Error>> {
    let (request, mut sender, mut receiver) = incoming.receive().await?;
    let mut response = Response::new(200);
    let path = request.path.unwrap_or_default();
    response.fields.push("x-path", &path)?;
    sender.send_response(&response).await?;
    let mut buf = vec![0; 3_000];
    while let Some(len) = receiver.recv_data(&mut buf).await? {
        sender.send_data(&buf[..len]).await?;
    }
    if let Some(fields) = receiver.trailers() {
        sender.send_trailers(&fields).await?;
    }
    sender.finish().await?;
    Ok(())
}

async fn echo_all(server: Server) -> ConnectionError {
    loop {
        match server.accept().await {
            Ok(incoming) => tokio::spawn(echo_request(incoming)),
            Err(error) => return error,
        };
    }
}

#[tokio::test(start_paused = true)]
async fn messages_carry_fields_content_and_trailers() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let serving = tokio::spawn(echo_all(server));
    let (mut sender, mut receiver) = client.send_request(&get("/echo")).await.unwrap();
    let data = pattern(3_000_000);
    let sending = async {
        sender.send_data(&data).await.unwrap();
        sender.send_trailers(&trailers("7")).await.unwrap();
        sender.finish().await.unwrap();
        sender.delivered().await.unwrap();
    };
    let receiving = async {
        let response = receiver.recv_response().await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.fields.get("x-path"), Some(&b"/echo"[..]));
        let received = content(&mut receiver).await.unwrap();
        assert!(received == data);
        assert_eq!(receiver.trailers(), Some(trailers("7")));
        assert_eq!(receiver.trailers(), None);
        // The end stays the end.
        assert_eq!(receiver.recv(&mut [0; 1]).await, Ok(Received::End));
    };
    tokio::join!(sending, receiving);

    // The last handle closes the connection without an error.
    drop((client, sender, receiver));
    let error = serving.await.unwrap();
    assert_eq!(error.code(), Some(ErrorCode::NO_ERROR), "{error}");
}

#[tokio::test(start_paused = true)]
async fn many_requests_survive_a_bad_network() {
    for seed in 1..=6 {
        let conditions = Conditions {
            loss: 50,
            duplicate: 30,
            congestion: 5,
            busy: 100,
            jitter: Duration::from_millis(15),
            mtu: 1_300,
            ..Conditions::default()
        };
        // Fewer streams than requests, so that some have to wait.
        let mut config = server_config();
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams = VarInt::from_u32(4);
        config.transport = Arc::new(transport);
        let pair = Pair::with(seed, conditions, config);
        let (client, server) = started(&pair).await;
        tokio::spawn(echo_all(server));
        let requests = (0..20).map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                let mut request = get(&format!("/{i}"));
                request.fields.push("x-number", i.to_string()).unwrap();
                let (mut sender, mut receiver) = client.send_request(&request).await.unwrap();
                let data = pattern(3_000 * i);
                let sending = async {
                    sender.send_data(&data).await.unwrap();
                    sender.finish().await.unwrap();
                };
                let receiving = async {
                    let response = receiver.recv_response().await.unwrap();
                    let path = format!("/{i}");
                    assert_eq!(response.fields.get("x-path"), Some(path.as_bytes()));
                    content(&mut receiver).await.unwrap()
                };
                let ((), received) = tokio::join!(sending, receiving);
                assert!(received == data, "request {i}");
            })
        });
        for request in requests.collect::<Vec<_>>() {
            timeout(Duration::from_secs(300), request)
                .await
                .unwrap_or_else(|_| panic!("seed {seed} takes too long"))
                .unwrap();
        }
        timeout(SOON * 60, client.shutdown()).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn messages_work_as_tokio_io() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let serving = tokio::spawn(async move {
        let (_, mut sender, mut receiver) = accept(&server).await;
        sender.send_response(&Response::new(200)).await.unwrap();
        tokio::io::copy(&mut receiver, &mut sender).await.unwrap();
        sender.shutdown().await.unwrap();
        sender.shutdown().await.unwrap();
        sender.delivered().await.unwrap();
        server
    });
    let (mut sender, mut receiver) = client.send_request(&get("/")).await.unwrap();
    let data = pattern(100_000);
    sender.write_all(&data).await.unwrap();
    sender.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::io::copy(&mut receiver, &mut received).await.unwrap();
    assert!(received == data);
    serving.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn interim_responses_precede_the_final_one() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut sender, _receiver) = accept(&server).await;
    for status in [103, 103, 204] {
        sender.send_response(&Response::new(status)).await.unwrap();
    }
    let error = sender.send_response(&Response::new(200)).await;
    assert_eq!(error, Err(SendError::OutOfOrder));
    sender.finish().await.unwrap();
    assert_eq!(sender.finish().await, Err(SendError::Closed));
    for status in [103, 103, 204] {
        assert_eq!(receiver.recv_response().await.unwrap().status, status);
    }
    assert_eq!(receiver.recv_response().await, Err(ReceiveError::Closed));
    assert_eq!(receiver.recv_data(&mut [0; 1]).await, Ok(None));
}

#[tokio::test(start_paused = true)]
async fn a_client_that_is_slow_with_one_request_does_not_hold_up_others() {
    let pair = Pair::new();
    let (quic, server) = pair.connect(client_config()).await;
    let server = Server::new(server, Config::default()).unwrap();
    // A frame header for a header section that does not come.
    let (mut send, _recv) = quic.open_bi().await.unwrap();
    send.write_all(&[0x01, 0x20]).await.unwrap();
    let slow = server.accept().await.unwrap();
    let mut slow = tokio::spawn(slow.receive());

    let client = Client::new(quic.clone(), Config::default()).unwrap();
    let (_sender, mut receiver) = request(&client, "/fast").await;
    let (fast, mut sender, _) = accept(&server).await;
    assert_eq!(fast.path.as_deref(), Some("/fast"));
    respond(&mut sender, b"fast").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"fast");
    assert!(timeout(SOON, &mut slow).await.is_err());

    // The client gives up.
    send.reset(ErrorCode::REQUEST_CANCELLED.into()).unwrap();
    let error = slow.await.unwrap().unwrap_err();
    assert_eq!(error, ReceiveError::Reset(ErrorCode::REQUEST_CANCELLED));
}

#[tokio::test(start_paused = true)]
async fn a_dropped_sender_does_not_pass_for_a_finished_one() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (mut sender, mut response) = client.send_request(&get("/")).await.unwrap();
    sender.send_data(b"half").await.unwrap();
    let (_, mut answer, mut receiver) = accept(&server).await;
    let mut buf = [0; 10];
    assert_eq!(receiver.recv_data(&mut buf).await, Ok(Some(4)));
    drop(sender);
    let cancelled = ErrorCode::REQUEST_CANCELLED;
    let error = receiver.recv_data(&mut buf).await;
    assert_eq!(error, Err(ReceiveError::Reset(cancelled)));
    assert_eq!(
        receiver.recv_data(&mut buf).await,
        Err(ReceiveError::Closed)
    );

    answer.send_response(&Response::new(200)).await.unwrap();
    assert_eq!(response.recv_response().await.unwrap().status, 200);
    drop(answer);
    let error = response.recv_data(&mut buf).await;
    assert_eq!(error, Err(ReceiveError::Reset(cancelled)));
}

#[tokio::test(start_paused = true)]
async fn a_dropped_request_was_not_processed() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (_first, mut receiver) = request(&client, "/").await;
    drop(server.accept().await.unwrap());
    let error = receiver.recv_response().await;
    assert_eq!(error, Err(ReceiveError::Rejected));

    // The server goes, and with it the requests that it did not accept. One
    // that runs keeps the connection.
    let (_running, mut running) = request(&client, "/running").await;
    let (_, mut answer, _) = accept(&server).await;
    let (_second, mut second) = request(&client, "/").await;
    sleep(SOON).await;
    let (_third, mut third) = request(&client, "/").await;
    drop(server);
    assert_eq!(second.recv_response().await, Err(ReceiveError::Rejected));
    assert_eq!(third.recv_response().await, Err(ReceiveError::Rejected));
    let error = client.send_request(&get("/")).await.unwrap_err();
    assert_eq!(error, SendError::GoingAway);
    respond(&mut answer, b"done").await.unwrap();
    assert_eq!(content(&mut running).await.unwrap(), b"done");
}

#[tokio::test(start_paused = true)]
async fn a_server_can_answer_without_the_whole_request() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (mut sender, mut response) = client.send_request(&get("/")).await.unwrap();
    let sending = tokio::spawn(async move {
        let error = sender.send_data(&pattern(20_000_000)).await;
        (sender, error)
    });
    let (_, mut answer, receiver) = accept(&server).await;
    drop(receiver);
    respond(&mut answer, b"enough").await.unwrap();
    let (mut sender, error) = sending.await.unwrap();
    let stopped = SendError::Stopped(ErrorCode::NO_ERROR);
    assert_eq!(error, Err(stopped.clone()));
    assert_eq!(sender.finish().await, Err(stopped.clone()));
    assert_eq!(sender.delivered().await, Err(stopped));
    assert_eq!(content(&mut response).await.unwrap(), b"enough");
}

#[tokio::test(start_paused = true)]
async fn a_client_stops_a_response_it_does_not_want() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (_sender, receiver) = request(&client, "/").await;
    let (_, mut answer, _receiver) = accept(&server).await;
    answer.send_response(&Response::new(200)).await.unwrap();
    drop(receiver);
    let error = answer.delivered().await;
    assert_eq!(error, Err(SendError::Stopped(ErrorCode::REQUEST_CANCELLED)));
}

#[tokio::test(start_paused = true)]
async fn content_waits_for_a_receiver_that_does_not_read() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (mut sender, _response) = client.send_request(&get("/")).await.unwrap();
    let sending = tokio::spawn(async move {
        sender.send_data(&pattern(20_000_000)).await.unwrap();
        sender.finish().await.unwrap();
        sender
    });
    let (_, _answer, mut receiver) = accept(&server).await;
    sleep(SOON * 10).await;
    assert!(!sending.is_finished());
    // Other messages are not held up.
    let (_other, mut other) = request(&client, "/other").await;
    let (_, mut answer, _) = accept(&server).await;
    respond(&mut answer, b"other").await.unwrap();
    assert_eq!(content(&mut other).await.unwrap(), b"other");
    assert_eq!(content(&mut receiver).await.unwrap().len(), 20_000_000);
    sending.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_violation_of_the_protocol_ends_the_connection() {
    let pair = Pair::new();
    let (quic, server) = pair.connect(client_config()).await;
    let server = Server::new(server, Config::default()).unwrap();
    let closed = async { server.closed().await };
    let violation = async {
        // A DATA frame where a header section must come.
        let (mut send, recv) = quic.open_bi().await.unwrap();
        send.write_all(&[0x00, 0x01, 0xff]).await.unwrap();
        let error = server.accept().await.unwrap().receive().await.unwrap_err();
        assert!(matches!(error, ReceiveError::ConnectionLost(_)), "{error}");
        (send, recv)
    };
    let (error, _streams) = tokio::join!(closed, violation);
    assert!(matches!(error, ConnectionError::Http3(_)));
    assert_eq!(error.code(), Some(ErrorCode::FRAME_UNEXPECTED));
    let accepted = server.accept().await.map(|_| ());
    assert_eq!(accepted, Err(error));
    let bluequic_tokio::ConnectionError::Lost(lost) = quic.closed().await else {
        panic!("the server must close the connection");
    };
    let Lost::ClosedByApplication { code, reason } = lost else {
        panic!("{lost}");
    };
    assert_eq!(ErrorCode::from(code), ErrorCode::FRAME_UNEXPECTED);
    assert!(!reason.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_header_section_that_is_too_large_gets_an_answer() {
    let pair = Pair::new();
    let (quic, server) = pair.connect(client_config()).await;
    let mut config = Config::default();
    config.max_field_section_size = 500;
    let server = Server::new(server, config).unwrap();
    let client = Client::new(quic, Config::default()).unwrap();
    // Before the server's settings arrive, the client cannot know.
    let mut large = get("/");
    large.fields.push("x-large", "a".repeat(1_000)).unwrap();
    let (_sender, mut receiver) = client.send_request(&large).await.unwrap();
    let error = server.accept().await.unwrap().receive().await.unwrap_err();
    assert_eq!(error, ReceiveError::TooLarge);
    assert_eq!(receiver.recv_response().await.unwrap().status, 431);
    assert_eq!(content(&mut receiver).await.unwrap(), b"");

    let settings = client.peer_settings().await.unwrap();
    assert_eq!(settings.max_field_section_size, Some(VarInt::from_u32(500)));
    let error = client.send_request(&large).await.unwrap_err();
    assert_eq!(error, SendError::TooLarge);
    // The connection is as good as before.
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut sender, _) = accept(&server).await;
    respond(&mut sender, b"small").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"small");
}

#[tokio::test(start_paused = true)]
async fn a_server_shuts_down_without_losing_requests() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let server = Arc::new(server);
    let (_sender, mut receiver) = request(&client, "/running").await;
    let (_, mut answer, _) = accept(&server).await;
    answer.send_response(&Response::new(200)).await.unwrap();
    let shutdown = tokio::spawn({
        let server = server.clone();
        async move { server.shutdown().await }
    });
    // On its way when the server announced the end.
    let (_late, mut late) = request(&client, "/late").await;
    let (late_request, mut late_answer, _) = accept(&server).await;
    assert_eq!(late_request.path.as_deref(), Some("/late"));
    respond(&mut late_answer, b"late").await.unwrap();
    assert_eq!(content(&mut late).await.unwrap(), b"late");

    client.going_away().await.unwrap();
    let error = client.send_request(&get("/")).await.unwrap_err();
    assert_eq!(error, SendError::GoingAway);
    sleep(SOON * 5).await;
    assert!(!shutdown.is_finished());
    answer.send_data(b"done").await.unwrap();
    answer.finish().await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"done");
    drop((answer, late_answer));
    shutdown.await.unwrap();
    assert_eq!(client.closed().await.code(), Some(ErrorCode::NO_ERROR));
    assert!(server.accept().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_client_shuts_down_after_its_requests() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (sender, mut receiver) = request(&client, "/").await;
    drop(sender);
    let shutdown = tokio::spawn({
        let client = client.clone();
        async move { client.shutdown().await }
    });
    sleep(SOON).await;
    let error = client.send_request(&get("/")).await.unwrap_err();
    assert_eq!(error, SendError::GoingAway);
    let (_, mut answer, _) = accept(&server).await;
    respond(&mut answer, b"last").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"last");
    assert!(!shutdown.is_finished());
    drop(receiver);
    shutdown.await.unwrap();
    assert_eq!(server.closed().await.code(), Some(ErrorCode::NO_ERROR));
}

#[tokio::test(start_paused = true)]
async fn an_urgent_response_overtakes_others() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let mut receivers = Vec::new();
    for path in ["/first", "/second", "/urgent"] {
        let (sender, receiver) = request(&client, path).await;
        receivers.push((path, sender, receiver));
    }
    receivers[2]
        .2
        .set_priority(Priority::new(0, false))
        .unwrap();
    let mut answers = Vec::new();
    for _ in 0..3 {
        answers.push(accept(&server).await);
    }
    sleep(SOON).await;
    assert_eq!(answers[2].1.priority(), Some(Priority::new(0, false)));
    assert_eq!(answers[0].1.priority(), Some(Priority::default()));
    let mut tasks = Vec::new();
    for (_, mut sender, _) in answers {
        tasks.push(tokio::spawn(async move {
            respond(&mut sender, &pattern(1_000_000)).await.unwrap();
            sender.delivered().await.unwrap();
        }));
    }
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let receiving = receivers.into_iter().map(|(path, sender, mut receiver)| {
        let order = order.clone();
        tokio::spawn(async move {
            assert_eq!(content(&mut receiver).await.unwrap().len(), 1_000_000);
            order.lock().unwrap().push(path);
            drop(sender);
        })
    });
    for task in receiving.collect::<Vec<_>>() {
        task.await.unwrap();
    }
    assert_eq!(*order.lock().unwrap(), ["/urgent", "/first", "/second"]);
}

#[tokio::test(start_paused = true)]
async fn a_server_pushes_what_the_client_permits() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (_sender, mut receiver) = request(&client, "/page").await;
    let (_, mut answer, _receiver) = accept(&server).await;
    sleep(SOON).await;
    // Clients permit none at first.
    assert!(answer.promise_push(&get("/style")).unwrap().is_none());
    client.allow_pushes(PushId(VarInt::from_u32(1)));
    sleep(SOON).await;
    let style = answer.promise_push(&get("/style")).unwrap().unwrap();
    let script = answer.promise_push(&get("/script")).unwrap().unwrap();
    assert!(answer.promise_push(&get("/image")).unwrap().is_none());
    let (style_id, script_id) = (style.id(), script.id());
    respond(&mut answer, b"page").await.unwrap();

    let mut promised = Vec::new();
    let mut page = Vec::new();
    let mut buf = [0; 100];
    loop {
        match receiver.recv(&mut buf).await.unwrap() {
            Received::PushPromise { push_id, request } => {
                promised.push((push_id, request.path.unwrap()));
            }
            Received::Data(len) => page.extend_from_slice(&buf[..len]),
            Received::End => break,
            _ => {}
        }
    }
    assert_eq!(page, b"page");
    let expected = [(style_id, "/style".into()), (script_id, "/script".into())];
    assert_eq!(promised, expected);

    let mut pushed = style.respond(&Response::new(200)).await.unwrap();
    pushed.send_data(b"style").await.unwrap();
    pushed.finish().await.unwrap();
    let Ok(PushEvent::Started {
        push_id,
        mut receiver,
    }) = client.next_push().await
    else {
        panic!("the server pushes");
    };
    assert_eq!(push_id, style_id);
    assert_eq!(receiver.recv_response().await.unwrap().status, 200);
    assert_eq!(content(&mut receiver).await.unwrap(), b"style");

    drop(script);
    let Ok(PushEvent::Cancelled { push_id }) = client.next_push().await else {
        panic!("the server changed its mind");
    };
    assert_eq!(push_id, script_id);
}

#[tokio::test(start_paused = true)]
async fn a_client_cancels_a_push() {
    let pair = Pair::new();
    let mut config = Config::default();
    config.max_push_id = Some(PushId(VarInt::from_u32(5)));
    let (client, server) = start(&pair, config, Config::default()).await;
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut answer, _receiver) = accept(&server).await;
    sleep(SOON).await;
    let push = answer.promise_push(&get("/style")).unwrap().unwrap();
    let Received::PushPromise { push_id, .. } = receiver.recv(&mut []).await.unwrap() else {
        panic!("the promise comes first");
    };
    client.cancel_push(push_id);
    sleep(SOON).await;
    let error = push.respond(&Response::new(200)).await.map(|_| ());
    assert_eq!(error, Err(SendError::Closed));
}

#[tokio::test(start_paused = true)]
async fn the_application_can_open_streams_of_its_own() {
    let pair = Pair::new();
    let (client_quic, server_quic) = pair.connect(client_config()).await;
    let client = Client::new(client_quic, Config::default()).unwrap();
    let server = Server::new(server_quic, Config::default()).unwrap();
    // A stream type without meaning, which the server must ignore.
    let mut extension = client.connection().open_uni().await.unwrap();
    extension.write_all(&[0x21, 1, 2, 3]).await.unwrap();
    extension.finish().unwrap();
    let _ = extension.delivered().await;
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut sender, _) = accept(&server).await;
    respond(&mut sender, b"fine").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"fine");
}

#[tokio::test(start_paused = true)]
async fn http3_starts_once_and_on_its_side() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let start = |quic: &Connection| Client::new(quic.clone(), Config::default()).map(|_| ());
    assert_eq!(start(&server), Err(StartError::WrongSide));
    let error = Server::new(client.clone(), Config::default()).map(|_| ());
    assert_eq!(error, Err(StartError::WrongSide));
    let _first = Client::new(client.clone(), Config::default()).unwrap();
    assert_eq!(start(&client), Err(StartError::AlreadyStarted));
    // HTTP/3 has every stream that the peer opens.
    assert!(timeout(SOON, client.accept_uni()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn everything_that_waits_learns_that_the_connection_ended() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (sender, mut receiver) = request(&client, "/").await;
    let mut sender = sender;
    let (_, mut answer, mut content) = accept(&server).await;
    let closing = async {
        sleep(SOON).await;
        let code = ErrorCode::INTERNAL_ERROR.into();
        client.connection().close(code, b"gone");
    };
    let waiting = async {
        tokio::join!(
            async { receiver.recv_response().await.unwrap_err() },
            async { client.next_push().await.unwrap_err() },
            async { client.going_away().await.unwrap_err() },
            async { answer.delivered().await.unwrap_err() },
            async { server.accept().await.map(|_| ()).unwrap_err() },
        )
    };
    let ((), waited) = tokio::join!(closing, waiting);
    let local = ConnectionError::Quic(Lost::ClosedLocally.into());
    assert_eq!(waited.0, ReceiveError::ConnectionLost(local.clone()));
    assert_eq!(waited.1, local);
    assert_eq!(waited.2, local);
    assert_eq!(waited.4.code(), Some(ErrorCode::INTERNAL_ERROR));
    assert_eq!(waited.3, SendError::ConnectionLost(waited.4));
    // It arrived completely before the end.
    assert_eq!(content.recv(&mut []).await, Ok(Received::End));
    let _ = sender.delivered().await;
    let error = client.send_request(&get("/")).await.unwrap_err();
    assert_eq!(error, SendError::ConnectionLost(local));
}

#[tokio::test(start_paused = true)]
async fn requests_go_with_the_first_flight() {
    let (pair, config) = resumable(zero_rtt_server()).await;
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let (quic, completed) = connecting.into_early();
    let client = Client::new(quic, remembering()).unwrap();
    let (_sender, mut receiver) = request(&client, "/early").await;
    assert!(!client.connection().is_connected());

    let incoming = pair.server.accept().await.unwrap();
    let (quic, _) = incoming.accept().unwrap().into_early();
    let server = Server::new(quic, Config::default()).unwrap();
    let (early, mut answer, _) = accept(&server).await;
    assert!(!server.connection().is_connected());
    assert_eq!(early.path.as_deref(), Some("/early"));
    respond(&mut answer, b"early").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"early");
    completed.await.unwrap();
    let _ = request(&client, "/later").await;
    assert_eq!(accept(&server).await.0.path.as_deref(), Some("/later"));
}

/// What a client that was here before knows of a server with the default
/// configuration.
fn remembering() -> Config {
    use bluequic_tokio::http3::bluequic_http3::Settings;
    let mut settings = Settings::default();
    let defaults = Config::default();
    settings.max_field_section_size = Some(VarInt::from_u32(defaults.max_field_section_size));
    settings.qpack_max_table_capacity = VarInt::from_u32(defaults.qpack_max_table_capacity);
    settings.qpack_blocked_streams = VarInt::from_u32(defaults.qpack_blocked_streams);
    let mut config = Config::default();
    config.remembered_settings = Some(settings);
    config
}

#[tokio::test(start_paused = true)]
async fn after_refused_early_data_a_new_client_works() {
    let (pair, config) = resumable(zero_rtt_server()).await;
    let pair = pair.with_other_server();
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let (quic, completed) = connecting.into_early();
    let client = Client::new(quic.clone(), remembering()).unwrap();
    let (mut early, mut early_response) = request(&client, "/early").await;
    let waiting = tokio::spawn(async move {
        let error = early_response.recv_response().await.unwrap_err();
        (early_response, error)
    });
    let (server, completed) = tokio::join!(pair.accept(), completed);
    completed.unwrap();
    let rejected = ConnectionError::ZeroRttRejected;
    let (early_response, error) = waiting.await.unwrap();
    assert_eq!(error, ReceiveError::ConnectionLost(rejected.clone()));
    let error = early.delivered().await;
    assert_eq!(error, Err(SendError::ConnectionLost(rejected.clone())));
    assert_eq!(client.next_push().await.map(|_| ()), Err(rejected.clone()));
    let error = client.send_request(&get("/")).await.unwrap_err();
    assert_eq!(error, SendError::ConnectionLost(rejected));

    let server = Server::new(server, Config::default()).unwrap();
    let again = Client::new(quic, Config::default()).unwrap();
    let (sender, mut receiver) = request(&again, "/again").await;
    // The old handles have the same ID, and must not touch the new stream.
    assert_eq!(sender.id(), early.id());
    client.shutdown().await;
    drop((client, early, early_response));
    let (request, mut answer, _) = accept(&server).await;
    assert_eq!(request.path.as_deref(), Some("/again"));
    respond(&mut answer, b"again").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"again");
}

#[tokio::test(start_paused = true)]
async fn without_early_data_a_request_waits_for_the_handshake() {
    let pair = Pair::new();
    let connecting = pair.client.connect(client_config(), SERVER, "localhost");
    let (quic, _) = connecting.unwrap().into_early();
    let client = Client::new(quic, Config::default()).unwrap();
    let requesting = async {
        let (_sender, mut receiver) = request(&client, "/").await;
        assert!(client.connection().is_connected());
        content(&mut receiver).await.unwrap()
    };
    let serving = async {
        let server = Server::new(pair.accept().await, Config::default()).unwrap();
        let (_, mut answer, _) = accept(&server).await;
        respond(&mut answer, b"late").await.unwrap();
        answer.delivered().await.unwrap();
        server
    };
    let (received, _server) = tokio::join!(requesting, serving);
    assert_eq!(received, b"late");
}

#[tokio::test(start_paused = true)]
async fn a_critical_stream_must_stay_open() {
    let pair = Pair::new();
    let (quic, server) = pair.connect(client_config()).await;
    let server = Server::new(server, Config::default()).unwrap();
    // A control stream with empty settings, which ends.
    let mut control = quic.open_uni().await.unwrap();
    control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
    server.peer_settings().await.unwrap();
    control.finish().unwrap();
    let code = server.closed().await.code();
    assert_eq!(code, Some(ErrorCode::CLOSED_CRITICAL_STREAM));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_requests_at_once_on_real_sockets() {
    let localhost = (std::net::Ipv4Addr::LOCALHOST, 0).into();
    let listener = Endpoint::builder(endpoint_config(2)).server(server_config());
    let listener = listener.bind(localhost).unwrap();
    let addr = listener.local_addr().unwrap();
    let accepting = tokio::spawn(async move {
        let quic = listener.accept().await.unwrap().accept().unwrap().await;
        let server = Server::new(quic.unwrap(), Config::default()).unwrap();
        (echo_all(server).await, listener)
    });
    let endpoint = Endpoint::builder(endpoint_config(1))
        .bind(localhost)
        .unwrap();
    let connecting = endpoint.connect(client_config(), addr, "localhost");
    let client = Client::new(connecting.unwrap().await.unwrap(), Config::default()).unwrap();
    let requests = (0..500).map(|i| {
        let client = client.clone();
        tokio::spawn(async move {
            let path = format!("/{i}");
            let (mut sender, mut receiver) = client.send_request(&get(&path)).await.unwrap();
            // Some give up, at various points.
            if i % 7 == 0 {
                return;
            }
            let data = pattern(1_000 * (i % 50));
            let sending = async {
                sender.send_data(&data).await.unwrap();
                sender.send_trailers(&trailers(&path)).await.unwrap();
                sender.finish().await.unwrap();
            };
            let receiving = async {
                let response = receiver.recv_response().await.unwrap();
                assert_eq!(response.fields.get("x-path"), Some(path.as_bytes()));
                content(&mut receiver).await.unwrap()
            };
            let ((), received) = tokio::join!(sending, receiving);
            assert!(received == data, "request {i}");
            assert_eq!(receiver.trailers(), Some(trailers(&path)));
        })
    });
    for request in requests.collect::<Vec<_>>() {
        timeout(SOON * 60, request).await.unwrap().unwrap();
    }
    timeout(SOON * 10, client.shutdown()).await.unwrap();
    let (error, _listener) = accepting.await.unwrap();
    assert_eq!(error.code(), Some(ErrorCode::NO_ERROR));
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_waits_for_messages_and_not_for_their_handles() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (mut sender, mut receiver) = request(&client, "/").await;
    let (_, mut answer, mut content_of_request) = accept(&server).await;
    respond(&mut answer, b"x").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"x");
    assert_eq!(content(&mut content_of_request).await.unwrap(), b"");
    timeout(SOON * 10, server.shutdown()).await.unwrap();
    timeout(SOON * 10, client.shutdown()).await.unwrap();
    // The handles still know what became of the messages.
    assert_eq!(sender.delivered().await, Ok(()));
    assert_eq!(answer.delivered().await, Ok(()));
}

/// Both sides hear of a stop that comes after they said everything.
#[tokio::test(start_paused = true)]
async fn a_stop_after_the_end_of_a_message_is_not_lost() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut answer, mut request) = accept(&server).await;
    assert_eq!(content(&mut request).await.unwrap(), b"");
    respond(&mut answer, &pattern(600_000)).await.unwrap();
    receiver.recv_response().await.unwrap();
    drop(receiver);
    let stopped = Err(SendError::Stopped(ErrorCode::REQUEST_CANCELLED));
    let outcome = timeout(SOON * 10, answer.delivered()).await.unwrap();
    assert_eq!(outcome, stopped);

    let (mut sender, receiver) = client.send_request(&get("/up")).await.unwrap();
    sender.send_data(&pattern(600_000)).await.unwrap();
    sender.finish().await.unwrap();
    drop(receiver);
    drop(server.accept().await.unwrap());
    let outcome = timeout(SOON * 10, sender.delivered()).await.unwrap();
    assert_eq!(
        outcome,
        Err(SendError::Stopped(ErrorCode::REQUEST_REJECTED))
    );
    timeout(SOON * 10, server.shutdown()).await.unwrap();
    timeout(SOON * 10, client.shutdown()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_finished_message_can_still_be_reset() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut answer, _request) = accept(&server).await;
    respond(&mut answer, &pattern(600_000)).await.unwrap();
    answer.reset(ErrorCode::INTERNAL_ERROR);
    assert_eq!(answer.delivered().await, Err(SendError::Closed));
    let error = content(&mut receiver).await;
    assert_eq!(error, Err(ReceiveError::Reset(ErrorCode::INTERNAL_ERROR)));

    // After everything arrived, a reset changes nothing.
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut answer, _request) = accept(&server).await;
    respond(&mut answer, b"done").await.unwrap();
    assert_eq!(answer.delivered().await, Ok(()));
    answer.reset(ErrorCode::INTERNAL_ERROR);
    assert_eq!(answer.delivered().await, Ok(()));
    assert_eq!(content(&mut receiver).await.unwrap(), b"done");
}

/// The state machine resets the request by itself then.
#[tokio::test(start_paused = true)]
async fn a_malformed_response_ends_the_exchange() {
    let pair = Pair::new();
    let (client, server) = started(&pair).await;
    let (mut sender, mut receiver) = client.send_request(&get("/")).await.unwrap();
    let (_, mut answer, _request) = accept(&server).await;
    let mut response = Response::new(200);
    response.fields.push("content-length", "9").unwrap();
    answer.send_response(&response).await.unwrap();
    answer.send_data(b"four").await.unwrap();
    answer.finish().await.unwrap();
    receiver.recv_response().await.unwrap();
    let error = content(&mut receiver).await.unwrap_err();
    assert!(matches!(error, ReceiveError::Malformed(_)), "{error}");
    let error = sender.send_data(b"more").await;
    assert_eq!(error, Err(SendError::Closed));
    assert_eq!(sender.delivered().await, Err(SendError::Closed));
    // The exchange is over, although the handles still exist.
    timeout(SOON * 10, client.shutdown()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_push_waits_until_the_client_permits_a_stream() {
    // Three for HTTP/3 itself, and one for pushes.
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams = VarInt::from_u32(4);
    let mut client_config = client_config();
    client_config.transport = Arc::new(transport);
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config).await;
    let mut config = Config::default();
    config.max_push_id = Some(PushId(VarInt::from_u32(9)));
    let client = Client::new(client, config).unwrap();
    let server = Server::new(server, Config::default()).unwrap();
    let (_sender, mut receiver) = request(&client, "/").await;
    let (_, mut answer, _request) = accept(&server).await;
    sleep(SOON).await;
    let mut pushes = Vec::new();
    for i in 0..5 {
        let promised = answer.promise_push(&get(&format!("/{i}"))).unwrap();
        pushes.push(promised.unwrap());
    }
    respond(&mut answer, b"").await.unwrap();
    assert_eq!(content(&mut receiver).await.unwrap(), b"");
    let responding = pushes.into_iter().map(|push| {
        tokio::spawn(async move {
            let mut sender = push.respond(&Response::new(200)).await.unwrap();
            sender.send_data(b"pushed").await.unwrap();
            sender.finish().await.unwrap();
            sender.delivered().await.unwrap();
        })
    });
    let responding = responding.collect::<Vec<_>>();
    for _ in 0..5 {
        let pushed = timeout(SOON * 10, client.next_push()).await.unwrap();
        let Ok(PushEvent::Started { mut receiver, .. }) = pushed else {
            panic!("the server pushes");
        };
        assert_eq!(content(&mut receiver).await.unwrap(), b"pushed");
    }
    for task in responding {
        task.await.unwrap();
    }
    timeout(SOON * 10, client.shutdown()).await.unwrap();
}

/// A client can say all of it before the server's application is ready.
#[tokio::test(start_paused = true)]
async fn a_stop_before_the_server_starts_http3_is_not_lost() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let client = Client::new(client, Config::default()).unwrap();
    let (mut sender, receiver) = client.send_request(&get("/")).await.unwrap();
    drop(receiver);
    sleep(SOON).await;
    let server = Server::new(server, Config::default()).unwrap();
    let (_, mut answer, mut received) = accept(&server).await;
    let reading = tokio::spawn(async move { content(&mut received).await });
    sleep(SOON).await;
    sender.send_data(b"later").await.unwrap();
    sender.finish().await.unwrap();
    let read = timeout(SOON * 10, reading).await.unwrap().unwrap();
    assert_eq!(read.unwrap(), b"later");
    let stopped = SendError::Stopped(ErrorCode::REQUEST_CANCELLED);
    let error = answer.send_response(&Response::new(200)).await;
    assert_eq!(error, Err(stopped.clone()));
    assert_eq!(answer.delivered().await, Err(stopped));
}

/// The server never saw the request, so it does not stop the stream itself.
#[tokio::test(start_paused = true)]
async fn a_request_that_the_server_will_not_process_ends() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let client = Client::new(client, Config::default()).unwrap();
    let (mut sender, mut receiver) = client.send_request(&get("/")).await.unwrap();
    // More than flow control permits, as nobody reads.
    let sending = tokio::spawn(async move {
        let error = sender.send_data(&vec![0; 20_000_000]).await.unwrap_err();
        (error, sender.delivered().await)
    });
    sleep(SOON * 5).await;
    assert!(!sending.is_finished());
    // A control stream with SETTINGS, and GOAWAY from the first request on.
    let mut control = server.open_uni().await.unwrap();
    control.write_all(&[0, 4, 0, 7, 1, 0]).await.unwrap();
    let (error, delivered) = timeout(SOON * 5, sending).await.unwrap().unwrap();
    let rejected = SendError::Stopped(ErrorCode::REQUEST_REJECTED);
    assert_eq!(error, rejected);
    assert_eq!(delivered, Err(rejected));
    let error = receiver.recv_response().await.unwrap_err();
    assert_eq!(error, ReceiveError::Rejected);
    timeout(SOON * 5, client.shutdown()).await.unwrap();
}
