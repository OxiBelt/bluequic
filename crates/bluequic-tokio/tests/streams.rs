//! What happens to streams that do not simply end.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use bluequic_core::testing::{TestCrypto, TestSession};
use bluequic_tokio::bluequic::{ClientConfig, ServerConfig, TransportConfig, VarInt};
use bluequic_tokio::{ClosedStream, ConnectionError, ReadError, WriteError};
use network::Conditions;
use peers::*;
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(1);

fn code(code: u32) -> VarInt {
    VarInt::from_u32(code)
}

#[tokio::test(start_paused = true)]
async fn a_reset_reaches_the_reader() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"half").await.unwrap();
    let mut recv = server.accept_uni().await.unwrap();
    let mut buf = [0; 10];
    assert_eq!(recv.read(&mut buf).await, Ok(Some(4)));
    let reading = tokio::spawn(async move {
        let first = recv.read(&mut [0; 10]).await;
        assert_eq!(recv.read(&mut [0; 10]).await, first);
        first
    });
    sleep(SOON).await;
    send.reset(code(5)).unwrap();
    assert_eq!(send.reset(code(6)), Err(ClosedStream));
    assert_eq!(send.write(b"x").await, Err(WriteError::ClosedStream));
    assert_eq!(send.delivered().await, Err(WriteError::ClosedStream));
    assert_eq!(reading.await.unwrap(), Err(ReadError::Reset(code(5))));
}

#[tokio::test(start_paused = true)]
async fn a_dropped_sender_does_not_pass_for_a_finished_one() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut dropped = client.open_uni().await.unwrap();
    dropped.write_all(b"half").await.unwrap();
    let mut finished = client.open_uni().await.unwrap();
    finished.write_all(b"whole").await.unwrap();
    finished.finish().unwrap();
    drop(finished);
    let mut first = server.accept_uni().await.unwrap();
    let mut second = server.accept_uni().await.unwrap();
    drop(dropped);
    assert_eq!(read_all(&mut second).await, b"whole");
    let mut result = Ok(Some(0));
    while result.is_ok() {
        result = first.read(&mut [0; 10]).await;
        assert_ne!(result, Ok(None));
    }
    assert_eq!(result, Err(ReadError::Reset(code(0))));
}

#[tokio::test(start_paused = true)]
async fn the_sender_learns_that_the_reader_stopped() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    // More than the window, so that the writer waits.
    let data = pattern(5_000_000);
    let writing = tokio::spawn(async move {
        let result = send.write_all(&data).await;
        assert_eq!(send.delivered().await, result);
        assert_eq!(send.finish(), result);
        result
    });
    let mut recv = server.accept_uni().await.unwrap();
    sleep(SOON).await;
    recv.stop(code(9)).unwrap();
    assert_eq!(recv.stop(code(9)), Err(ClosedStream));
    assert_eq!(recv.read(&mut [0; 1]).await, Err(ReadError::ClosedStream));
    assert_eq!(writing.await.unwrap(), Err(WriteError::Stopped(code(9))));
}

#[tokio::test(start_paused = true)]
async fn a_stop_before_the_stream_was_accepted_is_not_forgotten() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    for i in 0..2 {
        let (mut send, mut recv) = client.open_bi().await.unwrap();
        send.write_all(&[i]).await.unwrap();
        recv.stop(code(3)).unwrap();
        sleep(SOON).await;
        let (mut send, mut recv) = server.accept_bi().await.unwrap();
        let stopped = Err(WriteError::Stopped(code(3)));
        assert_eq!(timeout(SOON, send.delivered()).await.unwrap(), stopped);
        assert_eq!(send.write(b"x").await.map(drop), stopped);
        assert_eq!(recv.read(&mut [0; 2]).await, Ok(Some(1)));
    }
}

#[tokio::test(start_paused = true)]
async fn streams_beyond_the_limit_wait_for_others_to_end() {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams = code(2);
    let mut config = server_config();
    config.transport = Arc::new(transport);
    let pair = Pair::with(1, Conditions::default(), config);
    let (client, server) = pair.connect(client_config()).await;
    let mut streams = Vec::new();
    for _ in 0..2 {
        let mut send = client.open_uni().await.unwrap();
        send.write_all(b"x").await.unwrap();
        streams.push(send);
    }
    assert!(timeout(SOON, client.open_uni()).await.is_err());
    let opening = tokio::spawn(async move { client.open_uni().await.map(drop) });
    streams[0].finish().unwrap();
    let mut recv = server.accept_uni().await.unwrap();
    assert_eq!(read_all(&mut recv).await, b"x");
    timeout(SOON, opening).await.unwrap().unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_read_or_write_loses_nothing() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    let data = pattern(3_000_000);
    let writer = {
        let data = data.clone();
        tokio::spawn(async move {
            let mut rest = &data[..];
            while !rest.is_empty() {
                let write = send.write(rest);
                if let Ok(written) = timeout(Duration::from_micros(1_500), write).await {
                    rest = &rest[written.unwrap()..];
                }
            }
            send.finish().unwrap();
            send.delivered().await.unwrap();
        })
    };
    let mut recv = server.accept_uni().await.unwrap();
    let (mut received, mut buf) = (Vec::new(), vec![0; 5_000]);
    loop {
        let read = recv.read(&mut buf);
        match timeout(Duration::from_micros(1_500), read).await {
            Ok(Ok(Some(len))) => received.extend_from_slice(&buf[..len]),
            Ok(Ok(None)) => break,
            Ok(Err(error)) => panic!("{error}"),
            Err(_) => {}
        }
    }
    assert!(received == data);
    writer.await.unwrap();
}

/// A server that hands out tickets and a client that has one from it.
async fn resumable(server: ServerConfig) -> (Pair, ClientConfig) {
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, _server) = pair.connect(client_config()).await;
    sleep(SOON).await;
    let ticket = client.with_session(|session| {
        let session: &dyn Any = session;
        let session = session.downcast_ref::<TestSession>().unwrap();
        session.ticket().unwrap().to_vec()
    });
    let crypto = TestCrypto::new(6).with_ticket(&ticket);
    (pair, ClientConfig::new(Arc::new(crypto)))
}

fn zero_rtt_server() -> ServerConfig {
    let mut config = server_config();
    config.crypto = Arc::new(TestCrypto::new(5).with_zero_rtt());
    config
}

#[tokio::test(start_paused = true)]
async fn early_data_arrives_with_the_first_flight() {
    let (pair, config) = resumable(zero_rtt_server()).await;
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let (client, completed) = connecting.into_early();
    assert!(!client.is_connected());
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send.write_all(b"early").await.unwrap();
    send.finish().unwrap();

    let incoming = pair.server.accept().await.unwrap();
    let (server, _) = incoming.accept().unwrap().into_early();
    let (mut answer, mut request) = server.accept_bi().await.unwrap();
    assert!(!server.is_connected());
    assert_eq!(read_all(&mut request).await, b"early");
    answer.write_all(b"answer").await.unwrap();
    answer.finish().unwrap();
    assert_eq!(read_all(&mut recv).await, b"answer");
    completed.await.unwrap();
    send.delivered().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn streams_of_refused_early_data_fail_and_new_ones_work() {
    let (pair, config) = resumable(zero_rtt_server()).await;
    // The same address with a server that does not know the ticket.
    drop(pair.server);
    let network = pair.network.clone();
    let builder = bluequic_tokio::Endpoint::builder(endpoint_config(8)).server(server_config());
    let pair = Pair {
        server: builder.start(network.socket(SERVER)).unwrap(),
        ..pair
    };
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let (client, completed) = connecting.into_early();
    let (mut early, mut early_recv) = client.open_bi().await.unwrap();
    early.write_all(b"early").await.unwrap();
    let mut waiting = client.open_uni().await.unwrap();
    let waiting = tokio::spawn(async move { waiting.delivered().await });

    let (server, completed) = tokio::join!(pair.accept(), completed);
    completed.unwrap();
    let rejected = WriteError::ZeroRttRejected;
    assert_eq!(waiting.await.unwrap(), Err(rejected.clone()));
    assert_eq!(early.write(b"x").await, Err(rejected.clone()));
    assert_eq!(early.finish(), Err(rejected));
    let read = early_recv.read(&mut [0; 1]).await;
    assert_eq!(read, Err(ReadError::ZeroRttRejected));

    // The old handles share their IDs with the new ones, and must not touch
    // them.
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    assert_eq!(send.id(), early.id());
    drop((early, early_recv));
    tokio::spawn(echo(server));
    send_all(&mut send, b"again").await;
    assert_eq!(read_all(&mut recv).await, b"again");
}

#[tokio::test(start_paused = true)]
async fn without_early_data_a_stream_waits_for_the_handshake() {
    let pair = Pair::new();
    let connecting = pair.client.connect(client_config(), SERVER, "localhost");
    let (client, _) = connecting.unwrap().into_early();
    let opening = async {
        let mut send = client.open_uni().await.unwrap();
        assert!(client.is_connected());
        send_all(&mut send, b"late").await;
    };
    let accepting = async {
        let server = pair.accept().await;
        let mut recv = server.accept_uni().await.unwrap();
        assert_eq!(read_all(&mut recv).await, b"late");
        sleep(SOON).await;
        server
    };
    tokio::join!(opening, accepting);
    drop(client);
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_a_lost_connection_keeps_what_arrived() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"last words").await.unwrap();
    let mut recv = server.accept_uni().await.unwrap();
    client.close(code(0), b"");
    let lost = server.closed().await;
    assert!(matches!(lost, ConnectionError::Lost(_)));
    assert_eq!(recv.read(&mut [0; 20]).await, Ok(Some(10)));
    let read = recv.read(&mut [0; 20]).await;
    assert_eq!(read, Err(ReadError::ConnectionLost(lost)));
}
