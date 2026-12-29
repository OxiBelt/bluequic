//! Resets that still deliver the beginning of a stream
//! (draft-ietf-quic-reliable-stream-reset), on a simulated network.

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;
mod peers;

use std::sync::Arc;
use std::time::Duration;

use bluequic_tokio::bluequic::{TransportConfig, VarInt};
use bluequic_tokio::{ClosedStream, ReadError, RecvStream, ResetAtError, WriteError};
use network::Conditions;
use peers::*;
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(1);

fn code(code: u32) -> VarInt {
    VarInt::from_u32(code)
}

/// Reads until the stream fails.
async fn read_until_error(stream: &mut RecvStream) -> (Vec<u8>, ReadError) {
    let (mut all, mut buf) = (Vec::new(), vec![0; 10_000]);
    loop {
        match stream.read(&mut buf).await {
            Ok(len) => all.extend_from_slice(&buf[..len.unwrap()]),
            Err(error) => return (all, error),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_beginning_arrives_before_the_reset() {
    for seed in 1..=8 {
        let conditions = Conditions {
            loss: 100,
            duplicate: 30,
            jitter: Duration::from_millis(15),
            ..Conditions::default()
        };
        let pair = Pair::with(seed, conditions, server_config());
        let (client, server) = pair.connect(client_config()).await;
        assert!(client.supports_reset_at() && server.supports_reset_at());
        let mut send = client.open_uni().await.unwrap();
        let data = pattern(200_000);
        send.write_all(&data).await.unwrap();
        assert_eq!(send.bytes_written(), 200_000);
        send.reset_at(code(5), 150_000).unwrap();
        assert_eq!(send.write(b"x").await, Err(WriteError::ClosedStream));
        assert_eq!(send.finish(), Err(WriteError::ClosedStream));

        let reading = async {
            let mut recv = server.accept_uni().await.unwrap();
            read_until_error(&mut recv).await
        };
        let (delivered, (received, error)) = tokio::join!(send.delivered(), reading);
        delivered.unwrap();
        assert_eq!(error, ReadError::Reset(code(5)));
        assert!(received.len() >= 150_000, "seed {seed}");
        assert!(data.starts_with(&received));
    }
}

#[tokio::test(start_paused = true)]
async fn a_waiting_reader_learns_of_the_reset() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"header").await.unwrap();
    let mut recv = server.accept_uni().await.unwrap();
    let reading = tokio::spawn(async move { read_until_error(&mut recv).await });
    // The data was read, and the reader waits.
    sleep(SOON).await;
    send.reset_at(code(5), 6).unwrap();
    let expected = (b"header".to_vec(), ReadError::Reset(code(5)));
    let read = timeout(SOON, reading).await.unwrap().unwrap();
    assert_eq!(read, expected);
    send.delivered().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn early_data_can_be_cut_short() {
    for accepted in [true, false] {
        let (mut pair, config) = resumable(zero_rtt_server()).await;
        if !accepted {
            // The same address with a server that does not know the ticket.
            drop(pair.server);
            let builder = bluequic_tokio::Endpoint::builder(endpoint_config(8));
            let builder = builder.server(server_config());
            pair.server = builder.start(pair.network.socket(SERVER)).unwrap();
        }
        let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
        let (client, _) = connecting.into_early();
        let mut early = client.open_uni().await.unwrap();
        early.write_all(b"early data").await.unwrap();
        early.reset_at(code(5), 5).unwrap();
        let server = pair.accept().await;
        if accepted {
            early.delivered().await.unwrap();
        } else {
            let rejected = Err(WriteError::ZeroRttRejected);
            assert_eq!(early.delivered().await, rejected);
            // The ID belongs to another stream now.
            let mut send = client.open_uni().await.unwrap();
            assert_eq!(send.id(), early.id());
            send.write_all(b"early again").await.unwrap();
            assert_eq!(early.reset_at(code(6), 1), Err(ResetAtError::Closed));
            drop(early);
            send.reset_at(code(5), 11).unwrap();
            send.delivered().await.unwrap();
        }
        let mut recv = server.accept_uni().await.unwrap();
        let (data, error) = read_until_error(&mut recv).await;
        assert!(data.starts_with(if accepted { b"early" } else { b"early again" }));
        assert_eq!(error, ReadError::Reset(code(5)));
    }
}

#[tokio::test(start_paused = true)]
async fn a_dropped_handle_keeps_the_promise() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"header").await.unwrap();
    send.reset_at(code(5), send.bytes_written()).unwrap();
    drop(send);
    let mut recv = server.accept_uni().await.unwrap();
    let expected = (b"header".to_vec(), ReadError::Reset(code(5)));
    assert_eq!(read_until_error(&mut recv).await, expected);
}

#[tokio::test(start_paused = true)]
async fn a_finished_stream_can_be_cut_short() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    // More than the peer takes before someone reads.
    let data = pattern(1 << 20);
    send.write_all(&data).await.unwrap();
    send.finish().unwrap();
    send.reset_at(code(5), 10).unwrap();
    timeout(SOON, send.delivered()).await.unwrap().unwrap();
    // It is too late now.
    assert_eq!(send.reset_at(code(5), 5), Err(ResetAtError::Closed));
    assert_eq!(send.reset(code(5)), Err(ClosedStream));
}

#[tokio::test(start_paused = true)]
async fn a_promise_can_only_shrink() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(&pattern(100_000)).await.unwrap();
    let invalid = Err(ResetAtError::InvalidSize);
    assert_eq!(send.reset_at(code(5), 100_001), invalid);
    send.reset_at(code(5), 50_000).unwrap();
    assert_eq!(send.reset_at(code(5), 50_001), invalid);
    let changed = Err(ResetAtError::CodeChanged);
    assert_eq!(send.reset_at(code(6), 40_000), changed);
    send.reset_at(code(5), 40_000).unwrap();
    // A plain reset gives up the rest, and the first code stays.
    send.reset(code(7)).unwrap();
    assert_eq!(send.reset(code(5)), Err(ClosedStream));
    assert_eq!(send.reset_at(code(5), 0), Err(ResetAtError::Closed));
    let delivered = timeout(SOON, send.delivered()).await.unwrap();
    assert_eq!(delivered, Err(WriteError::ClosedStream));
    let mut recv = server.accept_uni().await.unwrap();
    let (_, error) = read_until_error(&mut recv).await;
    assert_eq!(error, ReadError::Reset(code(5)));
}

#[tokio::test(start_paused = true)]
async fn a_promise_of_nothing_is_a_plain_reset() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"half").await.unwrap();
    send.reset_at(code(5), 0).unwrap();
    let delivered = timeout(SOON, send.delivered()).await.unwrap();
    assert_eq!(delivered, Err(WriteError::ClosedStream));
    let mut recv = server.accept_uni().await.unwrap();
    let (_, error) = read_until_error(&mut recv).await;
    assert_eq!(error, ReadError::Reset(code(5)));
}

#[tokio::test(start_paused = true)]
async fn a_reader_that_stops_releases_the_sender() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    send.write_all(&pattern(500_000)).await.unwrap();
    send.reset_at(code(5), 500_000).unwrap();
    let mut recv = server.accept_uni().await.unwrap();
    recv.stop(code(9)).unwrap();
    let delivered = timeout(SOON, send.delivered()).await.unwrap();
    assert_eq!(delivered, Err(WriteError::Stopped(code(9))));
    assert_eq!(send.reset_at(code(5), 1), Err(ResetAtError::Closed));
}

#[tokio::test(start_paused = true)]
async fn a_peer_without_support_changes_nothing() {
    let mut transport = TransportConfig::default();
    transport.reset_stream_at = false;
    let mut config = server_config();
    config.transport = Arc::new(transport);
    let pair = Pair::with(1, Conditions::default(), config);
    let (client, server) = pair.connect(client_config()).await;
    assert!(!client.supports_reset_at());
    assert!(server.supports_reset_at());
    let mut send = client.open_uni().await.unwrap();
    send.write_all(b"all ").await.unwrap();
    let result = send.reset_at(code(5), 4);
    assert_eq!(result, Err(ResetAtError::Unsupported));
    // The stream goes on as if nothing had happened.
    send_all(&mut send, b"of it").await;
    let mut recv = server.accept_uni().await.unwrap();
    assert_eq!(read_all(&mut recv).await, b"all of it");
}
