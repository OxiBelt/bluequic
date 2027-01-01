//! HTTP/3 whose peer resets streams with partial delivery
//! (draft-ietf-quic-reliable-stream-reset).

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::time::Duration;

use bluequic_tokio::Connection;
use bluequic_tokio::bluequic::VarInt;
use bluequic_tokio::http3::bluequic_http3::{Config, ErrorCode};
use bluequic_tokio::http3::{ReceiveError, Server};
use peers::*;
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(1);

const CANCELLED: ReceiveError = ReceiveError::Reset(ErrorCode::REQUEST_CANCELLED);

/// A HEADERS frame whose section needs an entry of the dynamic table, and a
/// DATA frame.
const REQUEST: &[u8] = b"\x01\x06\x02\x00\xd1\xd7\xc1\x80\x00\x03abc";

/// The encoder stream: a table of 100 bytes with that entry, which is
/// `:authority: localhost`.
const INSERT: &[u8] = b"\x02\x3f\x45\xc0\x09localhost";

/// A client without HTTP/3, and a server.
async fn start(pair: &Pair) -> (Connection, Server) {
    let (client, server) = pair.connect(client_config()).await;
    (client, Server::new(server, Config::default()).unwrap())
}

/// The request waits for the table, so nobody reads the stream.
#[tokio::test(start_paused = true)]
async fn a_waiting_request_learns_of_the_reset() {
    for (size, is_waiting) in [(8, true), (8, false), (4, true), (4, false), (0, true)] {
        let pair = Pair::new();
        let (client, server) = start(&pair).await;
        let (mut send, _recv) = client.open_bi().await.unwrap();
        send.write_all(REQUEST).await.unwrap();
        let code = ErrorCode::REQUEST_CANCELLED.into();
        if !is_waiting {
            send.reset_at(code, size).unwrap();
        }
        let mut receiving = tokio::spawn(server.accept().await.unwrap().receive());
        if is_waiting {
            timeout(SOON, &mut receiving).await.unwrap_err();
            send.reset_at(code, size).unwrap();
        }
        let received = timeout(SOON, receiving).await.unwrap().unwrap();
        assert_eq!(received.unwrap_err(), CANCELLED, "{size} {is_waiting}");
        assert!(server.connection().close_reason().is_none());
    }
}

/// What the reset promises arrives first, also if it has to wait.
#[tokio::test(start_paused = true)]
async fn the_promised_part_of_a_request_arrives() {
    // Up to the header of the DATA frame, and all of it.
    for (size, content) in [(10, &b""[..]), (13, b"abc")] {
        let pair = Pair::new();
        let (client, server) = start(&pair).await;
        let (mut send, _recv) = client.open_bi().await.unwrap();
        send.write_all(REQUEST).await.unwrap();
        let mut receiving = tokio::spawn(server.accept().await.unwrap().receive());
        sleep(SOON).await;
        let code = ErrorCode::REQUEST_CANCELLED.into();
        send.reset_at(code, size).unwrap();
        timeout(SOON, &mut receiving).await.unwrap_err();

        let mut encoder = client.open_uni().await.unwrap();
        encoder.write_all(INSERT).await.unwrap();
        let received = timeout(SOON, receiving).await.unwrap().unwrap();
        let (request, _sender, mut receiver) = received.unwrap();
        assert_eq!(request.authority.as_deref(), Some("localhost"));
        let (mut all, mut buf) = (Vec::new(), [0; 10]);
        let error = loop {
            match timeout(SOON, receiver.recv_data(&mut buf)).await.unwrap() {
                Ok(len) => all.extend_from_slice(&buf[..len.unwrap()]),
                Err(error) => break error,
            }
        };
        assert_eq!((&all[..], error), (content, CANCELLED));
    }
}

/// Streams that HTTP/3 needs must not end (RFC 9114 §6.2.1, RFC 9204 §4.2).
#[tokio::test(start_paused = true)]
async fn critical_streams_must_not_be_reset() {
    // SETTINGS and the start of another frame.
    let control = &b"\x00\x04\x00\x07\x01"[..];
    for (data, size) in [
        (control, 0),
        (control, 2),
        (control, 3),
        (control, 5),
        (INSERT, 14),
    ] {
        let pair = Pair::new();
        let (client, server) = start(&pair).await;
        let mut stream = client.open_uni().await.unwrap();
        stream.write_all(data).await.unwrap();
        sleep(SOON).await;
        stream.reset_at(VarInt::from_u32(0), size).unwrap();
        let reason = timeout(SOON, server.closed()).await.unwrap();
        let expected = Some(ErrorCode::CLOSED_CRITICAL_STREAM);
        assert_eq!(reason.code(), expected, "{size} of {data:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn other_streams_may_be_reset() {
    let pair = Pair::new();
    let (client, server) = start(&pair).await;
    // An unknown type, and one that is cut off.
    for (data, size) in [(&b"\x21abc"[..], 2), (b"\x40", 1)] {
        let mut stream = client.open_uni().await.unwrap();
        stream.write_all(data).await.unwrap();
        stream.reset_at(VarInt::from_u32(0), size).unwrap();
    }
    sleep(SOON).await;
    assert!(server.connection().close_reason().is_none());
}
