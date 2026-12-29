//! Datagrams of the application (RFC 9221) on a simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bluequic_tokio::bluequic::{ClientConfig, ServerConfig, TransportConfig, VarInt};
use bluequic_tokio::{Connection, SendDatagramError};
use network::Conditions;
use peers::*;
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(1);

/// Receives datagrams, and queues at most this many bytes of its own.
fn transport(send_buffer: usize) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.datagram_receive_buffer = 1 << 20;
    config.datagram_send_buffer = send_buffer;
    Arc::new(config)
}

fn receiving(mut config: ServerConfig) -> ServerConfig {
    config.transport = transport(1 << 20);
    config
}

fn receiving_client(send_buffer: usize) -> ClientConfig {
    let mut config = client_config();
    config.transport = transport(send_buffer);
    config
}

/// A client with this send buffer and a server, which both receive datagrams.
async fn connect(conditions: Conditions, send_buffer: usize) -> (Pair, Connection, Connection) {
    let pair = Pair::with(1, conditions, receiving(server_config()));
    let (client, server) = pair.connect(receiving_client(send_buffer)).await;
    (pair, client, server)
}

#[tokio::test(start_paused = true)]
async fn datagrams_go_in_both_directions() {
    let (_pair, client, server) = connect(Conditions::default(), 1 << 20).await;
    for (from, to) in [(&client, &server), (&server, &client)] {
        let max = from.max_datagram_payload().unwrap();
        assert!(max > 1_000 && max < usize::from(from.max_datagram_size()));
        // An empty datagram is one too.
        for data in [&b"first"[..], b"", &pattern(max)] {
            from.send_datagram(data, 0).await.unwrap();
            assert_eq!(to.read_datagram().await.unwrap(), data);
        }
        // The path may have grown since.
        let above = vec![0; from.max_datagram_payload().unwrap() + 1];
        let result = from.send_datagram(&above, 0).await;
        assert_eq!(result, Err(SendDatagramError::TooLarge));
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_receives_none_gets_none() {
    let pair = Pair::new();
    let (client, server) = pair.connect(receiving_client(1 << 20)).await;
    assert_eq!(client.max_datagram_payload(), None);
    let unsupported = Err(SendDatagramError::Unsupported);
    assert_eq!(client.send_datagram(b"x", 0).await, unsupported);
    assert_eq!(client.try_send_datagram(b"x", 0), unsupported);
    // Each direction is on its own.
    server.send_datagram(b"y", 0).await.unwrap();
    assert_eq!(client.read_datagram().await.unwrap(), b"y");
}

#[tokio::test(start_paused = true)]
async fn senders_wait_while_the_queue_is_full() {
    let (_pair, client, server) = connect(Conditions::default(), 5_000).await;
    let data = [7; 1_000];
    let mut queued = 0;
    while client.try_send_datagram(&data, 0).is_ok() {
        queued += 1;
        assert!(queued < 10);
    }
    let result = client.try_send_datagram(&data, 0);
    assert_eq!(result, Err(SendDatagramError::Blocked));

    let senders: Vec<_> = (0..4)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move {
                for _ in 0..100 {
                    client.send_datagram(&data, 0).await.unwrap();
                }
            })
        })
        .collect();
    for _ in 0..queued + 400 {
        let datagram = timeout(SOON, server.read_datagram()).await.unwrap();
        assert_eq!(datagram.unwrap(), data);
    }
    for sender in senders {
        sender.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn small_datagrams_do_not_starve_a_large_one() {
    let (_pair, client, server) = connect(Conditions::default(), 3_000).await;
    for _ in 0..4 {
        let client = client.clone();
        tokio::spawn(async move {
            for _ in 0..500 {
                client.send_datagram(&[1; 700], 0).await.unwrap();
            }
        });
    }
    // The queue is full by now, and all of them wait.
    sleep(Duration::from_millis(1)).await;
    let large = client.clone();
    let sending = tokio::spawn(async move { large.send_datagram(&[2; 1_100], 0).await });
    let mut before = 0;
    while server.read_datagram().await.unwrap().len() != 1_100 {
        before += 1;
    }
    assert!(before < 100, "{before} went first");
    sending.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_send_that_is_not_polled_holds_up_no_other() {
    let (pair, client, server) = connect(Conditions::default(), 3_000).await;
    let data = [0; 1_000];
    while client.try_send_datagram(&data, 0).is_ok() {}
    let mut first = pin!(client.send_datagram(&data, 0));
    assert!(timeout(Duration::ZERO, &mut first).await.is_err());
    for _ in 0..50 {
        let sending = client.send_datagram(&data, 0);
        timeout(SOON, sending).await.unwrap().unwrap();
    }
    // It did not lose its place.
    timeout(SOON, first).await.unwrap().unwrap();
    while timeout(SOON, server.read_datagram()).await.is_ok() {}

    // The end of the connection reaches the others too.
    pair.network.set(|conditions| conditions.loss = 1_000);
    while client.try_send_datagram(&data, 0).is_ok() {}
    let mut first = pin!(client.send_datagram(&data, 0));
    assert!(timeout(Duration::ZERO, &mut first).await.is_err());
    // Probes for lost packets make room now and then.
    let error = loop {
        let sending = client.send_datagram(&data, 0);
        if let Err(error) = timeout(60 * SOON, sending).await.unwrap() {
            break error;
        }
    };
    let lost = SendDatagramError::ConnectionLost(client.close_reason().unwrap());
    assert_eq!(error, lost);
    assert_eq!(first.await, Err(lost));
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_send_sends_nothing() {
    let (_pair, client, server) = connect(Conditions::default(), 3_000).await;
    // Several at once, so that calls are cancelled that wait for others too.
    let senders: Vec<_> = (0..4)
        .map(|sender| {
            let client = client.clone();
            tokio::spawn(async move {
                let (mut sent, mut cancelled) = (Vec::new(), 0);
                for i in 0..100 {
                    let mut data = [sender; 1_000];
                    data[1] = i;
                    let sending = client.send_datagram(&data, 0);
                    match timeout(Duration::from_millis(3), sending).await {
                        Ok(result) => {
                            result.unwrap();
                            sent.push([sender, i]);
                        }
                        Err(_) => cancelled += 1,
                    }
                }
                (sent, cancelled)
            })
        })
        .collect();
    let mut received = Vec::new();
    while let Ok(datagram) = timeout(SOON, server.read_datagram()).await {
        received.push(<[u8; 2]>::try_from(&datagram.unwrap()[..2]).unwrap());
    }
    let (mut sent, mut cancelled) = (Vec::new(), 0);
    for sender in senders {
        let result = sender.await.unwrap();
        sent.extend(result.0);
        cancelled += result.1;
    }
    assert!(cancelled > 10 && sent.len() > 10, "{cancelled} cancelled");
    received.sort_unstable();
    assert_eq!(received, sent);
}

#[tokio::test(start_paused = true)]
async fn each_datagram_goes_to_one_reader() {
    let (_pair, client, server) = connect(Conditions::default(), 1 << 20).await;
    let readers: Vec<_> = (0..3)
        .map(|_| {
            let server = server.clone();
            tokio::spawn(async move { server.read_datagram().await.unwrap() })
        })
        .collect();
    // A reader that gives up takes nothing with it.
    assert!(timeout(SOON, server.read_datagram()).await.is_err());
    for i in 0..3 {
        client.send_datagram(&[i], 0).await.unwrap();
    }
    let mut received = Vec::new();
    for reader in readers {
        received.extend(timeout(SOON, reader).await.unwrap().unwrap());
    }
    received.sort_unstable();
    assert_eq!(received, [0, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn lost_datagrams_hold_up_nothing() {
    let conditions = Conditions {
        loss: 100,
        busy: 100,
        ..Conditions::default()
    };
    let (_pair, client, server) = connect(conditions, 1 << 20).await;
    tokio::spawn(echo(server.clone()));
    for i in 0..100 {
        client.send_datagram(&[i; 1_000], 0).await.unwrap();
    }
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(100_000);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
    let mut datagrams = Vec::new();
    while let Ok(datagram) = timeout(SOON, server.read_datagram()).await {
        datagrams.push(datagram.unwrap()[0]);
    }
    datagrams.dedup();
    let count = datagrams.len();
    assert!(count > 50 && count < 100, "{count} arrived");
    assert!(datagrams.is_sorted());
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_connection_wakes_those_who_wait() {
    let (pair, client, server) = connect(Conditions::default(), 3_000).await;
    server.send_datagram(b"last words", 0).await.unwrap();
    sleep(SOON).await;
    // Without acknowledgments, the queue fills up.
    pair.network.set(|conditions| conditions.loss = 1_000);
    let sending = {
        let client = client.clone();
        tokio::spawn(async move {
            loop {
                if let Err(error) = client.send_datagram(&[0; 1_000], 0).await {
                    return error;
                }
            }
        })
    };
    let error = client.closed().await;
    let lost = SendDatagramError::ConnectionLost(error.clone());
    assert_eq!(sending.await.unwrap(), lost);
    assert_eq!(client.try_send_datagram(b"x", 0), Err(lost));
    assert_eq!(client.read_datagram().await.unwrap(), b"last words");
    assert_eq!(client.read_datagram().await, Err(error));
}

#[tokio::test(start_paused = true)]
async fn closing_discards_what_was_not_read() {
    let (_pair, client, server) = connect(Conditions::default(), 1 << 20).await;
    client.send_datagram(b"x", 0).await.unwrap();
    sleep(SOON).await;
    let waiting = {
        let client = client.clone();
        tokio::spawn(async move { client.read_datagram().await })
    };
    sleep(SOON).await;
    client.close(VarInt::from_u32(0), b"");
    server.close(VarInt::from_u32(0), b"");
    let closed = client.close_reason().unwrap();
    assert_eq!(waiting.await.unwrap(), Err(closed.clone()));
    assert_eq!(server.read_datagram().await, Err(closed));
}

#[tokio::test(start_paused = true)]
async fn before_the_handshake_a_datagram_waits_for_the_peer() {
    for server_receives in [true, false] {
        let mut config = server_config();
        if server_receives {
            config = receiving(config);
        }
        let pair = Pair::with(1, Conditions::default(), config);
        let connecting = pair.client.connect(client_config(), SERVER, "localhost");
        let (client, _) = connecting.unwrap().into_early();
        let unsupported = Err(SendDatagramError::Unsupported);
        assert_eq!(client.try_send_datagram(b"x", 0), unsupported);
        let (sent, server) = tokio::join!(client.send_datagram(b"x", 0), pair.accept());
        if server_receives {
            sent.unwrap();
            assert_eq!(server.read_datagram().await.unwrap(), b"x");
        } else {
            assert_eq!(sent, unsupported);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_sends_before_the_handshake_completes() {
    let pair = Pair::with(1, Conditions::default(), receiving(server_config()));
    let config = receiving_client(1 << 20);
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let incoming = pair.server.accept().await.unwrap();
    let (server, _) = incoming.accept().unwrap().into_early();
    server.send_datagram(b"early", 0).await.unwrap();
    assert!(!server.is_connected());
    let client = connecting.await.unwrap();
    assert_eq!(client.read_datagram().await.unwrap(), b"early");
}

#[tokio::test(start_paused = true)]
async fn an_early_datagram_arrives_with_the_first_flight() {
    let (pair, mut config) = resumable(receiving(zero_rtt_server())).await;
    config.transport = transport(1 << 20);
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let (client, completed) = connecting.into_early();
    client.try_send_datagram(b"early", 0).unwrap();

    let incoming = pair.server.accept().await.unwrap();
    let (server, _) = incoming.accept().unwrap().into_early();
    assert_eq!(server.read_datagram().await.unwrap(), b"early");
    assert!(!server.is_connected());
    server.send_datagram(b"answer", 0).await.unwrap();
    assert_eq!(client.read_datagram().await.unwrap(), b"answer");
    completed.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn refused_early_datagrams_are_lost_and_later_ones_arrive() {
    let (pair, mut config) = resumable(receiving(zero_rtt_server())).await;
    config.transport = transport(3_000);
    // The same address with a server that does not know the ticket.
    drop(pair.server);
    let builder = bluequic_tokio::Endpoint::builder(endpoint_config(8));
    let builder = builder.server(receiving(server_config()));
    let pair = Pair {
        server: builder.start(pair.network.socket(SERVER)).unwrap(),
        ..pair
    };
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let (client, completed) = connecting.into_early();
    let sending = {
        let client = client.clone();
        // Many more than the queue takes, so that some wait for the answer.
        tokio::spawn(async move {
            for i in 0..100 {
                client.send_datagram(&[i; 1_000], 0).await.unwrap();
            }
        })
    };
    let (server, completed) = tokio::join!(pair.accept(), completed);
    completed.unwrap();
    timeout(SOON, sending).await.unwrap().unwrap();
    client.send_datagram(b"last", 0).await.unwrap();
    let first = server.read_datagram().await.unwrap();
    assert!(first[0] > 0);
    let mut last = first;
    while let Ok(datagram) = timeout(SOON, server.read_datagram()).await {
        last = datagram.unwrap();
    }
    assert_eq!(last, b"last");
}
