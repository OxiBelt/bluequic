//! How connections use the paths of a simulated network: their rate, the
//! queues they fill and the size of their datagrams.

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;
mod peers;

use std::sync::Arc;
use std::time::Duration;

use bluequic_tokio::bluequic::{ClientConfig, ServerConfig, TransportConfig, VarInt};
use bluequic_tokio::{Connection, Endpoint};
use network::{Bottleneck, Conditions, Network};
use peers::*;
use tokio::time::Instant;

fn configs(change: impl FnOnce(&mut TransportConfig)) -> (ClientConfig, ServerConfig) {
    let mut transport = TransportConfig::default();
    // The path should be the limit.
    transport.stream_receive_window = VarInt::from_u32(64 << 20);
    transport.receive_window = VarInt::from_u32(64 << 20);
    transport.send_window = 64 << 20;
    change(&mut transport);
    let transport = Arc::new(transport);
    let (mut client, mut server) = (client_config(), server_config());
    client.transport = transport.clone();
    server.transport = transport;
    (client, server)
}

/// Sends `len` bytes to the peer, and returns the bytes per second.
async fn transfer(from: &Connection, to: &Connection, len: usize) -> f64 {
    let data = pattern(len);
    let start = Instant::now();
    let sending = async {
        let mut send = from.open_uni().await.unwrap();
        send_all(&mut send, &data).await;
    };
    let receiving = async {
        let mut recv = to.accept_uni().await.unwrap();
        read_all(&mut recv).await
    };
    let ((), received) = tokio::join!(sending, receiving);
    assert!(received == data);
    len as f64 / start.elapsed().as_secs_f64()
}

/// 20 Mbit/s with a round trip of 40 ms.
const LINK: Bottleneck = Bottleneck {
    rate: 2_500_000,
    queue: 100_000,
    mark_at: usize::MAX,
};
const LINK_DELAY: Duration = Duration::from_millis(20);

#[tokio::test(start_paused = true)]
async fn a_connection_fills_a_slow_link() {
    let conditions = Conditions {
        bottleneck: Some(LINK),
        delay: LINK_DELAY,
        ..Conditions::default()
    };
    let (client, server) = configs(|_| {});
    let pair = Pair::with(1, conditions, server);
    let (client, server) = pair.connect(client).await;
    let rate = transfer(&client, &server, 10_000_000).await;
    assert!(rate > 0.7 * LINK.rate as f64, "{rate}");
}

#[tokio::test(start_paused = true)]
async fn marks_take_the_place_of_losses() {
    let conditions = Conditions {
        bottleneck: Some(Bottleneck {
            queue: 1_000_000,
            mark_at: 50_000,
            ..LINK
        }),
        delay: LINK_DELAY,
        ..Conditions::default()
    };
    let (client, server) = configs(|_| {});
    let pair = Pair::with(1, conditions, server);
    let (client, server) = pair.connect(client).await;
    let rate = transfer(&client, &server, 10_000_000).await;
    let (queue, marked) = pair.network.take_queue(SERVER);
    let (_, lost) = pair.network.counts();
    assert!(rate > 0.7 * LINK.rate as f64, "{rate}");
    assert_eq!(lost, 0);
    assert!(marked > 0 && queue < 500_000, "{marked} {queue}");
}

/// The timers of Tokio count milliseconds, and must not limit the rate.
#[tokio::test(start_paused = true)]
async fn timers_do_not_limit_a_fast_path() {
    let conditions = Conditions {
        bottleneck: Some(Bottleneck {
            rate: 125_000_000,
            queue: 1_000_000,
            mark_at: usize::MAX,
        }),
        delay: Duration::from_millis(5),
        ..Conditions::default()
    };
    let (client, server) = configs(|_| {});
    let pair = Pair::with(1, conditions, server);
    let (client, server) = pair.connect(client).await;
    let rate = transfer(&client, &server, 50_000_000).await;
    assert!(rate > 60_000_000.0, "{rate}");
}

/// With datagrams this large, fewer than usual fit into one send operation.
#[tokio::test(start_paused = true)]
async fn jumbo_datagrams_leave_in_batches_that_fit() {
    let conditions = Conditions {
        mtu: 9_000,
        ..Conditions::default()
    };
    let network = Network::new(1, conditions);
    let config = |seed| {
        let mut config = endpoint_config(seed);
        config.max_udp_payload_size = 9_000;
        config
    };
    let (client_config, server_config) = configs(|transport| transport.mtu_discovery = Some(9_000));
    let client = Endpoint::builder(config(1));
    let server = Endpoint::builder(config(2)).server(server_config);
    let pair = Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    };
    let (client, server) = pair.connect(client_config).await;
    transfer(&client, &server, 3_000_000).await;
    assert_eq!(client.max_datagram_size(), 9_000);
    assert_eq!(pair.network.counts().1, 0);
}
