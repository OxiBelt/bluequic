//! The network that other tests run on does what it says.

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bluequic_tokio::bluequic::Transmit;
use bluequic_tokio::socket::{DatagramSocket, MAX_UDP_PAYLOAD};
use network::{Conditions, Network, Socket};

fn addr(port: u16) -> SocketAddr {
    ([192, 0, 2, 1], port).into()
}

async fn receive_all(socket: &Arc<Socket>) -> Vec<u8> {
    let mut buf = vec![0; MAX_UDP_PAYLOAD];
    let mut all = Vec::new();
    let quiet = Duration::from_secs(1);
    while let Ok(received) =
        tokio::time::timeout(quiet, poll_fn(|cx| socket.poll_recv(cx, &mut buf))).await
    {
        all.extend_from_slice(&buf[..received.unwrap().len]);
    }
    all
}

async fn send_100(conditions: Conditions) -> Vec<u8> {
    let network = Network::new(7, conditions);
    let (a, b) = (network.socket(addr(1)), network.socket(addr(2)));
    for i in 0..100 {
        a.try_send(&Transmit::new(addr(2), 1), &[i]).unwrap();
    }
    receive_all(&b).await
}

#[tokio::test(start_paused = true)]
async fn quiet_network_delivers_in_order() {
    let expected: Vec<u8> = (0..100).collect();
    assert_eq!(send_100(Conditions::default()).await, expected);
}

#[tokio::test(start_paused = true)]
async fn bad_network_loses_repeats_and_reorders_the_same_way_each_time() {
    let conditions = Conditions {
        loss: 200,
        duplicate: 100,
        jitter: Duration::from_millis(5),
        ..Conditions::default()
    };
    let received = send_100(conditions).await;
    assert!(!received.is_sorted());
    let mut distinct = received.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert!(distinct.len() < 100 && distinct.len() < received.len());
    assert_eq!(send_100(conditions).await, received);
}
