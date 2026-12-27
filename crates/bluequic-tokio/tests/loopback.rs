//! Endpoints on real UDP sockets.

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;
mod peers;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_tokio::bluequic::VarInt;
use bluequic_tokio::bluequic::crypto::Session;
use bluequic_tokio::{Endpoint, SessionDriver};
use peers::*;
use tokio::time::timeout;

const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn endpoints() -> (Endpoint, Endpoint) {
    let client = Endpoint::builder(endpoint_config(1));
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    (
        client.bind(LOCALHOST).unwrap(),
        server.bind(LOCALHOST).unwrap(),
    )
}

async fn exchange(client: &Endpoint, server: SocketAddr, len: usize) {
    let connecting = client.connect(client_config(), server, "localhost");
    let connection = connecting.unwrap().await.unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let data = pattern(len);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
    // Loopback has room for more than the smallest datagram.
    #[cfg(target_os = "linux")]
    assert!(len < 1_000_000 || connection.max_datagram_size() > 1_200);
    connection.close(VarInt::from_u32(0), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_connections_share_two_sockets() {
    let (client, server) = endpoints();
    let addr = server.local_addr().unwrap();
    let accepting = tokio::spawn({
        let server = server.clone();
        async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(async move { echo(incoming.accept().unwrap().await.unwrap()).await });
            }
        }
    });
    let exchanges = (0..20).map(|i| {
        let client = client.clone();
        tokio::spawn(async move { exchange(&client, addr, 100_000 * i).await })
    });
    for exchange in exchanges.collect::<Vec<_>>() {
        let limit = Duration::from_secs(60);
        timeout(limit, exchange).await.unwrap().unwrap();
    }
    server.close(VarInt::from_u32(0), b"");
    accepting.await.unwrap();
    client.wait_idle().await;
    server.wait_idle().await;
}

#[test]
fn an_endpoint_needs_a_runtime() {
    assert!(
        Endpoint::builder(endpoint_config(1))
            .bind(LOCALHOST)
            .is_err()
    );
}

#[test]
fn connections_end_with_their_runtime() {
    let runtime = || tokio::runtime::Runtime::new().unwrap();
    let (serving, connecting) = (runtime(), runtime());
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let server = serving.block_on(async { server.bind(LOCALHOST).unwrap() });
    let addr = server.local_addr().unwrap();
    let (client, connection, accepted) = connecting.block_on(async {
        let client = Endpoint::builder(endpoint_config(1));
        let client = client.bind(LOCALHOST).unwrap();
        let connecting = client.connect(client_config(), addr, "localhost").unwrap();
        let accepting = async {
            let incoming = server.accept().await.unwrap();
            incoming.accept().unwrap().await.unwrap()
        };
        let (connection, accepted) = tokio::join!(connecting, accepting);
        (client, connection.unwrap(), accepted)
    });
    drop(connecting);
    let stopped = Some(bluequic_tokio::ConnectionError::EndpointStopped);
    assert_eq!(connection.close_reason(), stopped);
    let again = client.connect(client_config(), addr, "localhost");
    assert!(again.is_err());

    // The server's connection was accepted from the other runtime, but lives
    // on that of its endpoint.
    serving.block_on(async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(accepted.close_reason(), None);
        accepted.close(VarInt::from_u32(0), b"");
        server.wait_idle().await;
    });
}

/// Has nothing to answer.
struct Idle(#[allow(dead_code)] Pin<Box<tokio::time::Sleep>>);

impl SessionDriver for Idle {
    fn poll(&mut self, _: &mut Context<'_>, _: &mut dyn Session) -> Poll<()> {
        Poll::Pending
    }
}

#[test]
fn handles_work_outside_a_runtime() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (client, server) = runtime.block_on(async {
        let client = Endpoint::builder(endpoint_config(1))
            // Panics where there is no runtime.
            .session_driver(|| Idle(Box::pin(tokio::time::sleep(Duration::ZERO))));
        (client.bind(LOCALHOST).unwrap(), endpoints().1)
    });
    let addr = server.local_addr().unwrap();
    let connecting = client.connect(client_config(), addr, "localhost").unwrap();
    let incoming = runtime.block_on(server.accept()).unwrap();
    let accepting = incoming.accept().unwrap();
    let (client, server) = runtime.block_on(async { tokio::join!(connecting, accepting) });
    client.unwrap().close(VarInt::from_u32(4), b"");
    runtime.block_on(server.unwrap().closed());
}
