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

/// Sends `len` bytes there and back. Returns the size that the client's
/// datagrams may have in the end.
async fn exchange(client: &Endpoint, server: SocketAddr, len: usize) -> u16 {
    let connecting = client.connect(client_config(), server, "localhost");
    let connection = connecting.unwrap().await.unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let data = pattern(len);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
    let size = connection.max_datagram_size();
    connection.close(VarInt::from_u32(0), b"done");
    size
}

fn serve(server: &Endpoint) -> tokio::task::JoinHandle<()> {
    let server = server.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            tokio::spawn(async move { echo(incoming.accept().unwrap().await.unwrap()).await });
        }
    })
}

/// Only a connection on its own can tell this. Where many share a socket, its
/// buffer overflows, and a sender that loses nothing but large datagrams goes
/// back to the smallest ones (RFC 8899 §4.3).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_has_room_for_more_than_the_smallest_datagram() {
    let (client, server) = endpoints();
    let accepting = serve(&server);
    let size = exchange(&client, server.local_addr().unwrap(), 100_000).await;
    assert!(size > 1_200, "{size}");
    server.close(VarInt::from_u32(0), b"");
    accepting.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_connections_share_two_sockets() {
    let (client, server) = endpoints();
    let addr = server.local_addr().unwrap();
    let accepting = serve(&server);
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

/// The task of the server gets no time to run while datagrams arrive, and
/// still tells when they did.
#[cfg(all(target_os = "linux", feature = "receive-timestamps"))]
#[test]
fn the_kernel_tells_when_packets_arrived() {
    use bluequic_tokio::bluequic::{ReceiveTimestampsConfig, TransportConfig};
    use std::sync::Arc;

    let runtime = || {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.enable_all().build().unwrap()
    };
    let (serving, connecting) = (runtime(), runtime());
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let server = serving.block_on(async { server.bind(LOCALHOST).unwrap() });
    let addr = server.local_addr().unwrap();
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let serving = std::thread::spawn(move || {
        let incoming = serving.block_on(server.accept()).unwrap();
        let accepting = incoming.accept().unwrap();
        let _connection = serving.block_on(accepting).unwrap();
        // Runs for a moment every 50 ms only.
        while stopped.try_recv().is_err() {
            serving.block_on(async { tokio::time::sleep(Duration::from_millis(1)).await });
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    connecting.block_on(async {
        let client = Endpoint::builder(endpoint_config(1));
        let client = client.bind(LOCALHOST).unwrap();
        let mut transport = TransportConfig::default();
        transport.receive_timestamps = Some(ReceiveTimestampsConfig::default());
        let mut config = client_config();
        config.transport = Arc::new(transport);
        let connection = client.connect(config, addr, "localhost").unwrap();
        let connection = connection.await.unwrap();
        let mut stream = connection.open_uni().await.unwrap();
        for _ in 0..60 {
            stream.write_all(b"data").await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let told = timeout(Duration::from_secs(10), connection.receive_timestamps());
        let told = told.await.unwrap().unwrap();
        assert!(told.len() > 30, "{}", told.len());
        // On their way for no time, though read up to 50 ms later.
        let offsets = told.iter().map(|packet| {
            packet.received.as_micros() as i128 - packet.sent.since_origin().as_micros() as i128
        });
        let mut offsets: Vec<_> = offsets.collect();
        offsets.sort_unstable();
        // A busy host delays some.
        let (low, high) = (offsets[offsets.len() / 10], offsets[offsets.len() * 9 / 10]);
        assert!(high - low < 10_000, "{offsets:?}");
    });
    stop.send(()).unwrap();
    serving.join().unwrap();
}
