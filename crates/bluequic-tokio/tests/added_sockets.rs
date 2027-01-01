//! Endpoints that get further sockets while they run.

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;
mod peers;

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use bluequic_tokio::bluequic::{ConnectionError as Lost, TransportErrorCode, VarInt};
use bluequic_tokio::{ConnectError, Connecting, Connection, ConnectionError, LocalSocket};
use peers::*;
use tokio::time::sleep;

const fn addr(host: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
}

/// On another network than the first socket.
const SECOND: SocketAddr = addr(3, 50_001);
const THIRD: SocketAddr = addr(4, 50_002);

fn connect_from(pair: &Pair, socket: &LocalSocket) -> Result<Connecting, ConnectError> {
    let client = &pair.client;
    client.connect_from(socket, client_config(), SERVER, "localhost")
}

/// A connection from this socket whose server echoes.
async fn connected(pair: &Pair, socket: &LocalSocket) -> (Connection, Connection) {
    let connecting = connect_from(pair, socket).unwrap();
    let (client, server) = tokio::join!(connecting, pair.accept());
    tokio::spawn(echo(server.clone()));
    (client.unwrap(), server)
}

#[tokio::test(start_paused = true)]
async fn connections_use_an_added_socket_next_to_the_first() {
    let pair = Pair::new();
    let (first, first_server) = pair.connect(client_config()).await;
    tokio::spawn(echo(first_server.clone()));
    let socket = pair.network.socket(SECOND);
    let added = pair.client.add_socket(socket).unwrap();
    assert_eq!(added.local_addr().unwrap(), SECOND);
    assert_eq!(pair.client.local_addr().unwrap(), CLIENT);
    let (second, second_server) = connected(&pair, &added).await;
    tokio::join!(exchange(&first, 100_000), exchange(&second, 100_000));
    assert_eq!(first_server.remote_address(), CLIENT);
    assert_eq!(second_server.remote_address(), SECOND);

    // Only what uses the main socket moves with the endpoint.
    pair.client.rebind_to(pair.network.socket(THIRD)).unwrap();
    for _ in 0..3 {
        tokio::join!(exchange(&first, 10_000), exchange(&second, 10_000));
    }
    assert_eq!(first_server.remote_address(), THIRD);
    assert_eq!(second_server.remote_address(), SECOND);
    assert!(!pair.network.is_open(CLIENT) && added.is_open());
}

#[tokio::test(start_paused = true)]
async fn a_retired_socket_closes_after_its_last_connection() {
    let pair = Pair::new();
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let (client, _server) = connected(&pair, &added).await;
    for _ in 0..2 {
        added.retire();
        exchange(&client, 10_000).await;
        assert!(added.is_open());
        let refused = connect_from(&pair, &added).unwrap_err();
        assert_eq!(refused, ConnectError::SocketRetired);
    }
    client.close(VarInt::from_u32(0), b"");
    sleep(Duration::from_secs(5)).await;
    assert!(!added.is_open() && !pair.network.is_open(SECOND));
    assert_eq!(
        added.local_addr().unwrap_err().kind(),
        ErrorKind::NotConnected
    );
    added.retire();

    // An unused one closes at once.
    let unused = pair.client.add_socket(pair.network.socket(THIRD)).unwrap();
    sleep(Duration::from_secs(1)).await;
    assert!(unused.is_open());
    unused.retire();
    sleep(Duration::from_millis(1)).await;
    assert!(!unused.is_open());
}

#[tokio::test(start_paused = true)]
async fn a_server_accepts_at_an_added_socket_until_it_is_retired() {
    let pair = Pair::new();
    let socket = pair.network.socket(THIRD);
    let added = pair.server.add_socket(socket).unwrap();
    let connect = || {
        let connecting = pair.client.connect(client_config(), THIRD, "localhost");
        connecting.unwrap()
    };
    let (client, server) = tokio::join!(connect(), pair.accept());
    let client = client.unwrap();
    assert_eq!(server.local_ip(), Some(THIRD.ip()));
    tokio::spawn(echo(server));
    added.retire();
    let error = connect().await.unwrap_err();
    assert!(
        matches!(&error, ConnectionError::Lost(Lost::ClosedByPeer(error))
            if error.code == TransportErrorCode::CONNECTION_REFUSED),
        "{error}"
    );
    exchange(&client, 10_000).await;
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_outlives_an_added_socket_that_fails() {
    let pair = Pair::new();
    let (first, first_server) = pair.connect(client_config()).await;
    tokio::spawn(echo(first_server));
    let socket = pair.network.socket(SECOND);
    let added = pair.client.add_socket(socket.clone()).unwrap();
    let (second, second_server) = connected(&pair, &added).await;
    // A client can only move after the server confirmed the handshake.
    exchange(&second, 10_000).await;
    socket.broken.store(true, Ordering::Relaxed);
    drop(socket);
    // Has the endpoint notice.
    exchange(&first, 10_000).await;
    sleep(Duration::from_secs(1)).await;
    assert!(!added.is_open());
    let refused = connect_from(&pair, &added).unwrap_err();
    assert_eq!(refused, ConnectError::SocketRetired);
    exchange(&first, 10_000).await;

    // What used it goes on if the endpoint moves in time.
    pair.client.rebind_to(pair.network.socket(THIRD)).unwrap();
    exchange(&second, 10_000).await;
    assert_eq!(second_server.remote_address(), THIRD);
}

/// What a socket did not take before it failed does not keep it open.
#[tokio::test(start_paused = true)]
async fn a_busy_socket_that_fails_is_closed() {
    let pair = Pair::new();
    let (first, first_server) = pair.connect(client_config()).await;
    tokio::spawn(echo(first_server));
    let socket = pair.network.socket(SECOND);
    let added = pair.client.add_socket(socket.clone()).unwrap();
    let (second, _second_server) = connected(&pair, &added).await;
    exchange(&second, 10_000).await;
    socket.stuck.store(true, Ordering::Relaxed);
    let (mut send, _recv) = second.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    sleep(Duration::from_millis(20)).await;
    socket.broken.store(true, Ordering::Relaxed);
    drop(socket);
    exchange(&first, 10_000).await;
    sleep(Duration::from_secs(1)).await;
    assert!(!added.is_open());
}

#[tokio::test(start_paused = true)]
async fn a_socket_belongs_to_one_endpoint() {
    let pair = Pair::new();
    let socket = pair.network.socket(SECOND);
    // Both endpoints give it the same number.
    let elsewhere = pair.server.add_socket(pair.network.socket(THIRD)).unwrap();
    let here = pair.client.add_socket(socket.clone()).unwrap();
    assert_eq!(elsewhere.id(), here.id());
    let refused = connect_from(&pair, &elsewhere).unwrap_err();
    assert_eq!(refused, ConnectError::SocketRetired);
    let again = pair.client.add_socket(socket).unwrap_err();
    assert_eq!(again.kind(), ErrorKind::InvalidInput);
}

#[tokio::test(start_paused = true)]
async fn a_closed_endpoint_gets_no_sockets() {
    let pair = Pair::new();
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    assert!(pair.client.main_socket().is_some());
    pair.client.close(VarInt::from_u32(0), b"");
    assert!(pair.client.main_socket().is_none());
    let refused = connect_from(&pair, &added).unwrap_err();
    assert_eq!(refused, ConnectError::EndpointStopped);
    let late = pair.client.add_socket(pair.network.socket(THIRD));
    assert_eq!(late.unwrap_err().kind(), ErrorKind::NotConnected);
    drop(pair.client);
    sleep(Duration::from_millis(1)).await;
    assert!(!added.is_open());
    added.retire();
}

/// Real sockets.
#[tokio::test]
async fn a_connection_from_an_added_socket_on_loopback() {
    use bluequic_tokio::Endpoint;
    const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let server = server.bind(LOCALHOST).unwrap();
    let client = Endpoint::builder(endpoint_config(1))
        .bind(LOCALHOST)
        .unwrap();
    let added = client.bind_another(LOCALHOST).unwrap();
    let remote = server.local_addr().unwrap();
    let connecting = client.connect_from(&added, client_config(), remote, "localhost");
    let accepting = async {
        let incoming = server.accept().await.unwrap();
        incoming.accept().unwrap().await.unwrap()
    };
    let (connection, accepted) = tokio::join!(connecting.unwrap(), accepting);
    assert_eq!(accepted.remote_address(), added.local_addr().unwrap());
    assert_ne!(accepted.remote_address(), client.local_addr().unwrap());
    tokio::spawn(echo(accepted));
    exchange(&connection.unwrap(), 1_000_000).await;
}
