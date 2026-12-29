//! Connections with several paths (RFC 10069).

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;
mod peers;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bluequic_tokio::bluequic::{
    self, ClientConfig, PathError, PathEvent, PathId, PathStatus, ServerConfig, TransportConfig,
    TransportErrorCode, VarInt,
};
use bluequic_tokio::{Connection, ConnectionError, Endpoint, OpenPathError};
use network::Conditions;
use peers::*;
use tokio::time::{Instant, sleep, timeout};

const fn addr(host: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
}

/// Where the client is on other networks.
const SECOND: SocketAddr = addr(3, 50_001);
const THIRD: SocketAddr = addr(4, 50_002);

const ABANDONED: TransportErrorCode = TransportErrorCode::APPLICATION_ABANDON_PATH;

fn transport(max_paths: u32) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.max_paths = NonZeroU32::new(max_paths);
    Arc::new(config)
}

fn multipath_client(max_paths: u32) -> ClientConfig {
    let mut config = client_config();
    config.transport = transport(max_paths);
    config
}

fn multipath_server(max_paths: u32) -> ServerConfig {
    let mut config = server_config();
    config.transport = transport(max_paths);
    config
}

fn multipath_pair(conditions: Conditions) -> Pair {
    Pair::with(1, conditions, multipath_server(4))
}

/// Connects, with a server that echoes.
async fn connect(pair: &Pair, max_paths: u32) -> (Connection, Connection) {
    let (client, server) = pair.connect(multipath_client(max_paths)).await;
    tokio::spawn(echo(server.clone()));
    (client, server)
}

fn remotes(connection: &Connection) -> Vec<SocketAddr> {
    let paths = connection.paths().into_iter();
    let open = paths.filter(|path| !path.is_closing);
    open.map(|path| path.remote).collect()
}

#[tokio::test(start_paused = true)]
async fn data_uses_all_paths() {
    let pair = multipath_pair(Conditions::default());
    let (client, server) = connect(&pair, 4).await;
    let mut events = server.path_events();
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let path = client.open_path(&added, SERVER).await.unwrap();
    assert!(client.is_multipath() && server.is_multipath());
    assert_ne!(path.id(), PathId::INITIAL);
    let info = path.info().unwrap();
    assert!(info.is_validated && !info.is_closing);
    assert_eq!((info.remote, info.local.socket), (SERVER, added.id()));
    assert_eq!(client.paths().len(), 2);

    for addr in [CLIENT, SECOND] {
        pair.network.take_sent(addr);
    }
    exchange(&client, 3_000_000).await;
    for addr in [CLIENT, SECOND] {
        let sent = pair.network.take_sent(addr);
        assert!(sent > 500_000, "{addr}: {sent}");
    }
    assert_eq!(remotes(&server), [CLIENT, SECOND]);
    assert_eq!(events.next().await, Ok(PathEvent::Opened { id: path.id() }));

    client.close(VarInt::from_u32(0), b"");
    assert!(events.next().await.is_err() && path.closed().await.is_err());
    assert!(server.path_events().next().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_connection_goes_on_without_a_path_that_fails() {
    let pair = multipath_pair(Conditions::default());
    let (client, server) = connect(&pair, 4).await;
    let socket = pair.network.socket(SECOND);
    let added = pair.client.add_socket(socket.clone()).unwrap();
    let path = client.open_path(&added, SERVER).await.unwrap();
    let transfer = tokio::spawn({
        let client = client.clone();
        async move { exchange(&client, 3_000_000).await }
    });
    sleep(Duration::from_millis(50)).await;
    assert!(!transfer.is_finished());
    let seen = server.path(path.id()).unwrap();
    socket.broken.store(true, Ordering::Relaxed);
    let unstable = TransportErrorCode::PATH_UNSTABLE_OR_POOR;
    assert_eq!(path.closed().await, Ok(unstable));
    assert_eq!(seen.closed().await, Ok(unstable));
    transfer.await.unwrap();
    assert_eq!(remotes(&client), [SERVER]);
    assert_eq!(remotes(&server), [CLIENT]);
}

/// What is due on the path of a busy socket stays due.
#[tokio::test(start_paused = true)]
async fn a_busy_socket_does_not_keep_the_connection_busy() {
    let pair = multipath_pair(Conditions::default());
    let (client, _server) = connect(&pair, 4).await;
    let busy = pair.network.socket(SECOND);
    let other = pair.network.socket(THIRD);
    for socket in [&busy, &other] {
        let added = pair.client.add_socket(socket.clone()).unwrap();
        client.open_path(&added, SERVER).await.unwrap();
    }
    busy.stuck.store(true, Ordering::Relaxed);
    exchange(&client, 1_000_000).await;
    sleep(Duration::from_secs(1)).await;
    other.asked.store(0, Ordering::Relaxed);
    sleep(Duration::from_secs(10)).await;
    let asked = other.asked.load(Ordering::Relaxed);
    assert!((1..1_000).contains(&asked), "{asked}");
    // The others keep up.
    let start = Instant::now();
    exchange(&client, 1_000_000).await;
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_path_does_not_start_from_a_socket_retired_before() {
    let pair = multipath_pair(Conditions::default());
    let (client, _server) = connect(&pair, 2).await;
    let first = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let path = client.open_path(&first, SERVER).await.unwrap();
    let second = pair.client.add_socket(pair.network.socket(THIRD)).unwrap();
    // Another connection keeps it open.
    let connecting = (pair.client).connect_from(&second, client_config(), SERVER, "localhost");
    let _other = tokio::join!(connecting.unwrap(), pair.accept());
    let opening = tokio::spawn({
        let (client, second) = (client.clone(), second.clone());
        async move {
            client
                .open_path(&second, SERVER)
                .await
                .map(|path| path.id())
        }
    });
    sleep(Duration::from_secs(1)).await;
    assert!(!opening.is_finished());
    second.retire();
    path.close(ABANDONED).unwrap();
    let result = timeout(Duration::from_secs(5), opening);
    let result = result.await.unwrap().unwrap();
    assert_eq!(result, Err(OpenPathError::SocketRetired));
    assert!(second.is_open());
}

/// The only path fails first, and is given up once there is another.
#[tokio::test(start_paused = true)]
async fn a_failed_path_is_given_up_once_another_works() {
    let pair = multipath_pair(Conditions::default());
    let (other, _other_server) = connect(&pair, 4).await;
    let socket = pair.network.socket(SECOND);
    let added = pair.client.add_socket(socket.clone()).unwrap();
    let connecting = (pair.client).connect_from(&added, multipath_client(4), SERVER, "localhost");
    let (client, server) = tokio::join!(connecting.unwrap(), pair.accept());
    let client = client.unwrap();
    tokio::spawn(echo(server));
    exchange(&client, 10_000).await;
    let first = client.path(PathId::INITIAL).unwrap();
    socket.broken.store(true, Ordering::Relaxed);
    drop(socket);
    // Has the endpoint notice.
    exchange(&other, 10_000).await;
    sleep(Duration::from_secs(1)).await;
    assert!(!added.is_open() && !first.info().unwrap().is_closing);
    let main = pair.client.main_socket().unwrap();
    client.open_path(&main, SERVER).await.unwrap();
    let unstable = TransportErrorCode::PATH_UNSTABLE_OR_POOR;
    assert_eq!(first.closed().await, Ok(unstable));
    exchange(&client, 10_000).await;
}

#[tokio::test(start_paused = true)]
async fn handles_to_paths_do_not_keep_a_connection_open() {
    let pair = multipath_pair(Conditions::default());
    let (client, server) = connect(&pair, 4).await;
    let path = client.path(PathId::INITIAL).unwrap();
    let mut events = client.path_events();
    drop(client);
    let ended = timeout(Duration::from_secs(2), server.closed()).await;
    assert!(ended.is_ok());
    assert!(path.closed().await.is_err() && events.next().await.is_err());
}

/// The first path is the one that fails, without the endpoint noticing.
#[tokio::test(start_paused = true)]
async fn data_moves_to_the_path_that_works() {
    let pair = multipath_pair(Conditions::default());
    let (client, _server) = connect(&pair, 4).await;
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let _path = client.open_path(&added, SERVER).await.unwrap();
    let transfer = tokio::spawn({
        let client = client.clone();
        async move { exchange(&client, 3_000_000).await }
    });
    sleep(Duration::from_millis(50)).await;
    pair.network.set_reachable(CLIENT, false);
    let transfer = timeout(Duration::from_secs(20), transfer);
    transfer.await.unwrap().unwrap();
    let first = client.path(PathId::INITIAL).unwrap();
    first.close(ABANDONED).unwrap();
    exchange(&client, 10_000).await;
    assert_eq!(first.close(ABANDONED), Err(PathError::Unknown));
}

#[tokio::test(start_paused = true)]
async fn a_busy_socket_does_not_hold_up_the_others() {
    let pair = multipath_pair(Conditions::default());
    let (client, _server) = connect(&pair, 4).await;
    let socket = pair.network.socket(SECOND);
    let added = pair.client.add_socket(socket.clone()).unwrap();
    let _path = client.open_path(&added, SERVER).await.unwrap();
    socket.stuck.store(true, Ordering::Relaxed);
    let start = Instant::now();
    exchange(&client, 1_000_000).await;
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn a_closed_path_gives_its_socket_back() {
    let pair = multipath_pair(Conditions::default());
    let (client, server) = connect(&pair, 4).await;
    let first = client.path(PathId::INITIAL).unwrap();
    assert_eq!(first.close(ABANDONED), Err(PathError::Last));
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let path = client.open_path(&added, SERVER).await.unwrap();
    added.retire();
    exchange(&client, 100_000).await;
    assert!(added.is_open());
    let refused = client.open_path(&added, SERVER).await.unwrap_err();
    assert_eq!(refused, OpenPathError::SocketRetired);

    let seen = server.path(path.id()).unwrap();
    path.clone().close(ABANDONED).unwrap();
    assert_eq!(path.closed().await, Ok(ABANDONED));
    assert_eq!(seen.closed().await, Ok(ABANDONED));
    assert!(client.path(path.id()).is_none());
    // The server may still send there.
    assert!(added.is_open());
    sleep(Duration::from_secs(5)).await;
    assert!(!added.is_open() && path.info().is_none());
    exchange(&client, 100_000).await;
}

#[tokio::test(start_paused = true)]
async fn opening_waits_until_it_is_possible() {
    let pair = multipath_pair(Conditions::default());
    let second = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let third = pair.client.add_socket(pair.network.socket(THIRD)).unwrap();
    // Before the handshake.
    let connecting = pair
        .client
        .connect(multipath_client(2), SERVER, "localhost");
    let (client, _) = connecting.unwrap().into_early();
    let (path, server) = tokio::join!(client.open_path(&second, SERVER), pair.accept());
    let path = path.unwrap();
    tokio::spawn(echo(server.clone()));

    // With as many paths as permitted.
    let next = client.open_path(&third, SERVER);
    let mut next = Box::pin(timeout(Duration::from_secs(5), next));
    tokio::select! {
        biased;
        _ = &mut next => unreachable!(),
        () = sleep(Duration::from_secs(1)) => {}
    }
    path.close(ABANDONED).unwrap();
    let next = next.await.unwrap().unwrap();
    assert_ne!(next.id(), path.id());
    exchange(&client, 10_000).await;
    assert_eq!(remotes(&server), [CLIENT, THIRD]);
}

#[tokio::test(start_paused = true)]
async fn a_path_that_does_not_work_is_given_up() {
    let pair = multipath_pair(Conditions::default());
    let (client, _server) = connect(&pair, 4).await;
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    pair.network.set_reachable(SECOND, false);
    let error = client.open_path(&added, SERVER).await.unwrap_err();
    assert!(matches!(error, OpenPathError::Abandoned(_)), "{error}");

    // So is one that nobody waits for any more.
    let opening = client.open_path(&added, SERVER);
    let opening = timeout(Duration::from_millis(100), opening);
    assert!(opening.await.is_err());
    assert_eq!(remotes(&client), [SERVER]);
    pair.network.set_reachable(SECOND, true);
    client.open_path(&added, SERVER).await.unwrap();
    exchange(&client, 100_000).await;
}

#[tokio::test(start_paused = true)]
async fn both_sides_have_to_support_paths() {
    for (ours, theirs) in [(None, Some(4)), (Some(4), None)] {
        let mut server = server_config();
        server.transport = transport(theirs.unwrap_or(0));
        let pair = Pair::with(1, Conditions::default(), server);
        let (client, server) = connect(&pair, ours.unwrap_or(0)).await;
        exchange(&client, 1_000).await;
        assert!(!client.is_multipath() && !server.is_multipath());
        let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
        let error = client.open_path(&added, SERVER).await.unwrap_err();
        let expected = bluequic::OpenPathError::NotNegotiated;
        assert_eq!(error, OpenPathError::Refused(expected));
        exchange(&client, 1_000).await;
    }
}

#[tokio::test(start_paused = true)]
async fn only_clients_open_paths_and_only_from_their_endpoint() {
    let pair = multipath_pair(Conditions::default());
    let (client, server) = connect(&pair, 4).await;
    let elsewhere = pair.server.add_socket(pair.network.socket(THIRD)).unwrap();
    let error = client.open_path(&elsewhere, SERVER).await.unwrap_err();
    assert_eq!(error, OpenPathError::SocketRetired);
    let error = server.open_path(&elsewhere, CLIENT).await.unwrap_err();
    let expected = bluequic::OpenPathError::ServerSide;
    assert_eq!(error, OpenPathError::Refused(expected));
    client.close(VarInt::from_u32(0), b"");
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let error = client.open_path(&added, SERVER).await.unwrap_err();
    let closed = ConnectionError::Lost(bluequic::ConnectionError::ClosedLocally);
    assert_eq!(error, OpenPathError::ConnectionLost(closed));
}

#[tokio::test(start_paused = true)]
async fn data_avoids_a_backup_path() {
    let pair = multipath_pair(Conditions::default());
    let (client, server) = connect(&pair, 4).await;
    let mut events = server.path_events();
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let path = client.open_path(&added, SERVER).await.unwrap();
    let id = path.id();
    assert_eq!(events.next().await, Ok(PathEvent::Opened { id }));
    path.set_status(PathStatus::Backup).unwrap();
    let status = PathStatus::Backup;
    let changed = PathEvent::StatusChanged { id, status };
    assert_eq!(events.next().await, Ok(changed));
    let seen = server.path(id).unwrap().info().unwrap();
    assert_eq!(seen.peer_status, PathStatus::Backup);
    pair.network.take_sent(SECOND);
    exchange(&client, 1_000_000).await;
    let sent = pair.network.take_sent(SECOND);
    assert!(sent < 50_000, "{sent}");

    // Until nothing else is left.
    let first = client.path(PathId::INITIAL).unwrap();
    first.close(ABANDONED).unwrap();
    exchange(&client, 1_000_000).await;
    assert!(pair.network.take_sent(SECOND) > 1_000_000);
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_moves_only_the_paths_of_its_main_socket() {
    let pair = multipath_pair(Conditions::default());
    let (client, server) = connect(&pair, 4).await;
    let added = pair.client.add_socket(pair.network.socket(SECOND)).unwrap();
    let path = client.open_path(&added, SERVER).await.unwrap();
    pair.client.rebind_to(pair.network.socket(THIRD)).unwrap();
    for _ in 0..3 {
        exchange(&client, 300_000).await;
    }
    assert_eq!(remotes(&server), [THIRD, SECOND]);
    assert_eq!(path.info().unwrap().local.socket, added.id());
    sleep(Duration::from_secs(5)).await;
    assert!(!pair.network.is_open(CLIENT));
}

#[tokio::test(start_paused = true)]
async fn paths_that_come_and_go_lose_nothing() {
    for seed in 0..10 {
        let conditions = Conditions {
            loss: 20,
            duplicate: 10,
            busy: 50,
            jitter: Duration::from_millis(5),
            ..Conditions::default()
        };
        let pair = Pair::with(seed, conditions, multipath_server(3));
        let (client, _server) = connect(&pair, 3).await;
        let transfer = tokio::spawn({
            let client = client.clone();
            async move { exchange(&client, 1_000_000).await }
        });
        for port in 1..=10 {
            let socket = pair.network.socket(addr(3, port));
            let added = pair.client.add_socket(socket).unwrap();
            let opening = client.open_path(&added, SERVER);
            let opened = timeout(Duration::from_secs(20), opening).await.unwrap();
            // Validation can fail when the network loses too much.
            let Ok(path) = opened else {
                added.retire();
                continue;
            };
            sleep(Duration::from_millis(u64::from(port) * 7 % 50)).await;
            path.close(ABANDONED).unwrap();
            added.retire();
        }
        transfer.await.unwrap();
        exchange(&client, 10_000).await;
        sleep(Duration::from_secs(10)).await;
        assert_eq!(client.paths().len(), 1, "seed {seed}");
        for port in 1..=10 {
            assert!(!pair.network.is_open(addr(3, port)), "seed {seed}: {port}");
        }
    }
}

/// Real sockets.
#[tokio::test]
async fn two_paths_on_loopback() {
    const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = Endpoint::builder(endpoint_config(2)).server(multipath_server(2));
    let server = server.bind(LOCALHOST).unwrap();
    let client = Endpoint::builder(endpoint_config(1))
        .bind(LOCALHOST)
        .unwrap();
    let remote = server.local_addr().unwrap();
    let connecting = client.connect(multipath_client(2), remote, "localhost");
    let accepting = async {
        let incoming = server.accept().await.unwrap();
        incoming.accept().unwrap().await.unwrap()
    };
    let (connection, accepted) = tokio::join!(connecting.unwrap(), accepting);
    let connection = connection.unwrap();
    tokio::spawn(echo(accepted.clone()));
    let added = client.bind_another(LOCALHOST).unwrap();
    let path = connection.open_path(&added, remote).await.unwrap();
    exchange(&connection, 5_000_000).await;
    let expected = [client.local_addr().unwrap(), added.local_addr().unwrap()];
    assert_eq!(remotes(&accepted), expected);
    path.close(ABANDONED).unwrap();
    exchange(&connection, 1_000_000).await;
}

/// Datagrams take the path whose socket is not busy, whichever that is.
#[tokio::test(start_paused = true)]
async fn datagrams_avoid_a_busy_socket() {
    const COUNT: usize = 300;
    let mut transport = TransportConfig::default();
    transport.max_paths = NonZeroU32::new(4);
    transport.datagram_receive_buffer = 1 << 20;
    let transport = Arc::new(transport);
    for busy in 0..2 {
        let (mut client, mut server) = (client_config(), server_config());
        client.transport = transport.clone();
        server.transport = transport.clone();
        let pair = Pair::with(1, Conditions::default(), server);
        let sockets = [SECOND, THIRD].map(|addr| pair.network.socket(addr));
        let [first, second] = sockets
            .clone()
            .map(|socket| pair.client.add_socket(socket).unwrap());
        let connecting = pair
            .client
            .connect_from(&first, client, SERVER, "localhost");
        let (client, server) = tokio::join!(connecting.unwrap(), pair.accept());
        let client = client.unwrap();
        client.open_path(&second, SERVER).await.unwrap();
        // The congestion windows of both paths have room for more.
        tokio::spawn(echo(server.clone()));
        exchange(&client, 3_000_000).await;

        sockets[busy].stuck.store(true, Ordering::Relaxed);
        let data = vec![0; client.max_datagram_payload().unwrap()];
        let sending = async {
            for _ in 0..COUNT {
                client.send_datagram(&data, 0).await.unwrap();
            }
        };
        let receiving = async {
            let mut arrived = 0;
            while let Ok(datagram) = timeout(Duration::from_secs(3), server.read_datagram()).await {
                assert_eq!(datagram.unwrap(), data);
                arrived += 1;
            }
            arrived
        };
        let ((), arrived) = tokio::join!(sending, receiving);
        // One send operation, of at most 16 datagrams, waits for the socket.
        assert!((COUNT - 16..COUNT).contains(&arrived), "{busy}: {arrived}");
    }
}
