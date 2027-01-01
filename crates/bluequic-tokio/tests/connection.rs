//! Connections of two endpoints on a simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::any::Any;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_core::testing::TestSession;
use bluequic_tokio::bluequic::crypto::Session;
use bluequic_tokio::bluequic::{
    ClientConfig, ConnectionError as Lost, Transmit, TransportConfig, TransportErrorCode, VarInt,
};
use bluequic_tokio::socket::DatagramSocket;
use bluequic_tokio::{ConnectionError, Endpoint, SessionDriver, WriteError};
use network::{Conditions, Network};
use peers::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep, timeout};

fn transport(change: impl FnOnce(&mut TransportConfig)) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    change(&mut config);
    Arc::new(config)
}

fn code(code: u32) -> VarInt {
    VarInt::from_u32(code)
}

fn closed_by_application(code: u32, reason: &[u8]) -> ConnectionError {
    ConnectionError::Lost(Lost::ClosedByApplication {
        code: VarInt::from_u32(code),
        reason: reason.to_vec(),
    })
}

const CLOSED_LOCALLY: ConnectionError = ConnectionError::Lost(Lost::ClosedLocally);

#[tokio::test(start_paused = true)]
async fn streams_carry_data_in_both_directions() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    assert!(client.is_connected() && server.is_connected());
    assert_eq!(client.remote_address(), SERVER);
    assert_eq!(server.remote_address(), CLIENT);
    assert_eq!(server.local_ip(), Some(SERVER.ip()));
    tokio::spawn(echo(server));

    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(3_000_000);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
    // The end stays the end.
    assert_eq!(recv.read(&mut [0; 10]).await, Ok(None));
    let first = Duration::from_millis(20);
    assert!(client.rtt() >= first && client.rtt() < 2 * first);
}

#[tokio::test(start_paused = true)]
async fn data_survives_a_bad_network() {
    for seed in 1..=8 {
        let conditions = Conditions {
            loss: 50,
            duplicate: 30,
            congestion: 5,
            busy: 100,
            jitter: Duration::from_millis(15),
            mtu: 1_300,
            ..Conditions::default()
        };
        let pair = Pair::with(seed, conditions, server_config());
        let (client, server) = pair.connect(client_config()).await;
        tokio::spawn(echo(server));
        let streams = (0..5).map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                let (mut send, mut recv) = client.open_bi().await.unwrap();
                let data = pattern(40_000 * i + 1);
                let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
                assert!(received == data, "stream {i}");
            })
        });
        for stream in streams.collect::<Vec<_>>() {
            timeout(Duration::from_secs(300), stream)
                .await
                .unwrap_or_else(|_| panic!("seed {seed} takes too long"))
                .unwrap();
        }
        assert!(pair.network.counts().1 > 0);
    }
}

#[tokio::test(start_paused = true)]
async fn streams_work_as_tokio_io() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let mut send = client.open_uni().await.unwrap();
    AsyncWriteExt::write_all(&mut send, b"hello").await.unwrap();
    send.shutdown().await.unwrap();
    let mut recv = server.accept_uni().await.unwrap();
    let mut text = String::new();
    recv.read_to_string(&mut text).await.unwrap();
    assert_eq!(text, "hello");
}

#[tokio::test(start_paused = true)]
async fn the_peer_learns_why_a_connection_closed() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send.write_all(b"x").await.unwrap();
    let waiting = tokio::spawn(async move { recv.read(&mut [0; 1]).await });
    sleep(Duration::from_millis(100)).await;

    client.close(code(7), b"enough");
    assert_eq!(client.close_reason(), Some(CLOSED_LOCALLY));
    assert_eq!(client.closed().await, CLOSED_LOCALLY);
    let lost = WriteError::ConnectionLost(CLOSED_LOCALLY);
    assert_eq!(send.write(b"y").await, Err(lost));
    assert_eq!(waiting.await.unwrap(), Err(CLOSED_LOCALLY.into()));
    assert_eq!(client.open_uni().await.unwrap_err(), CLOSED_LOCALLY);

    assert_eq!(server.closed().await, closed_by_application(7, b"enough"));
    // What arrived before can still be read.
    let (_, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read(&mut [0; 10]).await, Ok(Some(1)));
    let error = server.accept_bi().await.unwrap_err();
    assert_eq!(error, closed_by_application(7, b"enough"));

    let start = Instant::now();
    pair.client.wait_idle().await;
    pair.server.wait_idle().await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(pair.client.connections(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_connection_closes_with_its_last_handle() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let clone = client.clone();
    let send = client.open_uni().await.unwrap();
    drop((client, clone));
    sleep(Duration::from_secs(1)).await;
    assert_eq!(server.close_reason(), None);
    drop(send);
    assert_eq!(server.closed().await, closed_by_application(0, b""));
}

#[tokio::test(start_paused = true)]
async fn closing_an_endpoint_closes_its_connections() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    pair.server.close(code(1), b"bye");
    assert_eq!(server.closed().await, CLOSED_LOCALLY);
    assert_eq!(client.closed().await, closed_by_application(1, b"bye"));
    assert!(pair.server.accept().await.is_none());
    pair.server.wait_idle().await;

    pair.client.close(code(0), b"");
    let error = pair.client.connect(client_config(), SERVER, "localhost");
    assert!(error.is_err());
}

#[tokio::test(start_paused = true)]
async fn connections_outlive_the_handles_of_their_endpoint() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    drop((pair.client, pair.server));
    tokio::spawn(echo(server));
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send_all(&mut send, b"still here").await;
    assert_eq!(read_all(&mut recv).await, b"still here");
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_times_out() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    pair.network.set(|conditions| conditions.loss = 1_000);
    let timed_out = ConnectionError::Lost(Lost::TimedOut);
    assert_eq!(client.closed().await, timed_out);
    assert_eq!(server.closed().await, timed_out);
    pair.client.wait_idle().await;
}

#[tokio::test(start_paused = true)]
async fn an_application_keeps_a_connection_alive_while_it_needs_to() {
    let mut server = server_config();
    let seconds = Duration::from_secs;
    server.transport = transport(|config| config.max_idle_timeout = Some(seconds(8)));
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, server) = pair.connect(client_config()).await;
    // The client's own is 30 seconds.
    assert_eq!(client.idle_timeout(), Some(seconds(8)));
    assert_eq!(server.idle_timeout(), Some(seconds(8)));

    client.set_keep_alive_interval(Some(seconds(3)));
    sleep(seconds(60)).await;
    assert_eq!(client.close_reason(), None);
    assert_eq!(server.close_reason(), None);

    client.set_keep_alive_interval(None);
    sleep(seconds(12)).await;
    assert_eq!(client.close_reason(), Some(Lost::TimedOut.into()));
    assert_eq!(server.close_reason(), Some(Lost::TimedOut.into()));
}

#[tokio::test(start_paused = true)]
async fn a_socket_that_takes_nothing_neither_stalls_timers_nor_spins() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_config()).await;
    pair.network.set(|conditions| conditions.busy = 1_000);
    let mut send = client.open_uni().await.unwrap();
    send.write_all(&pattern(10_000)).await.unwrap();
    let start = Instant::now();
    let timed_out = ConnectionError::Lost(Lost::TimedOut);
    assert_eq!(client.closed().await, timed_out);
    assert!(start.elapsed() <= Duration::from_secs(31));
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_survives_a_moment_of_socket_errors() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server));
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let sending = tokio::spawn(async move { send_all(&mut send, &pattern(500_000)).await });
    sleep(Duration::from_millis(30)).await;
    pair.network.set(|conditions| conditions.broken = true);
    sleep(Duration::from_millis(200)).await;
    pair.network.set(|conditions| conditions.broken = false);
    assert!(read_all(&mut recv).await == pattern(500_000));
    sending.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_failed_socket_stops_the_endpoint() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let accepting = tokio::spawn({
        let server = pair.server.clone();
        async move { server.accept().await.is_none() }
    });
    sleep(Duration::from_secs(1)).await;
    // A datagram that is on its way makes the sockets notice.
    client.close(code(0), b"");
    sleep(Duration::from_millis(5)).await;
    pair.network.set(|conditions| conditions.broken = true);
    assert_eq!(server.closed().await, ConnectionError::EndpointStopped);
    assert!(accepting.await.unwrap());
    pair.server.wait_idle().await;
}

#[tokio::test(start_paused = true)]
async fn a_client_can_be_refused_ignored_or_asked_again() {
    let pair = Pair::new();
    let connect = || {
        let connecting = pair.client.connect(client_config(), SERVER, "localhost");
        connecting.unwrap()
    };

    let connecting = connect();
    let incoming = pair.server.accept().await.unwrap();
    assert_eq!(incoming.remote_address(), CLIENT);
    assert_eq!(incoming.local_ip(), Some(SERVER.ip()));
    assert!(!incoming.remote_address_validated());
    incoming.refuse();
    let Err(ConnectionError::Lost(Lost::ClosedByPeer(error))) = connecting.await else {
        panic!("connected");
    };
    assert_eq!(error.code, TransportErrorCode::CONNECTION_REFUSED);

    let connecting = connect();
    pair.server.accept().await.unwrap().ignore();
    // The client repeats its first packet.
    let incoming = pair.server.accept().await.unwrap();
    assert!(incoming.may_retry());
    incoming.retry();
    let incoming = pair.server.accept().await.unwrap();
    assert!(incoming.remote_address_validated() && !incoming.may_retry());
    let accepted = incoming.accept().unwrap();
    let (client, server) = tokio::join!(connecting, accepted);
    assert_eq!(client.unwrap().remote_address(), SERVER);
    server.unwrap();
}

#[tokio::test(start_paused = true)]
async fn attempts_beyond_the_limit_are_refused() {
    let mut config = server_config();
    config.max_incoming = 1;
    let pair = Pair::with(1, Conditions::default(), config);
    let connect = || {
        let connecting = pair.client.connect(client_config(), SERVER, "localhost");
        connecting.unwrap()
    };
    let (first, second) = (connect(), connect());
    let error = second.await.unwrap_err();
    assert!(matches!(
        error,
        ConnectionError::Lost(Lost::ClosedByPeer(_))
    ));
    let (first, server) = tokio::join!(first, pair.accept());
    drop((first.unwrap(), server));
}

#[tokio::test(start_paused = true)]
async fn a_token_proves_the_address_of_a_later_connection() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_config()).await;
    let mut config = client_config();
    config.token = client.new_token().await.unwrap();
    let _connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let incoming = pair.server.accept().await.unwrap();
    assert!(incoming.remote_address_validated());

    // The server gives two. The other one can be had until the end, and then
    // nobody waits for more.
    client.close(code(0), b"");
    assert!(client.new_token().await.is_ok());
    assert_eq!(client.new_token().await, Err(CLOSED_LOCALLY));
}

#[tokio::test(start_paused = true)]
async fn a_client_without_a_server_gives_up() {
    let network = Network::new(1, Conditions::default());
    let client = Endpoint::builder(endpoint_config(1));
    let client = client.start(network.socket(CLIENT)).unwrap();
    let mut config: ClientConfig = client_config();
    config.transport = transport(|t| t.max_idle_timeout = Some(Duration::from_secs(5)));
    let start = Instant::now();
    let connecting = client.connect(config, SERVER, "localhost").unwrap();
    let error = connecting.await.unwrap_err();
    assert_eq!(error, ConnectionError::Lost(Lost::TimedOut));
    assert!(start.elapsed() < Duration::from_secs(6));
}

#[tokio::test(start_paused = true)]
async fn a_connection_survives_a_new_address_of_the_client() {
    let network = Network::new(1, Conditions::default());
    let socket = network.socket(CLIENT);
    let client = Endpoint::builder(endpoint_config(1))
        .start(socket.clone())
        .unwrap();
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let server = server.start(network.socket(SERVER)).unwrap();
    let pair = Pair {
        network,
        client,
        server,
    };
    let (client, server) = pair.connect(client_config()).await;
    let peer = server.clone();
    tokio::spawn(echo(server));
    sleep(Duration::from_secs(1)).await;

    let mut new = CLIENT;
    new.set_port(50_001);
    socket.rebind(new);
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(100_000);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
    assert_eq!(peer.remote_address(), new);
}

#[tokio::test(start_paused = true)]
async fn keep_alive_and_key_updates_keep_a_connection_going() {
    let pair = Pair::new();
    let mut config = client_config();
    config.transport = transport(|t| t.keep_alive_interval = Some(Duration::from_secs(10)));
    let (client, server) = pair.connect(config).await;
    tokio::spawn(echo(server));
    for _ in 0..3 {
        sleep(Duration::from_secs(100)).await;
        assert!(client.update_keys());
        let (mut send, mut recv) = client.open_bi().await.unwrap();
        send_all(&mut send, b"again").await;
        assert_eq!(read_all(&mut recv).await, b"again");
    }
}

#[tokio::test(start_paused = true)]
async fn datagrams_grow_only_where_they_are_not_fragmented() {
    for fragments in [false, true] {
        let conditions = Conditions {
            fragments,
            ..Conditions::default()
        };
        let pair = Pair::with(1, conditions, server_config());
        let (client, server) = pair.connect(client_config()).await;
        tokio::spawn(echo(server.clone()));
        let (mut send, mut recv) = client.open_bi().await.unwrap();
        let data = pattern(100_000);
        tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
        for connection in [&client, &server] {
            assert_eq!(connection.max_datagram_size() == 1_200, fragments);
        }
    }
}

/// Holds the session until the time has come, and notes when it is dropped.
struct Slow {
    held: bool,
    until: std::pin::Pin<Box<tokio::time::Sleep>>,
    dropped: Arc<AtomicUsize>,
}

impl SessionDriver for Slow {
    fn poll(&mut self, cx: &mut Context<'_>, session: &mut dyn Session) -> Poll<()> {
        let session: &mut dyn Any = session;
        let session = session.downcast_mut::<TestSession>().unwrap();
        if !self.held {
            session.hold();
            self.held = true;
        }
        if !session.is_held() {
            return Poll::Pending;
        }
        std::task::ready!(self.until.as_mut().poll(cx));
        session.release();
        Poll::Ready(())
    }
}

impl Drop for Slow {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test(start_paused = true)]
async fn a_handshake_waits_for_its_session_driver() {
    const SLOW: Duration = Duration::from_secs(5);
    let network = Network::new(1, Conditions::default());
    let dropped = Arc::new(AtomicUsize::new(0));
    let client = Endpoint::builder(endpoint_config(1)).session_driver({
        let dropped = dropped.clone();
        move || Slow {
            held: false,
            until: Box::pin(sleep(SLOW)),
            dropped: dropped.clone(),
        }
    });
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let pair = Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    };
    let start = Instant::now();
    let (client, server) = pair.connect(client_config()).await;
    assert!(start.elapsed() >= SLOW && start.elapsed() < SLOW + Duration::from_secs(1));
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    tokio::spawn(echo(server));
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send_all(&mut send, b"finally").await;
    assert_eq!(read_all(&mut recv).await, b"finally");

    // An attempt that is given up drops its driver too.
    let connecting = pair.client.connect(client_config(), SERVER, "localhost");
    let connecting = timeout(Duration::from_secs(1), connecting.unwrap()).await;
    assert!(connecting.is_err());
    sleep(Duration::from_millis(1)).await;
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
}

/// A driver with a defect.
struct Defective;

impl SessionDriver for Defective {
    fn poll(&mut self, _: &mut Context<'_>, _: &mut dyn Session) -> Poll<()> {
        panic!("the defect");
    }
}

#[tokio::test(start_paused = true)]
async fn a_panicking_session_driver_ends_only_its_connection() {
    let network = Network::new(1, Conditions::default());
    let drivers = AtomicUsize::new(0);
    let client = Endpoint::builder(endpoint_config(1)).session_driver(move || {
        // The second connection gets a good one.
        let defective = drivers.fetch_add(1, Ordering::Relaxed) == 0;
        Either(defective.then_some(Defective))
    });
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let pair = Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    };
    let connecting = pair.client.connect(client_config(), SERVER, "localhost");
    let error = connecting.unwrap().await.unwrap_err();
    assert_eq!(error, ConnectionError::TaskFailed);
    pair.client.wait_idle().await;
    // The transport has forgotten it too.
    assert_eq!(pair.client.connections(), 0);
    let (client, _server) = pair.connect(client_config()).await;
    assert_eq!(pair.client.connections(), 1);
    assert!(client.is_connected());
}

struct Either(Option<Defective>);

impl SessionDriver for Either {
    fn poll(&mut self, cx: &mut Context<'_>, session: &mut dyn Session) -> Poll<()> {
        match &mut self.0 {
            Some(defective) => defective.poll(cx, session),
            None => Poll::Pending,
        }
    }
}

fn is_refusal(error: &ConnectionError) -> bool {
    matches!(error, ConnectionError::Lost(Lost::ClosedByPeer(error))
        if error.code == TransportErrorCode::CONNECTION_REFUSED)
}

#[tokio::test(start_paused = true)]
async fn attempts_that_nobody_takes_are_refused() {
    let connect = |pair: &Pair| {
        let connecting = pair.client.connect(client_config(), SERVER, "localhost");
        connecting.unwrap()
    };
    // One in the queue when the last handle goes, and one after that while
    // another connection keeps the endpoint alive.
    let pair = Pair::new();
    let (_client, _server) = pair.connect(client_config()).await;
    let waiting = connect(&pair);
    sleep(Duration::from_millis(15)).await;
    let network = pair.network.clone();
    drop(pair.server);
    assert!(is_refusal(&waiting.await.unwrap_err()));
    let late = pair.client.connect(client_config(), SERVER, "localhost");
    assert!(is_refusal(&late.unwrap().await.unwrap_err()));
    drop(network);

    // One that the application drops.
    let pair = Pair::new();
    let connecting = connect(&pair);
    drop(pair.server.accept().await.unwrap());
    assert!(is_refusal(&connecting.await.unwrap_err()));
}

#[tokio::test(start_paused = true)]
async fn closing_an_endpoint_ends_handshakes() {
    let pair = Pair::new();
    let connecting = pair.client.connect(client_config(), SERVER, "localhost");
    let accepting = pair.server.accept().await.unwrap().accept().unwrap();
    pair.server.close(code(1), b"bye");
    assert_eq!(accepting.await.unwrap_err(), CLOSED_LOCALLY);
    // The state of the application is no business of an unknown client.
    let error = connecting.unwrap().await.unwrap_err();
    assert!(
        matches!(&error, ConnectionError::Lost(Lost::ClosedByPeer(error))
        if error.code == TransportErrorCode::APPLICATION_ERROR)
    );
    pair.server.wait_idle().await;
}

#[tokio::test(start_paused = true)]
async fn strangers_disturb_nobody() {
    let mut config = server_config();
    config.max_incoming = 10;
    let pair = Pair::with(1, Conditions::default(), config);
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server));

    let stranger = SocketAddr::from(([198, 51, 100, 1], 9));
    let socket = pair.network.socket(stranger);
    let mut random = 1_u32;
    for i in 0..5_000_usize {
        let mut datagram: Vec<u8> = (0..1 + i * 7 % 1_400)
            .map(|_| {
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (random >> 24) as u8
            })
            .collect();
        if i % 3 == 0 && datagram.len() >= 1_200 {
            // The header of a first packet, with garbage in it.
            datagram[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
            datagram[14] = 0;
            datagram[15] = 0;
            datagram[16..18].copy_from_slice(&[0x44, 0x4c]);
        }
        let transmit = Transmit::new(SERVER, datagram.len());
        socket.try_send(&transmit, &datagram).unwrap();
        if i % 500 == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    }
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(50_000);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);

    // What looks like a first packet waits, but no more than permitted.
    for _ in 0..10 {
        let incoming = pair.server.accept().await.unwrap();
        assert_eq!(incoming.remote_address(), stranger);
        assert!(incoming.accept().is_err());
    }
    let more = timeout(Duration::from_secs(1), pair.server.accept()).await;
    assert!(more.is_err());
    assert_eq!(pair.server.connections(), 1);
}
