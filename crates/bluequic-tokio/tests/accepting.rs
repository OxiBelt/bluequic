//! Where the handshakes of a server run.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

mod network;
mod peers;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_core::testing::TestCrypto;
use bluequic_tokio::bluequic::crypto::{
    CryptoError, DirectionalKeys, EncryptionLevel, InitialCrypto, KeyChange, Keys, ServerCrypto,
    Session, TAG_LEN,
};
use bluequic_tokio::bluequic::{ConnectionId, ServerConfig, Side, TransportError, Version};
use bluequic_tokio::{Endpoint, SessionDriver};
use network::{Conditions, Network};
use peers::*;
use tokio::time::timeout;

/// A server whose first session computes for as long as the test likes.
struct SlowCrypto {
    inner: TestCrypto,
    started: mpsc::Sender<()>,
    finish: Mutex<Option<mpsc::Receiver<()>>>,
}

impl InitialCrypto for SlowCrypto {
    fn supports_version(&self, version: Version) -> bool {
        self.inner.supports_version(version)
    }

    fn initial_keys(
        &self,
        version: Version,
        id: &ConnectionId,
        side: Side,
    ) -> Result<Keys, CryptoError> {
        self.inner.initial_keys(version, id, side)
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        id: &ConnectionId,
        retry: &[u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        self.inner.retry_integrity_tag(version, id, retry)
    }
}

impl ServerCrypto for SlowCrypto {
    fn start_open_session(&self, version: Version) -> Result<Box<dyn Session>, CryptoError> {
        self.inner.start_open_session(version)
    }

    fn start_session(
        &self,
        version: Version,
        params: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        let inner = ServerCrypto::start_session(&self.inner, version, params)?;
        let Some(finish) = self.finish.lock().unwrap().take() else {
            return Ok(inner);
        };
        Ok(Box::new(SlowSession {
            inner,
            started: self.started.clone(),
            finish,
        }))
    }
}

struct SlowSession {
    inner: Box<dyn Session>,
    started: mpsc::Sender<()>,
    finish: mpsc::Receiver<()>,
}

impl Session for SlowSession {
    fn read_handshake(
        &mut self,
        level: EncryptionLevel,
        data: &[u8],
    ) -> Result<(), TransportError> {
        if level == EncryptionLevel::Initial {
            self.started.send(()).unwrap();
            let limit = Duration::from_secs(20);
            let finished = self.finish.recv_timeout(limit);
            finished.expect("the endpoint waits for this session");
        }
        self.inner.read_handshake(level, data)
    }

    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Result<Option<KeyChange>, TransportError> {
        self.inner.write_handshake(out)
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.inner.peer_transport_parameters()
    }

    fn undecided_client_parameters(&self) -> Option<&[u8]> {
        self.inner.undecided_client_parameters()
    }

    fn set_version(&mut self, version: Version) -> Result<(), CryptoError> {
        self.inner.set_version(version)
    }

    fn set_transport_parameters(&mut self, encoded: Vec<u8>) -> Result<(), TransportError> {
        self.inner.set_transport_parameters(encoded)
    }

    fn remembered_transport_parameters(&self) -> Option<&[u8]> {
        self.inner.remembered_transport_parameters()
    }

    fn zero_rtt_keys(&mut self) -> Option<DirectionalKeys> {
        self.inner.zero_rtt_keys()
    }

    fn zero_rtt_accepted(&self) -> Option<bool> {
        self.inner.zero_rtt_accepted()
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.alpn_protocol()
    }

    fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }

    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        self.inner.export_keying_material(out, label, context)
    }
}

/// While TLS computes the answer to one client, the endpoint accepts another
/// one and carries its data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_handshake_holds_up_no_other_connection() {
    const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (started, has_started) = mpsc::channel();
    let (finish, finished) = mpsc::channel();
    let crypto = SlowCrypto {
        inner: TestCrypto::new(3),
        started,
        finish: Mutex::new(Some(finished)),
    };
    let config = ServerConfig::new(Arc::new(crypto), Arc::new(TestCrypto::new(3)));
    let server = Endpoint::builder(endpoint_config(2)).server(config);
    let server = server.bind(LOCALHOST).unwrap();
    let addr = server.local_addr().unwrap();
    let client = Endpoint::builder(endpoint_config(1))
        .bind(LOCALHOST)
        .unwrap();
    let connect = || client.connect(client_config(), addr, "localhost").unwrap();

    let slow = connect();
    let slow_accepting = server.accept().await.unwrap().accept().unwrap();
    let limit = Duration::from_secs(15);
    let has_started = tokio::task::spawn_blocking(move || has_started.recv_timeout(limit));
    has_started.await.unwrap().unwrap();

    let exchange = async {
        let accepting = async { server.accept().await.unwrap().accept().unwrap().await };
        let (connection, accepted) = tokio::join!(connect(), accepting);
        tokio::spawn(echo(accepted.unwrap()));
        let connection = connection.unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let data = pattern(100_000);
        let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
        assert!(received == data);
    };
    timeout(limit, exchange).await.unwrap();

    finish.send(()).unwrap();
    let (slow, accepted) = tokio::join!(slow, slow_accepting);
    slow.unwrap();
    accepted.unwrap();
}

/// Notes whether the session has read the ClientHello when it is asked first.
struct FirstLook(Option<Arc<AtomicBool>>);

impl SessionDriver for FirstLook {
    fn poll(&mut self, _: &mut Context<'_>, session: &mut dyn Session) -> Poll<()> {
        if let Some(knows_name) = self.0.take() {
            let name = session.server_name();
            knows_name.store(name == Some("localhost"), Ordering::Relaxed);
        }
        Poll::Pending
    }
}

/// A driver that waits for something in the ClientHello gets to see it at
/// once, as nothing else may wake the task before the client's timeout.
#[tokio::test(start_paused = true)]
async fn a_session_driver_runs_after_the_client_hello() {
    let network = Network::new(1, Conditions::default());
    let knows_name = Arc::new(AtomicBool::new(false));
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let server = server.session_driver({
        let knows_name = knows_name.clone();
        move || FirstLook(Some(knows_name.clone()))
    });
    let client = Endpoint::builder(endpoint_config(1));
    let pair = Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    };
    pair.connect(client_config()).await;
    assert!(knows_name.load(Ordering::Relaxed));
}

/// The limits of the client are not known yet when its connection is new.
#[tokio::test(start_paused = true)]
async fn a_server_can_open_a_stream_at_once() {
    let pair = Pair::new();
    let connecting = pair.client.connect(client_config(), SERVER, "localhost");
    let incoming = pair.server.accept().await.unwrap();
    let (server, _) = incoming.accept().unwrap().into_early();
    let mut send = server.open_uni().await.unwrap();
    assert!(!server.is_connected());
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    let client = connecting.unwrap().await.unwrap();
    let mut recv = client.accept_uni().await.unwrap();
    assert_eq!(read_all(&mut recv).await, b"hello");
}
