//! Extended Key Update between two endpoints on a simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::sync::Arc;
use std::time::Duration;

use bluequic_core::testing::TestCrypto;
use bluequic_tokio::bluequic::crypto::{
    ClientCrypto, CryptoError, DirectionalKeys, EncryptionLevel, InitialCrypto, KeyChange, Keys,
    Session, TAG_LEN,
};
use bluequic_tokio::bluequic::{
    ClientConfig, ConnectionError as Lost, ConnectionId, ServerConfig, Side, TransportConfig,
    TransportError, TransportErrorCode, VarInt, Version,
};
use bluequic_tokio::{Connection, ConnectionError};
use network::Conditions;
use peers::*;
use tokio::time::{sleep, timeout};

/// Far more than any test needs, so that a lost wakeup fails the test.
const LIMIT: Duration = Duration::from_secs(300);

/// Configurations that negotiate Extended Key Update, if the server does too.
/// Only the client asks for new keys by itself, after `interval`.
fn configs(server_offers: bool, interval: Option<Duration>) -> (ClientConfig, ServerConfig) {
    let mut transport = TransportConfig::default();
    transport.extended_key_update_interval = interval;
    let client = TestCrypto::new(4).with_extended_key_update();
    let mut client = ClientConfig::new(Arc::new(client));
    client.transport = Arc::new(transport);
    let mut server = TestCrypto::new(3);
    if server_offers {
        server = server.with_extended_key_update();
    }
    let server = Arc::new(server);
    (client, ServerConfig::new(server.clone(), server))
}

async fn connect(conditions: Conditions, seed: u64) -> (Pair, Connection, Connection) {
    let (client, server) = configs(true, None);
    let pair = Pair::with(seed, conditions, server);
    let (client, server) = pair.connect(client).await;
    // Until the handshake is confirmed, nobody may ask.
    sleep(Duration::from_secs(1)).await;
    (pair, client, server)
}

fn export(connection: &Connection, generation: u64) -> Result<[u8; 32], CryptoError> {
    let mut key = [0; 32];
    connection.with_session(|session| {
        session.export_generation_keying_material(generation, &mut key, b"test", None)
    })?;
    Ok(key)
}

async fn round_trip(connection: &Connection, len: usize) {
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let data = pattern(len);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
}

#[tokio::test(start_paused = true)]
async fn either_side_can_start_an_exchange_and_both_learn_of_it() {
    let (_pair, client, server) = connect(Conditions::default(), 1).await;
    tokio::spawn(echo(server.clone()));
    let mut exported = vec![export(&client, 0).unwrap()];
    for (generation, initiator) in [(1, &client), (2, &server), (3, &client)] {
        assert!(initiator.update_keys());
        assert!(!initiator.update_keys(), "one exchange at a time");
        let after = generation - 1;
        let both = async { tokio::join!(client.keys_updated(after), server.keys_updated(after)) };
        let both = timeout(LIMIT, both).await;
        assert_eq!(both, Ok((Ok(generation), Ok(generation))));
        for connection in [&client, &server] {
            assert_eq!(connection.key_generation(), Some(generation));
        }
        let key = export(&client, generation).unwrap();
        assert_eq!(export(&server, generation), Ok(key));
        assert!(!exported.contains(&key));
        exported.push(key);
        round_trip(&client, 10_000).await;
        sleep(Duration::from_secs(2)).await;
    }
    assert_eq!(export(&client, 1), Err(CryptoError::NotReady));
}

/// A generation that came while nobody waited is not missed.
#[tokio::test(start_paused = true)]
async fn waiting_returns_at_once_for_a_generation_that_passed() {
    let (_pair, client, server) = connect(Conditions::default(), 1).await;
    assert!(client.update_keys());
    sleep(Duration::from_secs(2)).await;
    for connection in [&client, &server] {
        let waited = timeout(Duration::ZERO, connection.keys_updated(0)).await;
        assert_eq!(waited, Ok(Ok(1)));
        let waited = timeout(Duration::from_secs(5), connection.keys_updated(1)).await;
        assert!(waited.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn an_application_drops_the_secret_of_an_earlier_generation() {
    let (_pair, client, server) = connect(Conditions::default(), 1).await;
    assert!(client.update_keys());
    let updated = timeout(LIMIT, client.keys_updated(0)).await;
    assert_eq!(updated, Ok(Ok(1)));
    let current = export(&client, 1);
    for generation in [1, 2] {
        client.discard_exporter(generation);
    }
    assert!(export(&client, 0).is_ok(), "only what was asked for goes");
    client.discard_exporter(0);
    assert_eq!(export(&client, 0), Err(CryptoError::NotReady));
    assert!(current.is_ok() && export(&client, 1) == current);
    // The other side decides for itself.
    assert!(export(&server, 0).is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_connection_renews_its_keys_by_itself() {
    let (client, server) = configs(true, Some(Duration::from_secs(10)));
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, server) = pair.connect(client).await;
    let start = tokio::time::Instant::now();
    // The application is silent, so only the timer can start an exchange.
    for after in 0..3 {
        let updated = timeout(LIMIT, server.keys_updated(after)).await;
        assert_eq!(updated, Ok(Ok(after + 1)));
    }
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(30), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(35), "{elapsed:?}");
    assert_eq!(client.key_generation(), Some(3));
}

#[tokio::test(start_paused = true)]
async fn exchanges_survive_a_bad_network_under_load() {
    for seed in 1..=8 {
        let conditions = Conditions {
            loss: 50,
            duplicate: 30,
            busy: 100,
            jitter: Duration::from_millis(15),
            ..Conditions::default()
        };
        let (pair, client, server) = connect(conditions, seed).await;
        tokio::spawn(echo(server.clone()));
        let load = async {
            for _ in 0..20 {
                round_trip(&client, 50_000).await;
            }
        };
        let mut crossed = 0;
        let exchanges = async {
            for generation in 1..=4 {
                while client.key_generation() < Some(generation) {
                    let asked = [client.update_keys(), server.update_keys()];
                    crossed += u32::from(asked == [true; 2]);
                    sleep(Duration::from_millis(50)).await;
                }
                assert!(server.keys_updated(generation - 1).await.unwrap() >= generation);
            }
        };
        let both = async { tokio::join!(load, exchanges) };
        let done = timeout(LIMIT, both).await;
        assert!(done.is_ok(), "seed {seed} takes too long");
        assert!(crossed > 0 && pair.network.counts().1 > 0);
        assert_eq!((client.close_reason(), server.close_reason()), (None, None));
    }
}

#[tokio::test(start_paused = true)]
async fn waiting_ends_with_the_connection() {
    let (_pair, client, server) = connect(Conditions::default(), 1).await;
    let close = async {
        sleep(Duration::from_secs(1)).await;
        client.close(VarInt::from_u32(7), b"bye");
    };
    let ends = async { tokio::join!(client.keys_updated(0), server.keys_updated(0), close) };
    let (own, peer, ()) = timeout(LIMIT, ends).await.unwrap();
    assert_eq!(own, Err(ConnectionError::Lost(Lost::ClosedLocally)));
    let expected = Lost::ClosedByApplication {
        code: VarInt::from_u32(7),
        reason: b"bye".to_vec(),
    };
    assert_eq!(peer, Err(ConnectionError::Lost(expected)));
    assert!(!client.update_keys());
}

/// If one side does not offer it, the key update of RFC 9001 remains, which is
/// none of this.
#[tokio::test(start_paused = true)]
async fn without_negotiation_there_are_no_generations() {
    let (client, server) = configs(false, Some(Duration::from_secs(1)));
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, server) = pair.connect(client).await;
    tokio::spawn(echo(server.clone()));
    sleep(Duration::from_secs(5)).await;
    assert!(client.update_keys());
    round_trip(&client, 10_000).await;
    for connection in [&client, &server] {
        assert_eq!(connection.key_generation(), None);
        let waited = timeout(Duration::from_secs(5), connection.keys_updated(0)).await;
        assert!(waited.is_err());
        assert_eq!(export(connection, 0), Err(CryptoError::NotReady));
    }
}

/// A client whose TLS fails as soon as an exchange starts.
struct FailingCrypto(TestCrypto);

impl InitialCrypto for FailingCrypto {
    fn supports_version(&self, version: Version) -> bool {
        self.0.supports_version(version)
    }

    fn initial_keys(
        &self,
        version: Version,
        id: &ConnectionId,
        side: Side,
    ) -> Result<Keys, CryptoError> {
        self.0.initial_keys(version, id, side)
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        id: &ConnectionId,
        retry: &[u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        self.0.retry_integrity_tag(version, id, retry)
    }
}

impl ClientCrypto for FailingCrypto {
    fn start_session(
        &self,
        version: Version,
        name: &str,
        params: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        let inner = ClientCrypto::start_session(&self.0, version, name, params)?;
        let is_asked = false;
        Ok(Box::new(FailingSession { inner, is_asked }))
    }
}

struct FailingSession {
    inner: Box<dyn Session>,
    is_asked: bool,
}

impl Session for FailingSession {
    fn read_handshake(
        &mut self,
        level: EncryptionLevel,
        data: &[u8],
    ) -> Result<(), TransportError> {
        self.inner.read_handshake(level, data)
    }

    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Result<Option<KeyChange>, TransportError> {
        if self.is_asked {
            let code = TransportErrorCode::INTERNAL_ERROR;
            return Err(TransportError::new(code, "no key exchange"));
        }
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

    fn start_extended_key_update(&mut self) -> Result<(), CryptoError> {
        self.is_asked = true;
        Ok(())
    }
}

/// The handles know of the failure when the call returns, not only once the
/// connection's task ran.
#[tokio::test(start_paused = true)]
async fn an_exchange_that_fails_at_once_ends_the_connection_at_once() {
    let (_, server) = configs(true, None);
    let pair = Pair::with(1, Conditions::default(), server);
    let crypto = FailingCrypto(TestCrypto::new(4).with_extended_key_update());
    let (client, _server) = pair.connect(ClientConfig::new(Arc::new(crypto))).await;
    sleep(Duration::from_secs(1)).await;
    assert!(!client.update_keys());
    let Some(ConnectionError::Lost(Lost::Transport(error))) = client.close_reason() else {
        panic!("{:?}", client.close_reason());
    };
    assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
}
