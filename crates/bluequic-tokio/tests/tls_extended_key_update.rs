//! Extended Key Update with the key exchange of browntls.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;
mod network;
mod peers;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bluequic_core::testing::TestCrypto;
use bluequic_tokio::bluequic::crypto::CryptoError;
use bluequic_tokio::bluequic::{ClientConfig, ServerConfig, TransportConfig};
use bluequic_tokio::tls::bluequic_tls;
use bluequic_tokio::{Connection, Endpoint};
use browntls::HandshakeKind;
use network::Conditions;
use peers::*;
use tokio::time::{sleep, timeout};

/// Far more than any test needs, so that a lost wakeup fails the test.
const LIMIT: Duration = Duration::from_secs(60);

/// Configurations whose tickets would allow 0-RTT, if Extended Key Update did
/// not rule that out.
fn configs(client_offers: bool, server_offers: bool) -> (ClientConfig, ServerConfig) {
    let (client, server) = common::configs(0);
    let mut client = browntls::ClientConfig::clone(client.tls());
    client.extended_key_update = client_offers;
    let client = bluequic_tls::ClientConfig::new(Arc::new(client)).unwrap();
    let mut server = browntls::ServerConfig::clone(server.tls());
    server.extended_key_update = server_offers;
    let server = bluequic_tls::ServerConfig::new(Arc::new(server)).unwrap();
    (
        ClientConfig::new(Arc::new(client)),
        ServerConfig::new(Arc::new(server), Arc::new(TestCrypto::new(3))),
    )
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

/// Changes the keys `count` times. Each side asks in turn, or both at once, so
/// that requests cross.
async fn exchange_keys(client: &Connection, server: &Connection, count: u64, cross: bool) {
    let mut exported = vec![export(client, 0).unwrap()];
    assert_eq!(export(server, 0), Ok(exported[0]));
    for generation in 1..=count {
        let is_clients_turn = generation % 2 == 1;
        // Nobody may ask until the peer acknowledged the keys before.
        loop {
            let asked = (cross || is_clients_turn) && client.update_keys();
            if ((cross || !is_clients_turn) && server.update_keys()) || asked {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        for connection in [client, server] {
            let updated = timeout(LIMIT, connection.keys_updated(generation - 1)).await;
            assert_eq!(updated.unwrap(), Ok(generation));
        }
        let key = export(client, generation).unwrap();
        assert_eq!(export(server, generation), Ok(key));
        assert!(!exported.contains(&key));
        exported.push(key);
        for connection in [client, server] {
            connection.discard_exporter(generation - 1);
            let discarded = export(connection, generation - 1);
            assert_eq!(discarded, Err(CryptoError::NotReady));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn keys_change_on_a_bad_network() {
    for seed in 1..=4 {
        let conditions = Conditions {
            loss: 50,
            duplicate: 30,
            jitter: Duration::from_millis(15),
            ..Conditions::default()
        };
        let (client, server) = configs(true, true);
        let pair = Pair::with(seed, conditions, server);
        let (client, server) = pair.connect(client).await;
        tokio::spawn(echo(server.clone()));
        let load = async {
            for _ in 0..10 {
                round_trip(&client, 50_000).await;
            }
        };
        tokio::join!(load, exchange_keys(&client, &server, 4, true));
        round_trip(&client, 10_000).await;
        assert!(pair.network.counts().1 > 0);
    }
}

/// With a task for each connection on threads of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_change_on_real_sockets() {
    const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (client_config, mut server_config) = configs(true, true);
    let mut transport = TransportConfig::default();
    // The second request of the client would wait for a second otherwise.
    transport.extended_key_update_spacing = Duration::ZERO;
    server_config.transport = Arc::new(transport);
    let server = Endpoint::builder(endpoint_config(2)).server(server_config);
    let server = server.bind(LOCALHOST).unwrap();
    let client = Endpoint::builder(endpoint_config(1));
    let client = client.bind(LOCALHOST).unwrap();
    let connecting = client.connect(client_config, server.local_addr().unwrap(), "localhost");
    let accepting = async { server.accept().await.unwrap().accept().unwrap().await };
    let (client, server) = tokio::join!(connecting.unwrap(), accepting);
    let (client, server) = (client.unwrap(), server.unwrap());
    tokio::spawn(echo(server.clone()));
    let load = tokio::spawn({
        let client = client.clone();
        async move {
            for _ in 0..20 {
                round_trip(&client, 100_000).await;
            }
        }
    });
    let exchanges = timeout(LIMIT, exchange_keys(&client, &server, 3, false));
    exchanges.await.unwrap();
    timeout(LIMIT, load).await.unwrap().unwrap();
}

/// The connection works, and the key update of RFC 9001 remains.
#[tokio::test(start_paused = true)]
async fn one_side_alone_gets_no_generations() {
    for (client_offers, server_offers) in [(true, false), (false, true)] {
        let (client, server) = configs(client_offers, server_offers);
        let pair = Pair::with(1, Conditions::default(), server);
        let (client, server) = pair.connect(client).await;
        tokio::spawn(echo(server.clone()));
        round_trip(&client, 10_000).await;
        sleep(Duration::from_secs(1)).await;
        assert!(client.update_keys());
        round_trip(&client, 10_000).await;
        for connection in [&client, &server] {
            assert_eq!(connection.key_generation(), None);
            assert_eq!(export(connection, 0), Err(CryptoError::NotReady));
        }
    }
}

/// draft-ietf-tls-extended-key-update-14 §8.
#[tokio::test(start_paused = true)]
async fn a_side_that_offers_it_resumes_nothing() {
    for offers in [(false, false), (true, true), (true, false), (false, true)] {
        let (client_offers, server_offers) = offers;
        let (client, server) = configs(client_offers, server_offers);
        let pair = Pair::with(1, Conditions::default(), server);
        for is_second in [false, true] {
            let (client, server) = pair.connect(client.clone()).await;
            tokio::spawn(echo(server));
            // Time for tickets to arrive.
            round_trip(&client, 10_000).await;
            let kind = client.with_tls(|session| session.tls()?.handshake_kind());
            let resumes = kind == Some(Some(HandshakeKind::Resumed));
            assert_eq!(resumes, is_second && offers == (false, false));
        }
    }
}
