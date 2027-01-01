//! Connections with several paths (RFC 10069) whose packets TLS protects.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;
mod network;
mod peers;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bluequic_core::quic_lb::{Config, ConfigId, Decoder, Generator, ServerId};
use bluequic_tokio::bluequic::{
    ClientConfig, EndpointConfig, ServerConfig, TransportConfig, TransportErrorCode,
};
use bluequic_tokio::tls::bluequic_tls::{LoadBalancerKey, Random, ResetKey, TokenKey};
use bluequic_tokio::{Connection, Endpoint, EndpointBuilder};
use browntls::crypto::native;
use network::{Conditions, Network};
use peers::{CLIENT, SERVER, echo, exchange};

const fn addr(host: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
}

/// Where the client is on another network.
const SECOND: SocketAddr = addr(3, 50_001);

const ABANDONED: TransportErrorCode = TransportErrorCode::APPLICATION_ABANDON_PATH;

fn configs() -> (ClientConfig, ServerConfig) {
    let (client, server) = common::configs(0);
    let token_key = TokenKey::new(&native::default_provider(), &[3; 32]).unwrap();
    let mut client = ClientConfig::new(Arc::new(client));
    let mut server = ServerConfig::new(Arc::new(server), Arc::new(token_key));
    let mut transport = TransportConfig::default();
    transport.max_paths = NonZeroU32::new(2);
    client.transport = Arc::new(transport);
    server.transport = client.transport.clone();
    (client, server)
}

fn endpoint(seed: u8) -> EndpointBuilder {
    let provider = native::default_provider();
    let reset_key = ResetKey::new(&provider, &[seed; 32]).unwrap();
    let random = Arc::new(Random::new(&provider));
    Endpoint::builder(EndpointConfig::new(random, Arc::new(reset_key)))
}

/// Connects to `remote`, behind which `server` is. That one echoes.
async fn connect(
    client: &Endpoint,
    config: ClientConfig,
    remote: SocketAddr,
    server: &Endpoint,
) -> (Connection, Connection) {
    let connecting = client.connect(config, remote, "localhost").unwrap();
    let accepting = async {
        let incoming = server.accept().await.unwrap();
        incoming.accept().unwrap().await.unwrap()
    };
    let (client, server) = tokio::join!(connecting, accepting);
    tokio::spawn(echo(server.clone()));
    (client.unwrap(), server)
}

fn remotes(connection: &Connection) -> Vec<SocketAddr> {
    let paths = connection.paths().into_iter();
    let open = paths.filter(|path| !path.is_closing);
    open.map(|path| path.remote).collect()
}

/// The paths number their packets each for itself under the same keys.
#[tokio::test(start_paused = true)]
async fn all_paths_work_across_key_updates() {
    let conditions = Conditions {
        loss: 20,
        ..Conditions::default()
    };
    let network = Network::new(1, conditions);
    let (client_config, server_config) = configs();
    let server = endpoint(1).server(server_config);
    let server = server.start(network.socket(SERVER)).unwrap();
    let client = endpoint(2).start(network.socket(CLIENT)).unwrap();
    let (connection, accepted) = connect(&client, client_config, SERVER, &server).await;
    let added = client.add_socket(network.socket(SECOND)).unwrap();
    let path = connection.open_path(&added, SERVER).await.unwrap();
    assert!(connection.is_multipath() && accepted.is_multipath());

    for updating in [&connection, &accepted, &connection] {
        for addr in [CLIENT, SECOND] {
            network.take_sent(addr);
        }
        exchange(&connection, 2_000_000).await;
        for addr in [CLIENT, SECOND] {
            let sent = network.take_sent(addr);
            assert!(sent > 100_000, "{addr}: {sent}");
        }
        assert!(updating.update_keys());
        exchange(&connection, 100_000).await;
    }
    assert_eq!(remotes(&accepted), [CLIENT, SECOND]);

    path.close(ABANDONED).unwrap();
    exchange(&connection, 1_000_000).await;
    assert_eq!(remotes(&accepted), [CLIENT]);
}

/// Real sockets.
#[tokio::test]
async fn two_paths_on_loopback() {
    const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (client_config, server_config) = configs();
    let server = endpoint(1).server(server_config).bind(LOCALHOST).unwrap();
    let client = endpoint(2).bind(LOCALHOST).unwrap();
    let remote = server.local_addr().unwrap();
    let (connection, accepted) = connect(&client, client_config, remote, &server).await;
    let added = client.bind_another(LOCALHOST).unwrap();
    let path = connection.open_path(&added, remote).await.unwrap();
    exchange(&connection, 5_000_000).await;
    let expected = [client.local_addr().unwrap(), added.local_addr().unwrap()];
    assert_eq!(remotes(&accepted), expected);
    path.close(ABANDONED).unwrap();
    exchange(&connection, 1_000_000).await;
}

/// Both paths reach the server that has the connection, through a load balancer
/// that keeps no state and decrypts the connection IDs.
#[tokio::test(start_paused = true)]
async fn a_load_balancer_sends_all_paths_to_one_server() {
    const BACKENDS: [SocketAddr; 2] = [addr(101, 443), addr(102, 443)];
    let lb_config = || {
        let key = Arc::new(LoadBalancerKey::new(&[7; 16]).unwrap());
        Config::new(ConfigId::new(1).unwrap(), 2, 6, Some(key)).unwrap()
    };
    let network = Network::new(1, Conditions::default());
    let mut decoder = Decoder::new();
    decoder.insert(lb_config());
    let routed = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    network.balance(SERVER, {
        let routed = routed.clone();
        move |from, data| {
            let is_long = data[0] & 0x80 != 0;
            let id = if is_long {
                &data[6..6 + usize::from(data[5])]
            } else {
                &data[1..]
            };
            let server = decoder.server_id(id).ok();
            match server.as_ref().map(ServerId::as_slice) {
                Some([0, server @ 0..2]) => {
                    routed[usize::from(from == SECOND)].fetch_add(1, Ordering::Relaxed);
                    BACKENDS[usize::from(*server)]
                }
                // The first packets, and what nobody can route.
                _ => BACKENDS[usize::from(from == SECOND)],
            }
        }
    });
    let (client_config, server_config) = configs();
    let servers = [0, 1].map(|index: u8| {
        let id = ServerId::new(&[0, index]).unwrap();
        let random = Random::new(&native::default_provider());
        let generator = Generator::new(lb_config(), id, 9, &random).unwrap();
        let server = endpoint(10 + index).server(server_config.clone());
        let server = server.connection_ids(Box::new(generator));
        let socket = network.socket_as(BACKENDS[usize::from(index)], SERVER);
        server.start(socket).unwrap()
    });
    let client = endpoint(2).start(network.socket(CLIENT)).unwrap();
    let (connection, accepted) = connect(&client, client_config, SERVER, &servers[0]).await;
    let added = client.add_socket(network.socket(SECOND)).unwrap();
    connection.open_path(&added, SERVER).await.unwrap();
    exchange(&connection, 1_000_000).await;
    assert_eq!(remotes(&accepted), [CLIENT, SECOND]);
    for routed in routed.iter() {
        assert!(routed.load(Ordering::Relaxed) > 50);
    }
    assert_eq!(servers[1].connections(), 0);
}
