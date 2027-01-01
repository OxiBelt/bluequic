//! HTTP/3 that starts before the version of QUIC is settled.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::time::Duration;

use bluequic_tokio::bluequic::{ClientConfig, ServerConfig, ServerVersions, VarInt, Version};
use bluequic_tokio::http3::bluequic_http3::{Config, Request, Response, Settings};
use bluequic_tokio::http3::{Client, ConnectionError, ReceiveError, Server};
use network::Conditions;
use peers::*;
use tokio::time::timeout;

const V1: Version = Version::V1;
const V2: Version = Version::V2;

/// A server with only this version.
fn only(version: Version) -> ServerConfig {
    let mut config = server_config();
    config.versions = ServerVersions::new(&[version]);
    config
}

/// A client that starts in version 1 and has version 2 too.
fn from_v1(mut config: ClientConfig) -> ClientConfig {
    config.versions = vec![V1, V2];
    config.first_version = V1;
    config
}

/// Has the client send a request and receive a response.
async fn exchange(client: &Client, server: &Server) {
    let requesting = async {
        let request = Request::new("GET", "https", "localhost", "/");
        let (mut sender, mut receiver) = client.send_request(&request).await.unwrap();
        sender.finish().await.unwrap();
        assert_eq!(receiver.recv_response().await.unwrap().status, 204);
    };
    let serving = async {
        let (_, mut sender, _) = server.accept().await.unwrap().receive().await.unwrap();
        sender.send_response(&Response::new(204)).await.unwrap();
        sender.finish().await.unwrap();
    };
    let both = async { tokio::join!(requesting, serving) };
    timeout(Duration::from_secs(10), both).await.unwrap();
}

/// The streams that HTTP/3 needs open once the second attempt succeeds.
#[tokio::test(start_paused = true)]
async fn a_client_outlives_the_change_of_the_version() {
    for version in [V1, V2] {
        let pair = Pair::with(1, Conditions::default(), only(version));
        let config = from_v1(client_config());
        let connecting = pair.client.connect(config, SERVER, "localhost");
        let (quic, completed) = connecting.unwrap().into_early();
        let client = Client::new(quic, Config::default()).unwrap();
        let (server, completed) = tokio::join!(pair.accept(), completed);
        completed.unwrap();
        assert_eq!(client.connection().version(), version);
        let server = Server::new(server, Config::default()).unwrap();
        exchange(&client, &server).await;
        assert!(client.connection().close_reason().is_none());
    }
}

/// Early data is lost with the first attempt, like data that a server refuses.
#[tokio::test(start_paused = true)]
async fn early_requests_fail_if_the_version_changes() {
    let (pair, config) = resumable(zero_rtt_server()).await;
    drop(pair);
    let pair = Pair::with(1, Conditions::default(), only(V2));
    let connecting = pair.client.connect(from_v1(config), SERVER, "localhost");
    let (quic, completed) = connecting.unwrap().into_early();
    let mut settings = Settings::default();
    settings.max_field_section_size = Some(VarInt::from_u32(1 << 16));
    let mut config = Config::default();
    config.remembered_settings = Some(settings);
    let client = Client::new(quic.clone(), config).unwrap();
    let request = Request::new("GET", "https", "localhost", "/early");
    let (_sender, mut receiver) = client.send_request(&request).await.unwrap();
    assert!(!quic.is_connected());
    let (server, completed) = tokio::join!(pair.accept(), completed);
    completed.unwrap();
    assert_eq!(quic.version(), V2);
    let rejected = ConnectionError::ZeroRttRejected;
    let error = receiver.recv_response().await.unwrap_err();
    assert_eq!(error, ReceiveError::ConnectionLost(rejected));

    let server = Server::new(server, Config::default()).unwrap();
    let client = Client::new(quic, Config::default()).unwrap();
    exchange(&client, &server).await;
}
