//! The ACK Frequency and Receive Timestamps extensions between two endpoints.

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;
mod peers;

use std::sync::Arc;
use std::time::Duration;

use bluequic_tokio::Connection;
use bluequic_tokio::bluequic::{
    AckFrequencyConfig, ClientConfig, ReceiveTimestamp, ReceiveTimestampsConfig, ServerConfig,
    Side, TransportConfig, TransportParameters, VarInt,
};
use network::Conditions;
use peers::*;
use tokio::time::{sleep, timeout};

fn client_with(change: impl FnOnce(&mut TransportConfig)) -> ClientConfig {
    let mut config = client_config();
    change(Arc::make_mut(&mut config.transport));
    config
}

fn server_with(change: impl FnOnce(&mut TransportConfig)) -> ServerConfig {
    let mut config = server_config();
    change(Arc::make_mut(&mut config.transport));
    config
}

fn asks_for_timestamps(config: &mut TransportConfig) {
    config.receive_timestamps = Some(ReceiveTimestampsConfig::default());
}

/// Sends `count` packets on streams of their own, some time apart, and returns
/// what the peer tells about them and others.
async fn timestamps_of(connection: &Connection, count: usize) -> Vec<ReceiveTimestamp> {
    let mut timestamps = Vec::new();
    for _ in 0..count {
        let mut stream = connection.open_uni().await.unwrap();
        send_all(&mut stream, b"ping").await;
        let told = timeout(Duration::from_secs(1), connection.receive_timestamps());
        timestamps.extend(told.await.unwrap().unwrap());
        sleep(Duration::from_millis(7)).await;
    }
    timestamps
}

/// How long packets were on their way, plus something that is the same for all.
fn transit_times(timestamps: &[ReceiveTimestamp]) -> Vec<i128> {
    let micros = |time: Duration| time.as_micros() as i128;
    let transit = |t: &ReceiveTimestamp| micros(t.received) - micros(t.sent.since_origin());
    timestamps.iter().map(transit).collect()
}

fn spread(times: &[i128]) -> Duration {
    let spread = times.iter().max().unwrap() - times.iter().min().unwrap();
    Duration::from_micros(spread as u64)
}

#[tokio::test(start_paused = true)]
async fn timestamps_tell_when_packets_arrived_and_not_when_they_were_read() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_with(asks_for_timestamps)).await;
    let mut timestamps = timestamps_of(&client, 5).await;
    // From now on, datagrams wait in the socket.
    let held = Duration::from_millis(40);
    pair.network.set(|network| network.held = held);
    timestamps.extend(timestamps_of(&client, 5).await);
    assert!(
        client.rtt() > Duration::from_millis(25),
        "{:?}",
        client.rtt()
    );
    assert!(timestamps.len() >= 10);
    let times = transit_times(&timestamps);
    assert!(spread(&times) < Duration::from_millis(2), "{times:?}");
}

#[tokio::test(start_paused = true)]
async fn timestamps_show_the_delay_of_the_network() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_with(asks_for_timestamps)).await;
    let mut timestamps = timestamps_of(&client, 3).await;
    let more = Duration::from_millis(30);
    pair.network.set(|network| network.delay += more);
    timestamps.extend(timestamps_of(&client, 3).await);
    let spread = spread(&transit_times(&timestamps));
    assert!(
        spread.abs_diff(more) < Duration::from_millis(2),
        "{spread:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn timestamps_wake_a_task_that_waits() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_with(asks_for_timestamps)).await;
    // Nothing is left of the handshake.
    sleep(Duration::from_secs(1)).await;
    let _ = timeout(Duration::ZERO, client.receive_timestamps()).await;
    let waiting = tokio::spawn({
        let client = client.clone();
        async move { client.receive_timestamps().await }
    });
    sleep(Duration::from_millis(50)).await;
    assert!(!waiting.is_finished());
    let mut stream = client.open_uni().await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    // There and back, and the delay of the acknowledgment.
    let told = timeout(Duration::from_millis(50), waiting).await;
    assert!(!told.unwrap().unwrap().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn waiting_for_timestamps_ends_with_the_connection() {
    let server = server_with(|config| config.report_receive_timestamps = false);
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, server) = pair.connect(client_with(asks_for_timestamps)).await;
    let mut stream = client.open_uni().await.unwrap();
    send_all(&mut stream, b"ping").await;
    let waiting = client.receive_timestamps();
    let close = async {
        sleep(Duration::from_secs(1)).await;
        server.close(VarInt::from_u32(7), b"");
    };
    let (told, ()) = tokio::join!(waiting, close);
    assert_eq!(told.unwrap_err(), client.close_reason().unwrap());
}

/// How many datagrams the server sends while it receives 400 packets that come
/// one by one.
async fn answers(pair: &Pair, client: &Connection) -> usize {
    let before = pair.network.sent_by(SERVER);
    let mut stream = client.open_uni().await.unwrap();
    for _ in 0..400 {
        stream.write_all(b"data").await.unwrap();
        sleep(Duration::from_millis(1)).await;
    }
    pair.network.sent_by(SERVER) - before
}

/// The shortest delay of acknowledgments that `connection` is offered, in
/// microseconds.
fn offered_delay(connection: &Connection) -> Option<u64> {
    let peer = match connection.side() {
        Side::Client => Side::Server,
        Side::Server => Side::Client,
    };
    connection.with_session(|session| {
        let encoded = session.peer_transport_parameters().unwrap();
        TransportParameters::decode(peer, encoded)
            .unwrap()
            .min_ack_delay
    })
}

#[tokio::test(start_paused = true)]
async fn no_side_offers_a_delay_that_timers_cannot_do() {
    let too_short = |config: &mut TransportConfig| config.min_ack_delay = Some(Duration::ZERO);
    let pair = Pair::with(1, Conditions::default(), server_with(too_short));
    let (client, server) = pair.connect(client_with(too_short)).await;
    assert_eq!(offered_delay(&client), Some(1_000));
    assert_eq!(offered_delay(&server), Some(1_000));
}

fn at_most_every(packets: u32) -> AckFrequencyConfig {
    let mut frequency = AckFrequencyConfig::default();
    frequency.ack_eliciting_threshold = packets - 1;
    frequency
}

#[tokio::test(start_paused = true)]
async fn a_peer_acknowledges_less_often_if_asked() {
    let asking = || client_with(|config| config.ack_frequency = Some(at_most_every(10)));
    let pair = Pair::new();
    let (client, _server) = pair.connect(asking()).await;
    let asked = answers(&pair, &client).await;
    // The congestion window is small, so the connection asks for some more.
    assert!((35..=80).contains(&asked), "{asked}");

    // Not if it does not offer that.
    let server = server_with(|config| config.min_ack_delay = None);
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, _server) = pair.connect(asking()).await;
    let refused = answers(&pair, &client).await;
    assert!((190..=220).contains(&refused), "{refused}");
}

#[tokio::test(start_paused = true)]
async fn the_frequency_of_acknowledgments_can_change_later() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_config()).await;
    let usual = answers(&pair, &client).await;
    assert!((190..=220).contains(&usual), "{usual}");
    client.set_ack_frequency(Some(at_most_every(10)));
    let asked = answers(&pair, &client).await;
    assert!((35..=80).contains(&asked), "{asked}");
    client.set_ack_frequency(None);
    let usual = answers(&pair, &client).await;
    assert!((190..=220).contains(&usual), "{usual}");
}

#[tokio::test(start_paused = true)]
async fn an_acknowledgment_comes_at_once_if_requested() {
    let pair = Pair::new();
    let (client, _server) = pair.connect(client_config()).await;
    sleep(Duration::from_secs(1)).await;
    let before = pair.network.sent_by(SERVER);
    assert!(client.request_immediate_ack());
    // There and back takes 20 ms, and a delayed one would take 25 ms more.
    sleep(Duration::from_millis(15)).await;
    assert_eq!(pair.network.sent_by(SERVER), before + 1);

    let server = server_with(|config| config.min_ack_delay = None);
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, _server) = pair.connect(client_config()).await;
    sleep(Duration::from_secs(1)).await;
    assert!(!client.request_immediate_ack());
}
