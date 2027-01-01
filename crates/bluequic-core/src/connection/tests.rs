//! Two endpoints on a simulated network, with the session of
//! [`testing`](crate::testing).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::collections::BTreeMap;
use alloc::vec;

use super::*;
use crate::config::ClientConfig;
use crate::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, Incoming};
use crate::testing::TestCrypto;

mod accepting;
#[cfg(feature = "ack-frequency")]
mod ack_frequency;
mod applicability;
mod bottleneck;
mod closing;
mod datagrams;
#[cfg(feature = "extended-key-update")]
mod extended;
#[cfg(all(
    feature = "ack-frequency",
    feature = "extended-key-update",
    feature = "receive-timestamps"
))]
mod extensions;
mod handshake;
mod hostile;
mod ids;
mod loss;
mod migration;
mod multipath;
mod network;
mod partial;
#[cfg(feature = "qlog")]
mod qlog;
mod quic_bit;
#[cfg(feature = "receive-timestamps")]
mod receive_timestamps;
mod versions;

use network::{Decision, Network, bidi, uni};

const CLIENT: &str = "192.0.2.1:50000";
const SERVER: &str = "198.51.100.1:443";

fn address(address: &str) -> SocketAddr {
    address.parse().unwrap()
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn crypto(seed: u64) -> Arc<TestCrypto> {
    Arc::new(TestCrypto::new(seed))
}

fn endpoint_config(seed: u64) -> EndpointConfig {
    EndpointConfig::new(crypto(seed), crypto(seed))
}

fn server_config() -> ServerConfig {
    ServerConfig::new(crypto(20), crypto(21))
}

fn client_config() -> ClientConfig {
    ClientConfig::new(crypto(30))
}

fn transport(change: impl FnOnce(&mut TransportConfig)) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    change(&mut config);
    Arc::new(config)
}

/// Bytes that show if they come at the wrong place.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect()
}
