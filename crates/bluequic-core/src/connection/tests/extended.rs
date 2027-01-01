//! Extended Key Update between connections.

use super::*;
use crate::testing::TestSession;

pub(super) fn server(seed: u64, change: impl FnOnce(&mut TransportConfig)) -> ServerConfig {
    let crypto = Arc::new(TestCrypto::new(seed).with_extended_key_update());
    let mut config = ServerConfig::new(crypto, super::crypto(21));
    config.transport = transport(change);
    config
}

pub(super) fn client(seed: u64, change: impl FnOnce(&mut TransportConfig)) -> ClientConfig {
    let mut config = ClientConfig::new(Arc::new(TestCrypto::new(seed).with_extended_key_update()));
    config.transport = transport(change);
    config
}

/// Requests of the peer need not wait.
pub(super) fn eager(config: &mut TransportConfig) {
    config.extended_key_update_spacing = Duration::ZERO;
}

fn connected() -> Network {
    Network::connected(server(20, eager), client(30, eager))
}

fn update(network: &mut Network, is_client: bool) -> bool {
    let now = network.now;
    let host = if is_client {
        &mut network.client
    } else {
        &mut network.server
    };
    host.conn().update_keys(now)
}

/// The generations that a side told the application of.
fn generations(events: &[Event]) -> Vec<u64> {
    let generation = |event: &Event| match event {
        Event::KeysUpdated { generation } => Some(*generation),
        _ => None,
    };
    events.iter().filter_map(generation).collect()
}

fn assert_generation(network: &mut Network, generation: u64) {
    let all: Vec<u64> = (1..=generation).collect();
    for host in [&mut network.client, &mut network.server] {
        assert_eq!(host.is_lost(), None);
        assert_eq!(host.conn().key_generation(), generation);
        assert_eq!(generations(&host.events), all);
    }
}

#[test]
fn either_side_can_ask_for_new_keys() {
    let mut network = connected();
    assert!(network.client.conn().uses_extended_key_update());
    for generation in 1..8 {
        assert!(update(&mut network, generation % 2 == 0));
        assert!(!update(&mut network, generation % 2 == 0), "one at a time");
        network.run(ms(300));
        assert_generation(&mut network, generation);
    }
}

#[test]
fn the_side_that_asks_changes_its_keys_first() {
    let mut network = connected();
    assert!(update(&mut network, true));
    network.run(ms(15));
    // The server answered, but nobody uses the new keys yet.
    assert_eq!(network.server.conn().key_generation(), 0);
    assert_eq!(network.client.conn().key_generation(), 0);
    network.run(ms(10));
    assert_eq!(network.client.conn().key_generation(), 1);
    assert_eq!(generations(&network.client.events), [1]);
    assert_eq!(network.server.conn().key_generation(), 0);
    assert_eq!(generations(&network.server.events), []);
    network.run(ms(10));
    assert_generation(&mut network, 1);
}

#[test]
fn requests_that_cross_make_one_exchange() {
    let mut winners = [0; 2];
    for seed in 0..8 {
        let mut network = Network::connected(server(seed, eager), client(seed + 40, eager));
        assert!(update(&mut network, true));
        assert!(update(&mut network, false));
        network.run(ms(25));
        // Whoever has the new keys first had its request answered.
        let first = usize::from(network.server.conn().key_generation() == 1);
        winners[first] += 1;
        network.run(ms(300));
        assert_generation(&mut network, 1);
        assert!(update(&mut network, true));
        network.run(ms(300));
        assert_generation(&mut network, 2);
    }
    assert!(winners.iter().all(|count| *count > 0), "{winners:?}");
}

#[test]
fn without_negotiation_keys_change_as_before() {
    let mut network = Network::connected(server(20, eager), client_config());
    assert!(!network.client.conn().uses_extended_key_update());
    assert!(!network.server.conn().uses_extended_key_update());
    assert!(update(&mut network, false));
    network.server.conn().ping();
    network.run(ms(100));
    assert_eq!(network.client.conn().key_generation(), 1);
    assert_eq!(generations(&network.client.events), []);
    assert_eq!(network.client.is_lost(), None);
}

#[test]
fn keys_change_on_a_lossy_network() {
    let mut network = connected();
    let to_server = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(to_server, pattern(2_000_000));
    let to_client = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(to_client, pattern(2_000_000));
    let (mut count, mut started) = (0_u32, 0);
    for round in 0..300 {
        started += u32::from(update(&mut network, round % 3 == 0));
        network.run_with(ms(50), &mut |packet| {
            count = count.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let random = count >> 16;
            packet.arrives += ms(u64::from(random % 7));
            random % 10 != 0
        });
    }
    network.run(ms(5_000));
    assert!(started > 20, "{started}");
    let generation = network.client.conn().key_generation();
    assert_generation(&mut network, generation);
    assert!(generation > 20, "{generation}");
    assert!(network.server.received[&to_server] == (pattern(2_000_000), true));
    assert!(network.client.received[&to_client] == (pattern(2_000_000), true));
}

/// RFC 10069 §2.4: all paths share the keys, but not the packet numbers.
#[test]
fn keys_change_for_all_paths() {
    let several = |config: &mut TransportConfig| {
        eager(config);
        config.max_paths = core::num::NonZeroU32::new(4);
    };
    let mut network = Network::connected(server(20, several), client(30, several));
    let second = address("203.0.113.7:40000");
    network.client_sockets = vec![second];
    let (now, local) = (
        network.now,
        LocalAddress {
            socket: SocketId(1),
            ip: None,
        },
    );
    let path = network.client.conn().open_path(now, local, address(SERVER));
    assert!(path.is_ok());
    network.run(ms(200));

    let to_server = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(to_server, pattern(2_000_000));
    let to_client = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(to_client, pattern(2_000_000));
    let (mut count, mut started) = (0_u32, 0);
    let mut used = [0_u32; 2];
    for round in 0..200 {
        started += u32::from(update(&mut network, round % 3 == 0));
        network.run_with(ms(50), &mut |packet| {
            count = count.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let random = count >> 16;
            let is_second = packet.from == second || packet.to == second;
            used[usize::from(is_second)] += 1;
            // The second path is four times as slow, and both lose packets.
            packet.arrives += ms(if is_second { 30 } else { 0 });
            random % 20 != 0
        });
    }
    network.run(ms(5_000));
    assert!(started > 20, "{started}");
    assert!(used.iter().all(|count| *count > 500), "{used:?}");
    let generation = network.client.conn().key_generation();
    assert_generation(&mut network, generation);
    assert!(generation > 20, "{generation}");
    assert!(network.server.received[&to_server] == (pattern(2_000_000), true));
    assert!(network.client.received[&to_client] == (pattern(2_000_000), true));
    for host in [&mut network.client, &mut network.server] {
        assert_eq!(host.conn().paths().count(), 2);
    }
}

#[test]
fn keys_are_replaced_at_the_interval() {
    let interval = |config: &mut TransportConfig| {
        eager(config);
        config.extended_key_update_interval = Some(Duration::from_secs(60));
        config.max_idle_timeout = None;
    };
    let patient = |config: &mut TransportConfig| config.max_idle_timeout = None;
    let mut network = Network::connected(server(20, patient), client(30, interval));
    let sent = network.sent;
    network.run(Duration::from_secs(59));
    assert_generation(&mut network, 0);
    assert_eq!(network.sent, sent);
    network.run(Duration::from_secs(1));
    assert_generation(&mut network, 1);
    // Each interval begins when the last exchange is complete.
    network.run(Duration::from_secs(60 * 9 + 5));
    assert_generation(&mut network, 10);
}

/// An interval shorter than an exchange takes makes one after the other.
#[test]
fn a_short_interval_waits_for_the_last_exchange() {
    let interval = |config: &mut TransportConfig| {
        eager(config);
        config.extended_key_update_interval = Some(Duration::ZERO);
    };
    let mut network = Network::connected(server(20, interval), client(30, interval));
    network.run(Duration::from_secs(10));
    let generation = network.client.conn().key_generation();
    assert!((20..200).contains(&generation), "{generation}");
    assert_eq!(network.client.is_lost(), None);
    assert_eq!(network.server.is_lost(), None);
}

fn test_session(connection: &mut Connection) -> &mut TestSession {
    let session: &mut dyn core::any::Any = connection.session_mut();
    session.downcast_mut().unwrap()
}

/// The simulation fails if a timer stays due.
#[test]
fn an_exchange_that_tls_refuses_is_tried_again() {
    let interval = |config: &mut TransportConfig| {
        config.extended_key_update_interval = Some(Duration::ZERO);
    };
    let mut network = Network::new(server(20, eager));
    network.connect(client(30, interval));
    network.run(ms(35));
    test_session(network.client.conn()).hold();
    network.run(ms(2_000));
    assert!(network.client.conn().is_confirmed);
    assert_generation(&mut network, 0);
    test_session(network.client.conn()).release();
    network.run(ms(300));
    assert!(network.client.conn().key_generation() > 0);
}

/// The side that answers has the next exporter secret before it uses the keys.
#[test]
fn the_exporter_secret_in_use_is_not_dropped() {
    let mut network = connected();
    let can_export = |network: &mut Network, generation| {
        let session = network.server.conn().session();
        let result = session.export_generation_keying_material(generation, &mut [0; 8], b"", None);
        result.is_ok()
    };
    assert!(update(&mut network, true));
    network.run(ms(15));
    assert_eq!(network.server.conn().key_generation(), 0);
    assert!(can_export(&mut network, 1));
    network.server.conn().discard_exporter(0);
    assert!(can_export(&mut network, 0));
    network.run(ms(100));
    assert_generation(&mut network, 1);
    network.server.conn().discard_exporter(1);
    assert!(can_export(&mut network, 0) && can_export(&mut network, 1));
    network.server.conn().discard_exporter(0);
    assert!(!can_export(&mut network, 0) && can_export(&mut network, 1));
}

#[test]
fn a_closed_connection_starts_no_exchange() {
    let mut network = connected();
    let now = network.now;
    network.client.conn().close(now, VarInt::from_u32(0), b"");
    assert!(!update(&mut network, true));
}

/// A peer that asks again and again gets one answer, not one computation for
/// each request.
#[test]
fn a_flood_of_requests_costs_one_exchange() {
    let mut network = connected();
    let request = [&[6, 0, 17, 0][..], &[7; 16]].concat();
    let client = network.client.conn();
    let crypto = &mut client.spaces[Space::Data as usize].crypto_out;
    crypto.write(&request.repeat(40));
    let server = &mut network.server;
    let handle = *server.connections.keys().next().unwrap();
    let mut generation = 0;
    let end = network.now + ms(12);
    network.run_until(end, &mut |_| true, &mut |network| {
        if let Some(server) = network.server.connections.get(&handle) {
            let mut out = [0; 16];
            while server
                .session()
                .export_generation_keying_material(generation + 1, &mut out, b"", None)
                .is_ok()
            {
                generation += 1;
            }
        }
        false
    });
    assert_eq!(generation, 1);
    let Some(ConnectionError::Transport(error)) = network.server.is_lost() else {
        panic!("{:?}", network.server.events);
    };
    assert_eq!(error.code, TransportErrorCode::crypto(10));
}

#[test]
fn an_early_request_waits() {
    let mut network = Network::connected(server(20, |_| {}), client(30, eager));
    assert!(update(&mut network, true));
    network.run(ms(300));
    assert_generation(&mut network, 1);
    assert!(update(&mut network, true));
    network.run(ms(600));
    assert_generation(&mut network, 1);
    // Data goes on meanwhile.
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(5000));
    network.run(ms(50));
    assert_eq!(network.server.received[&id], (pattern(5000), true));
    network.run(ms(250));
    assert_generation(&mut network, 2);

    // One that waits does not delay an exchange that this side asks for.
    assert!(update(&mut network, true));
    network.run(ms(300));
    assert_generation(&mut network, 2);
    assert!(update(&mut network, false));
    network.run(ms(100));
    assert_generation(&mut network, 3);
}

#[test]
fn an_exchange_waits_for_confirmation() {
    let mut network = Network::new(server(20, eager));
    network.connect(client(30, eager));
    assert!(!update(&mut network, true));
    // The client is done, but the server has not said so yet.
    network.run(ms(25));
    assert!(!network.client.conn().is_handshaking());
    assert!(!network.client.conn().is_confirmed);
    assert!(!update(&mut network, true));
    network.run(ms(100));
    assert!(update(&mut network, true));
}

/// The server may ask before the client knows that the handshake is confirmed.
#[test]
fn a_client_answers_before_confirmation() {
    let mut network = Network::new(server(20, eager));
    network.connect(client(30, eager));
    let start = network.now;
    // What the server sends when it has the client's Finished is lost.
    network.run_with(ms(35), &mut |packet| {
        packet.from != address(SERVER) || packet.arrives != start + ms(40)
    });
    assert!(network.server.conn().is_confirmed);
    assert!(update(&mut network, false));
    network.run(ms(25));
    assert!(!network.client.conn().is_confirmed);
    assert_eq!(network.server.conn().key_generation(), 1);
    network.run(ms(300));
    assert!(network.client.conn().is_confirmed);
    assert_generation(&mut network, 1);
}

#[test]
fn keys_near_their_limit_are_exchanged() {
    let mut network = connected();
    network
        .client
        .conn()
        .protection
        .set_sealed((1 << 23) - (1 << 21));
    network.client.conn().ping();
    network.run(ms(100));
    assert_generation(&mut network, 1);
}

#[test]
fn a_peer_that_does_not_answer_uses_up_the_keys() {
    let mut network = connected();
    test_session(network.server.conn()).hold();
    network.client.conn().protection.set_sealed((1 << 23) - 70);
    for _ in 0..20 {
        if !network.client.connections.is_empty() && !network.client.conn().is_closed() {
            network.client.conn().ping();
        }
        network.run(ms(50));
    }
    let Some(ConnectionError::Transport(error)) = network.client.is_lost() else {
        panic!("{:?}", network.client.events);
    };
    assert_eq!(error.code, TransportErrorCode::AEAD_LIMIT_REACHED);
}

#[test]
fn a_message_out_of_turn_closes_the_connection() {
    let mut network = connected();
    let now = network.now;
    // A response to nothing.
    let bytes = [&[6, 0, 17, 1][..], &[0; 16]].concat();
    let client = network.client.conn();
    client.spaces[Space::Data as usize].crypto_out.write(&bytes);
    client.ping();
    assert!(client.poll_timeout().is_some_and(|at| at > now));
    network.run(ms(50));
    let Some(ConnectionError::Transport(error)) = network.server.is_lost() else {
        panic!("{:?}", network.server.events);
    };
    assert_eq!(error.code, TransportErrorCode::crypto(10));
}
