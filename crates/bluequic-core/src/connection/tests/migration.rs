//! Changing addresses.

use super::*;

const MOVED: &str = "192.0.2.1:50001";

fn moved_network() -> Network {
    let mut network = Network::connected(server_config(), client_config());
    network.client_address = address(MOVED);
    network
}

#[test]
fn a_rebound_client_is_followed_and_validated() {
    let mut network = moved_network();
    let old_id = network.server.conn().path.remote_id;
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(20_000));
    network.run(ms(200));
    assert_eq!(network.server.received[&id], (pattern(20_000), true));
    let server = network.server.conn();
    assert_eq!(server.remote_address(), address(MOVED));
    assert!(server.path.is_validated && server.path.challenge.is_none());
    // The client does not know of it, so the connection IDs stay.
    assert_eq!(server.path.remote_id, old_id);
    network.run(Duration::from_secs(5));
    assert!(network.server.conn().other.is_none());
}

#[test]
fn a_client_that_moves_takes_new_connection_ids() {
    let mut network = moved_network();
    let old = network.server.conn().path.remote_id;
    let now = network.now;
    assert!(network.client.conn().change_local_address(now, SocketId(0)));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(20_000));
    network.run(ms(200));
    let server = network.server.conn();
    assert_eq!(server.remote_address(), address(MOVED));
    assert!(server.path.is_validated);
    assert_ne!(server.path.remote_id, old);
    assert_eq!(network.client.conn().path.remote_id, 1);
    // The retired connection IDs are replaced, so it can move often.
    for port in 50_002..50_012 {
        network.client_address.set_port(port);
        let now = network.now;
        assert!(
            network.client.conn().change_local_address(now, SocketId(0)),
            "{port}"
        );
        network.run(Duration::from_secs(4));
        assert_eq!(network.server.conn().remote_address().port(), port);
        assert!(network.server.conn().path.is_validated);
    }
    assert_eq!(network.client.is_lost(), None);
}

/// RFC 9000 §9.3.2: someone copies a packet and sends it from elsewhere.
#[test]
fn a_spoofed_address_is_given_up() {
    let mut network = Network::connected(server_config(), client_config());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, b"x".to_vec());
    let sent = network.sent[1];
    let victim = address("203.0.113.9:99");
    network.run_with(ms(300), &mut |packet| {
        if packet.from == address(CLIENT) {
            packet.from = victim;
        }
        packet.to != victim
    });
    let server = network.server.conn();
    assert_eq!(server.remote_address(), victim);
    assert!(!server.path.is_validated);
    let to_victim = network.sent[1].1 - sent.1;
    assert!(to_victim < 6 * 1200, "{to_victim}");
    network.run(Duration::from_secs(5));
    let server = network.server.conn();
    assert_eq!(server.remote_address(), address(CLIENT));
    assert!(server.path.is_validated && server.other.is_none());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(5000));
    network.run(ms(300));
    assert_eq!(network.server.received[&id], (pattern(5000), true));
}

/// RFC 9002 §6.2.4: the client's probes include 1-RTT packets, or the server
/// would never learn the new address.
#[test]
fn a_client_can_be_rebound_before_the_handshake_is_confirmed() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let mut lose =
        |packet: &mut network::Packet| packet.from != address(SERVER) || packet.data[0] & 0x80 != 0;
    network.run_with(ms(100), &mut lose);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(5000));
    network.run_with(ms(50), &mut lose);
    assert!(!network.client.events.contains(&Event::HandshakeConfirmed));
    network.client_address = address(MOVED);
    network.run(Duration::from_secs(5));
    assert!(network.client.events.contains(&Event::HandshakeConfirmed));
    assert_eq!(network.server.conn().remote_address(), address(MOVED));
}

/// The client is out of reach while the wrong address does not answer.
#[test]
fn an_outage_does_not_take_the_way_back() {
    let mut network = Network::connected(server_config(), client_config());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(5000));
    let mut count = 0;
    network.run_with(Duration::from_secs(4), &mut |packet| {
        packet.from = address("203.0.113.9:99");
        count += 1;
        count == 1
    });
    assert_eq!(network.server.is_lost(), None);
    assert_eq!(network.server.conn().remote_address(), address(CLIENT));
    network.run(Duration::from_secs(10));
    assert_eq!(network.server.received[&id], (pattern(5000), true));
}

#[test]
fn a_client_that_comes_back_is_followed_at_once() {
    let mut network = moved_network();
    for index in 0..6 {
        let address = [CLIENT, MOVED][index % 2];
        network.client_address = super::address(address);
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(3000));
        network.run(ms(35));
        assert_eq!(network.server.received[&id], (pattern(3000), true));
        assert_eq!(
            network.server.conn().remote_address(),
            super::address(address)
        );
    }
}

#[test]
fn a_server_can_forbid_migration() {
    let mut config = server_config();
    config.migration = false;
    let mut network = Network::connected(config, client_config());
    let now = network.now;
    assert!(!network.client.conn().change_local_address(now, SocketId(0)));
    network.client_address = address(MOVED);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100));
    network.run(ms(500));
    assert!(network.server.received.is_empty());
    assert_eq!(network.server.conn().remote_address(), address(CLIENT));
}

/// RFC 9000 §9.6.
#[test]
fn a_client_moves_to_the_preferred_address() {
    let preferred = "198.51.100.77:443";
    let mut config = server_config();
    config.preferred_address = (Some(preferred.parse().unwrap()), None);
    let mut network = Network::connected(config.clone(), client_config());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(30_000));
    network.run(ms(500));
    assert_eq!(network.client.conn().remote_address(), address(preferred));
    let server = network.server.conn();
    assert_eq!(server.local_ip(), Some(address(preferred).ip()));
    assert!(server.path.is_validated);
    assert_eq!(network.server.received[&id], (pattern(30_000), true));

    // One that cannot be reached changes nothing.
    let mut network = Network::new(config);
    network.connect(client_config());
    network.run_with(Duration::from_secs(10), &mut |packet| {
        packet.to != address(preferred)
    });
    let client = network.client.conn();
    assert_eq!(client.remote_address(), address(SERVER));
    assert!(client.other.is_none() && !client.is_closed());
}

/// Lost datagrams while the client keeps moving.
#[test]
fn data_arrives_while_the_client_moves() {
    for seed in 0..20 {
        let mut rng = loss::Rng::new(seed);
        let mut network = Network::connected(server_config(), client_config());
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(200_000));
        for port in 1..15 {
            network.client_address = SocketAddr::new(address(CLIENT).ip(), port);
            if rng.below(2) == 0 {
                let now = network.now;
                network.client.conn().change_local_address(now, SocketId(0));
            }
            let time = ms(1 + rng.below(100));
            network.run_with(time, &mut |_| rng.below(10) > 0);
        }
        network.run(Duration::from_secs(10));
        assert_eq!(network.client.is_lost(), None, "seed {seed}");
        assert_eq!(network.server.is_lost(), None, "seed {seed}");
        assert_eq!(network.server.received[&id], (pattern(200_000), true));
    }
}

/// The server's second socket, on the port next to the first one.
const PREFERRED: &str = "198.51.100.1:444";

fn preferring() -> ServerConfig {
    let mut config = server_config();
    config.preferred_address = (Some(PREFERRED.parse().unwrap()), None);
    config
}

/// A client with a second socket and a server that receives at its preferred
/// address with another one. Nobody knows local addresses there.
fn with_sockets(config: ServerConfig) -> Network {
    let mut network = Network::new(config);
    network.client_sockets.push(address(MOVED));
    network.server_sockets.push(address(PREFERRED));
    network.connect(client_config());
    network
}

fn move_client(network: &mut Network) -> bool {
    let now = network.now;
    let client = network.client.conn();
    client.change_local_address(now, SocketId(1))
}

#[test]
fn a_client_moves_to_another_socket_while_data_flows() {
    let mut network = with_sockets(server_config());
    assert!(!move_client(&mut network), "not before the confirmation");
    network.run(ms(200));
    let up = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(up, pattern(200_000));
    let down = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(down, pattern(200_000));
    network.run(ms(25));
    assert!(!network.client.received.contains_key(&down) || !network.client.received[&down].1);
    assert!(move_client(&mut network));
    // What was on its way to the old socket still arrives, and does not bring
    // the client back there.
    let mut late = 0;
    let end = network.now + ms(500);
    network.run_until(end, &mut |_| true, &mut |network| {
        let client = network.client.conn();
        late += usize::from(client.local_socket() != SocketId(1));
        false
    });
    network.now = end;
    assert_eq!(late, 0);
    assert_eq!(network.server.received[&up], (pattern(200_000), true));
    assert_eq!(network.client.received[&down], (pattern(200_000), true));
    assert_eq!(network.server.conn().remote_address(), address(MOVED));
    assert!(network.server.conn().path.is_validated);
    assert!(network.client.conn().path.challenge.is_none());

    // A server stays where it is.
    let now = network.now;
    let server = network.server.conn();
    assert!(!server.change_local_address(now, SocketId(1)));
}

#[test]
fn a_client_without_connection_ids_moves() {
    let mut client = endpoint_config(1);
    client.connection_id_len = 0;
    let mut network = Network::with(client, endpoint_config(2), Some(server_config()));
    network.client_sockets.push(address(MOVED));
    network.connect(client_config());
    network.run(ms(200));
    assert!(move_client(&mut network));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(50_000));
    network.run(ms(500));
    assert_eq!(network.server.received[&id], (pattern(50_000), true));
    assert_eq!(network.server.conn().remote_address(), address(MOVED));
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(50_000));
    network.run(ms(500));
    assert_eq!(network.client.received[&id], (pattern(50_000), true));
}

/// Two sockets on one address, of which the server knows only the numbers.
#[test]
fn a_server_answers_from_the_socket_of_the_preferred_address() {
    let mut network = with_sockets(preferring());
    network.run(ms(200));
    let client = network.client.conn();
    assert_eq!(client.remote_address(), address(PREFERRED));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(30_000));
    let mut from_first = 0;
    network.run_with(ms(300), &mut |packet| {
        from_first += usize::from(packet.from == address(SERVER));
        true
    });
    assert_eq!(network.server.received[&id], (pattern(30_000), true));
    assert_eq!(from_first, 0);
    let server = network.server.conn();
    assert_eq!(server.local_socket(), SocketId(1));
    assert!(server.path.is_validated);
}

/// RFC 9000 §18.2: `disable_active_migration` ends to count when the client
/// uses the preferred address.
#[test]
fn a_client_may_move_after_it_uses_the_preferred_address() {
    let mut config = preferring();
    config.migration = false;
    let mut network = with_sockets(config);
    let mut lose = |packet: &mut network::Packet| packet.to != address(PREFERRED);
    network.run_with(ms(200), &mut lose);
    assert!(network.client.conn().is_confirmed);
    assert!(!move_client(&mut network), "toward the first address");
    network.run(Duration::from_secs(2));
    let client = network.client.conn();
    assert_eq!(client.remote_address(), address(PREFERRED));
    assert!(move_client(&mut network));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(30_000));
    network.run(ms(500));
    assert_eq!(network.server.received[&id], (pattern(30_000), true));
    let server = network.server.conn();
    assert_eq!(server.remote_address(), address(MOVED));
    assert!(server.path.is_validated);
}

/// RFC 9000 §9.6.3: a NAT may show another address to the preferred one.
#[test]
fn the_preferred_address_may_see_another_client_address() {
    let mut config = preferring();
    config.migration = false;
    let mut network = with_sockets(config);
    let nat = address("203.0.113.5:7");
    let id = network.client.conn().open(Dir::Bidi);
    assert_eq!(id, None);
    let mut translate = |packet: &mut network::Packet| {
        if packet.to == address(PREFERRED) {
            packet.from = nat;
        } else if packet.to == nat {
            packet.to = address(CLIENT);
        }
        true
    };
    network.run_with(ms(300), &mut translate);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(30_000));
    network.run_with(ms(300), &mut translate);
    assert_eq!(network.server.received[&id], (pattern(30_000), true));
    let server = network.server.conn();
    assert_eq!(server.remote_address(), nat);
    assert!(server.path.is_validated);
    assert_eq!(network.client.is_lost(), None);
}

/// RFC 9000 §9.6.3: a client that moves while it validates the preferred
/// address validates it from the new address.
#[test]
fn a_client_that_moves_still_reaches_the_preferred_address() {
    let mut network = with_sockets(preferring());
    let end = network.now + ms(200);
    let confirmed = network.run_until(end, &mut |_| true, &mut |network| {
        network.client.conn().is_confirmed
    });
    assert!(confirmed && network.client.conn().other.is_some());
    assert!(move_client(&mut network));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(30_000));
    let mut from_old = 0;
    network.run_with(Duration::from_secs(5), &mut |packet| {
        from_old += usize::from(packet.from == address(CLIENT));
        true
    });
    assert_eq!(from_old, 0);
    assert_eq!(network.server.received[&id], (pattern(30_000), true));
    let client = network.client.conn();
    assert_eq!(client.remote_address(), address(PREFERRED));
    assert_eq!(client.local_socket(), SocketId(1));
    let server = network.server.conn();
    assert_eq!(server.remote_address(), address(MOVED));
    assert_eq!(server.local_socket(), SocketId(1));
}

#[test]
fn a_preferred_address_in_use_already_is_not_probed() {
    let mut config = server_config();
    config.preferred_address = (Some(SERVER.parse().unwrap()), None);
    let mut network = Network::connected(config, client_config());
    assert!(network.client.conn().other.is_none());
    assert_eq!(network.client.conn().path.remote_id, 0);
}

/// For a socket whose datagrams may be fragmented.
#[test]
fn mtu_discovery_can_be_turned_off() {
    for is_off in [false, true] {
        let mut network = with_sockets(server_config());
        if is_off {
            network.client.conn().disable_mtu_discovery();
        }
        network.run(ms(200));
        for _ in 0..2 {
            let id = network.client.conn().open(Dir::Bidi).unwrap();
            network.client.send(id, pattern(100_000));
            network.run(ms(500));
            let size = network.client.conn().max_datagram_size();
            assert_eq!(size == 1200, is_off, "{size}");
            assert!(move_client(&mut network));
        }
    }
}

/// One socket receives for both addresses and does not tell which it was.
#[test]
fn an_unknown_local_address_may_be_the_preferred_one() {
    let mut config = preferring();
    config.migration = false;
    let mut network = with_sockets(config);
    // Its own first address becomes that socket.
    network.server_sockets.push(address(SERVER));
    let mut merge = |packet: &mut network::Packet| {
        if packet.to == address(PREFERRED) {
            packet.to = address(SERVER);
        }
        true
    };
    network.run_with(ms(300), &mut merge);
    let client = network.client.conn();
    assert_eq!(client.remote_address(), address(PREFERRED));
    assert!(move_client(&mut network));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(30_000));
    network.run_with(ms(500), &mut merge);
    assert_eq!(network.server.received[&id], (pattern(30_000), true));
    assert_eq!(network.server.conn().remote_address(), address(MOVED));
}

/// RFC 9000 §9.5: the server may tell connections apart by their addresses.
#[test]
fn a_client_stays_with_a_server_without_connection_ids() {
    let mut network = with_sockets(server_config());
    network.run(ms(200));
    let client = network.client.conn();
    client.remote_ids = RemoteIds::new(ConnectionId::EMPTY, ACTIVE_ID_LIMIT);
    assert!(!move_client(&mut network));
    assert_eq!(network.client.conn().local_socket(), SocketId(0));
}

/// RFC 9000 §9.5: not even if the client uses its old one.
#[test]
fn a_server_uses_a_connection_id_from_one_local_address_only() {
    let mut network = with_sockets(server_config());
    network.run(ms(200));
    let old = network.server.conn().path.remote_id;
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(5000));
    network.run_with(ms(100), &mut |packet| {
        if packet.to == address(SERVER) {
            packet.to = address(PREFERRED);
        }
        true
    });
    let server = network.server.conn();
    assert_eq!(server.local_socket(), SocketId(1));
    assert_ne!(server.path.remote_id, old);
}
