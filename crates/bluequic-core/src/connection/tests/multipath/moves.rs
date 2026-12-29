//! Clients that move one of several paths to another socket.

use super::*;

const PREFERRED: &str = "192.0.2.20:4434";

fn next_socket(network: &Network) -> SocketAddr {
    let port = 41_000 + network.client_sockets.len() as u16;
    SocketAddr::new(address(SECOND).ip(), port)
}

/// A socket of the client that has not been in use before.
fn new_socket(network: &mut Network) -> SocketId {
    let socket = next_socket(network);
    network.client_sockets.push(socket);
    SocketId(network.client_sockets.len() as u64)
}

fn move_path(network: &mut Network, id: PathId) -> bool {
    let (now, socket) = (network.now, new_socket(network));
    network.client.conn().move_path(now, id, socket)
}

fn renew(network: &mut Network) {
    let now = network.now;
    let host = &mut network.client;
    let handle = *host.connections.keys().next().unwrap();
    let event = host.endpoint.renew_ids(handle).unwrap();
    host.conn().handle_event(now, event);
}

/// The client's address for each path. It closed the other sockets.
fn open_sockets(network: &mut Network) -> Vec<SocketAddr> {
    let paths = network.client.conn().paths();
    let sockets: Vec<_> = paths.map(|path| path.local.socket.0 as usize).collect();
    let address = |id: usize| match id.checked_sub(1) {
        Some(index) => network.client_sockets[index],
        None => address(CLIENT),
    };
    sockets.into_iter().map(address).collect()
}

/// How often a path can move before the server answers.
fn moves_at_once(network: &mut Network, id: PathId) -> usize {
    (0..20).take_while(|_| move_path(network, id)).count()
}

/// RFC 9000 §5.1.1 with RFC 10069 §3.2: connection IDs belong to a path ID. The
/// server learned those of the second path on the first one, which also carried
/// the acknowledgments.
#[test]
fn each_path_moves_while_the_server_can_follow_it() {
    for [one, two] in [[PathId(0), FIRST_PATH], [FIRST_PATH, PathId(0)]] {
        let mut network = two_paths(4);
        let count = moves_at_once(&mut network, one);
        assert!((1..8).contains(&count), "{count}");
        // What one path uses up says nothing about the other.
        assert_eq!(moves_at_once(&mut network, two), count);

        network.run(Duration::from_secs(3));
        transfer(&mut network, 300_000, ms(1500), &mut |_| true);
        let addresses = open_sockets(&mut network);
        let server = network.server.conn();
        let remotes: Vec<_> = server.paths().map(|path| path.remote).collect();
        assert_eq!(remotes, addresses);
        // Both can move again. The server may keep one connection ID for the
        // address that it knew before.
        for id in [two, one] {
            let again = moves_at_once(&mut network, id);
            assert!(again + 1 >= count, "{again}");
        }
        assert_eq!(network.client.is_lost(), None);
    }
}

/// The path that is gone is not the one that the connection uses first.
#[test]
fn a_dead_path_may_move_without_spare_ids() {
    let mut network = two_paths(4);
    let client = network.client.conn();
    let handshake_id = client.used_local_id;
    let used = client.with_path(FIRST_PATH.0, |path| {
        let id = path.local_ids.all().next().unwrap();
        path.local_ids = LocalIds::new(id, ResetToken::new([0; 16]));
    });
    assert!(used.is_some() && client.used_local_id == handshake_id);
    assert!(!move_path(&mut network, FIRST_PATH));

    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(300_000));
    let (start, second) = (network.now, address(SECOND));
    while !move_path(&mut network, FIRST_PATH) {
        assert!(network.now < start + Duration::from_secs(5));
        network.run_with(ms(10), &mut |packet| {
            packet.from != second && packet.to != second
        });
    }
    assert!(network.now > start + ms(100));
    network.run(Duration::from_secs(3));
    assert_eq!(network.server.received[&id], (pattern(300_000), true));
}

/// A connection with two paths, of which the first one lost its probe of the
/// server's preferred address and has no connection IDs left for another.
fn probe_lost_by_moves() -> Network {
    let (mut server, client) = configs(4, 4);
    server.preferred_address = (Some(PREFERRED.parse().unwrap()), None);
    let mut network = Network::new(server);
    network.client_sockets = vec![address(SECOND)];
    network.server_sockets.push(address(PREFERRED));
    network.connect(client);
    let end = network.now + ms(200);
    network.run_until(end, &mut |_| true, &mut |network| {
        let client = network.client.conn();
        client.is_confirmed && client.other.is_some()
    });
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    assert!(moves_at_once(&mut network, PathId(0)) > 1);
    assert!(network.client.conn().owes_probe);
    network
}

fn remotes(network: &mut Network) -> Vec<SocketAddr> {
    let paths = network.client.conn().paths();
    paths.map(|path| path.remote).collect()
}

#[test]
fn only_the_path_of_the_handshake_seeks_the_preferred_address() {
    let mut network = probe_lost_by_moves();
    let second = address(SECOND);
    network.run_with(ms(200), &mut |packet| {
        packet.from == second || packet.to == second
    });
    assert!(network.client.conn().owes_probe);
    assert_eq!(remotes(&mut network), [address(SERVER); 2]);

    network.run(Duration::from_secs(3));
    assert!(!network.client.conn().owes_probe);
    let expected = [address(PREFERRED), address(SERVER)];
    assert_eq!(remotes(&mut network), expected);
    assert_eq!(network.server.conn().paths().count(), 2);
}

#[test]
fn an_abandoned_path_seeks_no_preferred_address() {
    let mut network = probe_lost_by_moves();
    let second = address(SECOND);
    network.run_with(ms(100), &mut |packet| {
        packet.from == second || packet.to == second
    });
    let now = network.now;
    let client = network.client.conn();
    client.abandon_path(now, PathId(0), Code::NO_ERROR).unwrap();
    assert_eq!(client.with_path(0, |path| path.owes_probe), Some(false));
    let mut probes = 0;
    network.run_with(Duration::from_secs(3), &mut |packet| {
        probes += usize::from(packet.to == address(PREFERRED));
        true
    });
    assert_eq!(probes, 0);
    assert_eq!(remotes(&mut network), [address(SERVER)]);
}

/// Both paths move all the time, new connection IDs replace the others, the
/// server stores few of them, datagrams get lost, and every third socket does
/// not work at all.
#[test]
fn paths_that_move_too_fast_for_the_server_are_not_lost() {
    for seed in 0..60 {
        let mut rng = loss::Rng::new(seed);
        let mut network = two_paths(4);
        let up = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(up, pattern(100_000));
        for id in [0, 1] {
            let client = network.client.conn();
            client.with_path(id, |path| path.local_ids.set_limit(2));
        }
        let is_broken = |address: &SocketAddr| address.port() % 3 == 0;
        let working = |network: &mut Network| {
            let mut sockets = open_sockets(network);
            sockets.retain(|address| !is_broken(address));
            sockets
        };
        for _ in 0..30 {
            let id = PathId(rng.below(2) as u32);
            move_path(&mut network, id);
            if rng.below(5) == 0 {
                renew(&mut network);
            }
            let works = working(&mut network);
            network.run_with(ms(1 + rng.below(200)), &mut |packet| {
                let is_open = works.contains(&packet.from) || works.contains(&packet.to);
                is_open && rng.below(10) > 0
            });
        }
        // A stall would last until the idle timeout.
        let start = network.now;
        let mut waiting: Vec<_> = ids(network.client.conn());
        loop {
            waiting.retain(|(id, is_closing)| {
                if is_broken(&next_socket(&network)) {
                    new_socket(&mut network);
                }
                !is_closing && !move_path(&mut network, PathId(*id))
            });
            if waiting.is_empty() {
                break;
            }
            assert!(network.now < start + Duration::from_secs(20), "seed {seed}");
            let works = working(&mut network);
            network.run_with(ms(10), &mut |packet| {
                works.contains(&packet.from) || works.contains(&packet.to)
            });
        }
        let works = open_sockets(&mut network);
        network.run_with(Duration::from_secs(20), &mut |packet| {
            works.contains(&packet.from) || works.contains(&packet.to)
        });
        let received = &network.server.received[&up];
        assert!(*received == (pattern(100_000), true), "seed {seed}");
        for host in [&network.client, &network.server] {
            assert_eq!(host.is_lost(), None, "seed {seed}");
        }
        let paths = network.server.conn().paths();
        let remotes: Vec<_> = paths.map(|path| path.remote).collect();
        assert_eq!(remotes, works, "seed {seed}");
    }
}
