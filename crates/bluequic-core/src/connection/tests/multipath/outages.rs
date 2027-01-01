//! Data on paths that stop working (RFC 10069 §5.7).

use super::super::loss::Rng;
use super::*;

/// Both paths are silent for a while, and only the first one comes back.
#[test]
fn data_leaves_a_dead_path_when_another_one_recovers() {
    for gone in [SECOND, CLIENT] {
        let mut network = two_paths(4);
        let gone = address(gone);
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(300_000));
        network.run_with(ms(15), &mut |_| true);
        network.run_with(ms(300), &mut |_| false);
        network.run_with(Duration::from_secs(8), &mut |packet| {
            packet.from != gone && packet.to != gone
        });
        let received = network.server.received.get(&id).map(|r| (r.0.len(), r.1));
        assert_eq!(received, Some((300_000, true)), "{gone}");
    }
}

/// That happens with the first acknowledgment there, not with the next probe
/// of the dead path, and once only.
#[test]
fn a_path_takes_over_as_soon_as_it_works() {
    let mut network = two_paths(4);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(300_000));
    network.run_with(ms(15), &mut |_| true);
    network.run_with(ms(300), &mut |_| false);
    let pto_counts = |network: &mut Network| {
        let client = network.client.conn();
        [0, 1].map(|id| {
            client
                .with_path(id, |path| path.recovery.pto_count())
                .unwrap()
        })
    };
    assert!(pto_counts(&mut network).iter().all(|count| *count > 1));

    let second_is_dead =
        &mut |packet: &mut network::Packet| ![packet.from, packet.to].contains(&address(SECOND));
    let end = network.now + Duration::from_secs(5);
    let works = &mut |network: &mut Network| pto_counts(network)[0] == 0;
    assert!(network.run_until(end, second_is_dead, works));
    let second = |network: &mut Network| {
        let client = network.client.conn();
        let state = |path: &mut Connection| {
            let recovery = &path.recovery;
            (recovery.can_share(), recovery.frames_from(0).count() > 0)
        };
        client.with_path(1, state).unwrap()
    };
    assert_eq!(second(&mut network), (false, true));
    network.run_with(Duration::from_secs(3), second_is_dead);
    assert_eq!(network.server.received[&id], (pattern(300_000), true));
    // Its probes carry nothing that another path would have to repeat.
    assert_eq!(second(&mut network), (false, true));
}

/// A path that works already needs no datagram to take over.
#[test]
fn a_probe_timeout_moves_the_data_of_its_path() {
    let mut network = two_paths(4);
    let now = network.now;
    let client = network.client.conn();
    let id = client.open(Dir::Bidi).unwrap();
    client.write(id, &pattern(5_000)).unwrap();
    let mut out = Vec::new();
    let mut busy = |socket| usize::from(socket != SocketId(0));
    while client
        .poll_transmit_with(now, &mut out, &mut busy)
        .is_some()
    {}
    let state = |client: &mut Connection| {
        let state = |path: &mut Connection| {
            let recovery = &path.recovery;
            (recovery.pto_count(), recovery.can_share())
        };
        client.with_path(1, state).unwrap()
    };
    assert_eq!(state(client), (0, true));
    while state(client).0 == 0 {
        let at = client.poll_timeout().unwrap();
        client.handle_timeout(at);
    }
    assert_eq!(state(client), (1, false));
}

/// A server that may not send more to a new address of the client has no probe
/// timeout for that path, but others can still carry its data.
#[test]
fn a_blocked_path_does_not_keep_its_data() {
    let mut network = two_paths(4);
    let down = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(down, pattern(600_000));
    network.run_with(ms(30), &mut |_| true);
    // One datagram arrives from a new address, and nothing else.
    network.client_sockets[0] = address(THIRD);
    let up = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(up, pattern(100_000));
    let second = [address(SECOND), address(THIRD)];
    let mut is_moved = false;
    let mut is_blocked = false;
    let end = network.now + ms(1000);
    let is_done = network.run_until(
        end,
        &mut |packet| {
            let is_first = packet.from == address(THIRD) && !is_moved;
            is_moved |= is_first;
            is_first || !(second.contains(&packet.from) || second.contains(&packet.to))
        },
        &mut |network| {
            let server = network.server.conn();
            is_blocked |= server.with_path(1, |path| path.is_blocked()) == Some(true);
            let received = network.client.received.get(&down);
            received.is_some_and(|(data, _)| data.len() == 600_000)
        },
    );
    assert_eq!((is_blocked, is_done), (true, true));
}

/// A path that the application moves to another socket may work there.
#[test]
fn a_moved_path_takes_over_at_once() {
    let mut network = two_paths(4);
    let up = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(up, pattern(600_000));
    network.run_with(ms(30), &mut |_| true);
    network.run_with(ms(1000), &mut |_| false);
    let now = network.now;
    let client = network.client.conn();
    let state = |path: &mut Connection| (path.recovery.pto_count(), path.recovery.can_share());
    let before = client.with_path(0, state).unwrap();
    assert!(before.0 > 1 && before.1, "{before:?}");
    assert!(client.move_path(now, FIRST_PATH, SocketId(2)));
    assert!(!client.with_path(0, state).unwrap().1);
}

/// Whatever the order in which paths fail and come back, the one that works in
/// the end gets all data.
#[test]
fn the_last_working_path_gets_all_data() {
    for seed in 0..40 {
        let mut rng = Rng::new(seed);
        let mut network = two_paths(4);
        let up = network.client.conn().open(Dir::Bidi).unwrap();
        let down = network.server.conn().open(Dir::Uni).unwrap();
        network.client.send(up, pattern(400_000));
        network.server.send(down, pattern(400_000));
        for round in 0..6 {
            let works = match round {
                0 => [true; 2],
                _ => [rng.below(2) == 0, rng.below(2) == 0],
            };
            let time = ms(5 + rng.below(150));
            network.run_with(time, &mut |packet| {
                let is_first = [packet.from, packet.to].contains(&address(CLIENT));
                works[usize::from(!is_first)]
            });
        }
        let gone = address([CLIENT, SECOND][rng.below(2) as usize]);
        network.run_with(Duration::from_secs(10), &mut |packet| {
            packet.from != gone && packet.to != gone
        });
        for (host, id) in [(&network.server, up), (&network.client, down)] {
            let received = host.received.get(&id).map(|r| (r.0.len(), r.1));
            assert_eq!(received, Some((400_000, true)), "seed {seed}, {gone}");
        }
    }
}
