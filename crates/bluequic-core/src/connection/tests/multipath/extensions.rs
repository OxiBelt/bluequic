//! What other extensions do with several paths.

use super::*;
#[cfg(feature = "ack-frequency")]
use crate::{crypto::TAG_LEN, frame::ty};

/// Both sides receive datagrams, and may use four paths.
#[cfg(any(feature = "ack-frequency", feature = "receive-timestamps"))]
fn two_paths_with(change: impl Fn(&mut TransportConfig)) -> Network {
    let (mut server, mut client) = configs(4, 4);
    for config in [&mut server.transport, &mut client.transport] {
        let config = Arc::make_mut(config);
        config.datagram_receive_buffer = 1 << 20;
        change(config);
    }
    let mut network = Network::connected(server, client);
    network.client_sockets = vec![address(SECOND)];
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    network
}

/// The same, where the first path always carried less than the second.
fn with_small_path() -> Network {
    let (mut server, mut client) = configs(4, 4);
    for config in [&mut server.transport, &mut client.transport] {
        Arc::make_mut(config).datagram_receive_buffer = 1 << 20;
    }
    let mut network = Network::new(server);
    network.connect(client);
    network.client_sockets = vec![address(SECOND)];
    run_with_small_path(&mut network, ms(200));
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    run_with_small_path(&mut network, Duration::from_secs(5));
    network
}

/// Runs for some time with a first path that carries less than the second.
fn run_with_small_path(network: &mut Network, time: Duration) -> [usize; 2] {
    let mut counts = [0; 2];
    network.run_with(time, &mut |packet| {
        let is_first = [packet.from, packet.to].contains(&address(CLIENT));
        let arrives = !is_first || packet.data.len() <= 1300;
        if arrives && packet.to == address(SERVER) {
            counts[usize::from(!is_first)] += 1;
        }
        arrives
    });
    counts
}

fn read_sizes(host: &mut network::Host) -> Vec<usize> {
    let connection = host.conn();
    let all = core::iter::from_fn(|| connection.read_datagram());
    all.map(|data| data.len()).collect()
}

/// RFC 9221 §5: a datagram is never split, so its path must have room for it.
#[test]
fn a_datagram_waits_for_a_path_that_carries_it() {
    let mut network = with_small_path();
    let client = network.client.conn();
    let sizes: Vec<_> = client.paths().map(|path| path.max_datagram_size).collect();
    assert!(sizes[0] <= 1300 && sizes[1] == 1452, "{sizes:?}");
    // The application is told what fits everywhere.
    let max = client.max_datagram_payload().unwrap();
    assert!(max < usize::from(sizes[0]), "{max}");
    let on_second = client.with_path(1, |path| path.max_datagram_payload());
    assert_eq!(on_second, Some(Some(max)));
    assert_eq!(
        client.send_datagram(&vec![0; max + 1], 0),
        Err(crate::SendDatagramError::TooLarge)
    );

    // Some that were queued before the first path became that small. Data of
    // streams does not have to wait for them.
    let large = vec![0; 1400];
    for _ in 0..3 {
        client.datagrams.push(&large, 0).unwrap();
        client.datagrams.push(&vec![0; max], 0).unwrap();
    }
    let id = client.open(Dir::Uni).unwrap();
    network.client.send(id, pattern(100_000));
    let counts = run_with_small_path(&mut network, ms(500));
    assert!(counts.iter().all(|count| *count > 20), "{counts:?}");
    assert_eq!(network.server.received[&id], (pattern(100_000), true));
    let mut sizes = read_sizes(&mut network.server);
    sizes.sort_unstable();
    assert_eq!(sizes, [[max; 3], [1400; 3]].concat());

    // Without another path for data, nobody could carry it.
    let client = network.client.conn();
    client
        .set_path_status(FIRST_PATH, PathStatus::Backup)
        .unwrap();
    client.datagrams.push(&large, 0).unwrap();
    client.datagrams.push(b"small", 0).unwrap();
    run_with_small_path(&mut network, ms(500));
    assert_eq!(read_sizes(&mut network.server), [5]);
    assert!(!network.client.conn().datagrams.has_pending());
}

/// One that fills a packet must not lose its place to acknowledgments on
/// another path.
#[test]
fn large_datagrams_get_through_next_to_acknowledgments() {
    let mut network = with_small_path();
    let down = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(down, pattern(1_000_000));
    for _ in 0..50 {
        let client = network.client.conn();
        client.datagrams.push(&vec![0; 1420], 0).unwrap();
    }
    run_with_small_path(&mut network, Duration::from_secs(2));
    assert!(network.client.received[&down] == (pattern(1_000_000), true));
    assert_eq!(read_sizes(&mut network.server).len(), 50);
}

/// The turn of a datagram stays its turn while paths write that have no room
/// for it.
#[test]
fn a_small_path_does_not_take_the_turn_of_a_datagram() {
    let mut network = with_small_path();
    let client = network.client.conn();
    client.datagrams.push(&vec![0; 1420], 0).unwrap();
    client.datagrams.is_postponed = true;
    let mut waits = |id, room| {
        let waits = client.with_path(id, |path| path.acknowledgment_waits(room, true));
        waits.unwrap()
    };
    assert!(!waits(0, 1270));
    assert!(waits(1, 1425));
    // The acknowledgment goes next.
    assert!(!waits(1, 1425));
}

/// The sequence numbers and the requests are for the connection, so paths that
/// send in turn must not ask again and again.
#[cfg(feature = "ack-frequency")]
#[test]
fn paths_in_turn_do_not_repeat_what_was_asked() {
    use crate::ack_frequency::AckFrequencyConfig;
    use crate::recovery::PACKET_THRESHOLD;

    let acknowledgments = |threshold: Option<u32>| {
        let mut network = two_paths_with(|config| {
            config.ack_frequency = threshold.map(|threshold| AckFrequencyConfig {
                ack_eliciting_threshold: threshold,
                max_ack_delay: None,
            });
        });
        network.run(ms(200));
        let before = network.sent[1].0;
        let counts = transfer(&mut network, 2_000_000, ms(3000), &mut |_| true);
        assert!(counts[&address(CLIENT)] > 200 && counts[&address(SECOND)] > 200);
        (network.sent[1].0 - before, network)
    };
    let (usual, _) = acknowledgments(None);
    let (few, mut network) = acknowledgments(Some(20));
    assert!(few * 2 < usual, "{few} {usual}");
    let client = network.client.conn();
    let requests = client.ack_frequency.request_count();
    assert!((1..8).contains(&requests), "{requests}");
    assert!(!client.is_immediate_ack_pending());

    for path in client.all_paths_mut() {
        path.state.packet_threshold = 9;
    }
    client.set_ack_frequency(None);
    let mut paths = client.all_paths_mut();
    assert!(paths.all(|path| path.state.packet_threshold == PACKET_THRESHOLD));
}

/// A path whose packets stay unanswered carries no data of the connection, but
/// its probes still ask for an answer at once.
#[cfg(feature = "ack-frequency")]
#[test]
fn probes_of_each_path_are_acknowledged_at_once() {
    use crate::ack_frequency::AckFrequencyConfig;

    let mut network = two_paths_with(|config| {
        config.ack_frequency = Some(AckFrequencyConfig::default());
    });
    network.run(ms(500));
    let client = network.client.conn();
    let has_immediate = |client: &mut Connection, carries_data| {
        client.with_path(1, |path| {
            path.carries_data = carries_data;
            let mut out = Vec::new();
            path.write_immediate_ack(&mut out, 100);
            path.carries_data = true;
            !out.is_empty()
        })
    };
    assert_eq!(has_immediate(client, false), Some(false));
    assert!(client.request_immediate_ack());
    assert_eq!(has_immediate(client, false), Some(false));
    assert!(client.is_immediate_ack_pending());
    assert_eq!(has_immediate(client, true), Some(true));
    assert!(!client.is_immediate_ack_pending());
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, b"lost").unwrap();
    client
        .set_path_status(PathId(0), PathStatus::Backup)
        .unwrap();
    network.run_with(ms(5), &mut |packet| packet.from != address(SECOND));
    let client = network.client.conn();
    let probes = |client: &mut Connection| {
        let count = client.with_path(1, |path| path.recovery.probes(Space::Data));
        count.unwrap()
    };
    for _ in 0..5 {
        if probes(client) == 0 {
            let at = client.poll_timeout().unwrap();
            client.handle_timeout(at);
        }
    }
    assert!(probes(client) > 0);
    assert_eq!(has_immediate(client, false), Some(true));

    // The testing session encrypts nothing, so the last frames are in sight.
    let (at, mut out) = (client.poll_timeout().unwrap(), Vec::new());
    let mut probes = 0;
    while let Some(transmit) = client.poll_transmit(at, &mut out, 1) {
        if transmit.socket == SocketId(1) {
            let text = &out[..out.len() - TAG_LEN];
            let end = text.iter().rposition(|byte| *byte != 0).unwrap();
            assert!(text[..=end].ends_with(&[ty::IMMEDIATE_ACK as u8, ty::PING as u8]));
            probes += 1;
        }
    }
    assert!(probes > 0);
}

/// Whichever path writes the request, it suits the most demanding one.
#[cfg(feature = "ack-frequency")]
#[test]
fn one_request_suits_all_paths() {
    use crate::ack_frequency::AckFrequencyConfig;

    let mut network = two_paths_with(|config| {
        config.ack_frequency = Some(AckFrequencyConfig {
            ack_eliciting_threshold: 1000,
            max_ack_delay: None,
        });
    });
    network.run(ms(500));
    let client = network.client.conn();
    for demanding in [0, 1] {
        client.with_path(demanding, |path| path.path.state.packet_threshold = 4);
        client.with_path(1 - demanding, |path| {
            path.path.state.packet_threshold = 9;
        });
        let wanted = [0, 1].map(|id| {
            let wanted = client.with_path(id, |path| path.wanted_acks());
            wanted.flatten().unwrap()
        });
        assert_eq!(wanted[0], wanted[1]);
        assert_eq!(wanted[0].reordering, 4);
    }
}

/// draft-ietf-quic-receive-ts-04 §5: packet numbers are those of a path, but
/// all times are relative to the same moment (§6.1).
#[cfg(feature = "receive-timestamps")]
#[test]
fn timestamps_tell_the_path() {
    use alloc::collections::BTreeSet;

    use crate::receive_timestamps::ReceiveTimestampsConfig;

    let mut network = two_paths_with(|config| {
        config.receive_timestamps = Some(ReceiveTimestampsConfig::default());
    });
    network.run(ms(200));
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(1_000_000));
    let mut reports = Vec::new();
    let end = network.now + Duration::from_secs(3);
    network.run_until(end, &mut |_| true, &mut |network| {
        let client = network.client.conn();
        reports.extend(core::iter::from_fn(|| client.poll_receive_timestamp()));
        false
    });
    assert_eq!(network.server.received[&id], (pattern(1_000_000), true));
    for path in [PathId(0), FIRST_PATH] {
        let count = reports.iter().filter(|report| report.path == path).count();
        assert!(count > 200, "{count}");
    }
    let packets = reports.iter().map(|r| (r.path, r.packet_number));
    assert_eq!(packets.collect::<BTreeSet<_>>().len(), reports.len());
    // Each datagram takes the same time on the way.
    let origin = Instant::from_origin(Duration::from_secs(1000));
    let offsets = reports.iter().map(|r| origin + r.received - r.sent);
    assert_eq!(offsets.collect::<BTreeSet<_>>().len(), 1);

    // Nothing remains of a path that is gone.
    let now = network.now;
    let client = network.client.conn();
    client
        .abandon_path(now, FIRST_PATH, Code::NO_ERROR)
        .unwrap();
    network.run(Duration::from_secs(5));
    assert_eq!(ids(network.client.conn()), [(0, false)]);
    let client = network.client.conn();
    assert!(!client.receive_timestamps.knows_path(FIRST_PATH));
}

/// RFC 9368 §2.1: what the application waits for, it gets from the connection
/// that takes the place of the first one.
#[test]
fn several_paths_after_a_start_in_another_version() {
    use crate::config::ServerVersions;

    for (of_server, first) in [(Version::V2, Version::V1), (Version::V1, Version::V2)] {
        let (mut server, mut client) = configs(4, 4);
        server.versions = ServerVersions::new(&[of_server]);
        client.versions = vec![first, of_server];
        client.first_version = first;
        let mut network = Network::new(server);
        network.connect(client);
        network.client_sockets = vec![address(SECOND)];
        assert_eq!(open(&mut network, 1), Err(OpenPathError::NotConfirmed));
        network.run(ms(200));
        assert_eq!(network.client.conn().version(), of_server);
        let events = path_events(&network.client.events);
        assert_eq!(events, [PathEvent::Available]);
        assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
        network.run(ms(100));
        let counts = transfer(&mut network, 1_000_000, ms(2000), &mut |_| true);
        assert!(counts.values().all(|count| *count > 100), "{counts:?}");
        assert_eq!(counts.len(), 2);
    }
}
