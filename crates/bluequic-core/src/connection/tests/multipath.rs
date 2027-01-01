//! Several paths at a time (RFC 10069).

use core::num::NonZeroU32;

use super::hostile::{frame, inject};
use super::*;
use crate::TransportErrorCode as Code;
use crate::cid_state::RemoteIds;
use crate::frame::{Frame, NewConnectionId, PathFrame, SentFrame};

mod extensions;
mod moves;
mod mtu;
mod outages;

/// The address of the client's second and third socket.
pub(super) const SECOND: &str = "203.0.113.7:40000";
const THIRD: &str = "203.0.113.8:40000";

const FIRST_PATH: PathId = PathId(1);

fn with_paths(max_paths: u32) -> Arc<TransportConfig> {
    transport(|config| config.max_paths = NonZeroU32::new(max_paths))
}

pub(super) fn configs(client: u32, server: u32) -> (ServerConfig, ClientConfig) {
    let mut server_config = server_config();
    server_config.transport = with_paths(server);
    let mut client_config = client_config();
    client_config.transport = with_paths(client);
    (server_config, client_config)
}

/// A connection for up to `max_paths` paths, and two more sockets of the
/// client.
fn network(max_paths: u32) -> Network {
    let (server, client) = configs(max_paths, max_paths);
    let mut network = Network::connected(server, client);
    network.client_sockets = vec![address(SECOND), address(THIRD)];
    network
}

fn local(socket: u64) -> LocalAddress {
    LocalAddress {
        socket: SocketId(socket),
        ip: None,
    }
}

pub(super) fn open(network: &mut Network, socket: u64) -> Result<PathId, OpenPathError> {
    let now = network.now;
    let client = network.client.conn();
    client.open_path(now, local(socket), address(SERVER))
}

/// A connection with a second path that works.
fn two_paths(max_paths: u32) -> Network {
    let mut network = network(max_paths);
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    network.run(ms(100));
    let opened = Event::Path(PathEvent::Opened { id: FIRST_PATH });
    assert!(network.client.events.contains(&opened));
    assert!(network.server.events.contains(&opened));
    network
}

fn ids(connection: &Connection) -> Vec<(u32, bool)> {
    let paths = connection.paths();
    paths
        .map(|path| (path.id.into_u32(), path.is_closing))
        .collect()
}

fn path_events(events: &[Event]) -> Vec<PathEvent> {
    let paths = events.iter().filter_map(|event| match event {
        Event::Path(event) => Some(*event),
        _ => None,
    });
    paths.collect()
}

/// Has the client send data, counts the datagrams of a stream by the client's
/// address, and checks that all of it arrives within some time.
fn transfer(
    network: &mut Network,
    len: usize,
    time: Duration,
    fate: &mut dyn FnMut(&mut network::Packet) -> bool,
) -> BTreeMap<SocketAddr, usize> {
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(len));
    let mut counts = BTreeMap::new();
    let end = network.now + time;
    let is_done = network.run_until(
        end,
        &mut |packet| {
            if packet.data.len() > 1000 && packet.to == address(SERVER) {
                *counts.entry(packet.from).or_default() += 1;
            }
            fate(packet)
        },
        &mut |network| {
            network
                .server
                .received
                .get(&id)
                .is_some_and(|(_, end)| *end)
        },
    );
    assert!(is_done, "{:?}", network.client.is_lost());
    assert_eq!(network.server.received[&id].0, pattern(len));
    counts
}

#[test]
fn both_sides_must_support_several_paths() {
    let is_multipath = |client, server| {
        let (server, client) = configs(client, server);
        let mut network = Network::connected(server, client);
        let result = network.client.conn().is_multipath();
        assert_eq!(network.server.conn().is_multipath(), result);
        assert_eq!(network.client.is_lost(), None);
        result
    };
    assert!(is_multipath(1, 1));
    assert!(is_multipath(4, 1000));
    assert!(!is_multipath(4, 0));
    assert!(!is_multipath(0, 4));

    // Without connection IDs there is nothing to tell paths apart by.
    let (server, client) = configs(4, 4);
    let mut without_ids = endpoint_config(1);
    without_ids.connection_id_len = 0;
    let mut network = Network::with(without_ids, endpoint_config(2), Some(server));
    network.connect(client);
    network.run(ms(200));
    assert!(!network.client.conn().is_multipath() && !network.server.conn().is_multipath());
    assert_eq!(open(&mut network, 0), Err(OpenPathError::NotNegotiated));
}

#[test]
fn data_uses_all_paths() {
    let mut network = two_paths(4);
    let paths: Vec<_> = network.server.conn().paths().collect();
    assert_eq!(paths.len(), 2);
    assert_eq!((paths[0].id.0, paths[0].remote), (0, address(CLIENT)));
    assert_eq!((paths[1].id.0, paths[1].remote), (1, address(SECOND)));
    assert!(paths.iter().all(|path| path.is_validated));

    let counts = transfer(&mut network, 2_000_000, ms(2000), &mut |_| true);
    assert!(counts[&address(CLIENT)] > 200, "{counts:?}");
    assert!(counts[&address(SECOND)] > 200, "{counts:?}");
    // The first path is still what the connection shows as its own.
    assert_eq!(network.server.conn().remote_address(), address(CLIENT));
    let sizes: Vec<_> = network.client.conn().paths().collect();
    assert!(sizes.iter().all(|path| path.max_datagram_size == 1452));
}

#[test]
fn a_path_to_the_address_in_use_is_refused() {
    let mut network = two_paths(4);
    assert_eq!(open(&mut network, 0), Err(OpenPathError::InUse));
    assert_eq!(open(&mut network, 1), Err(OpenPathError::InUse));
    let now = network.now;
    let nowhere = "198.51.100.1:0".parse().unwrap();
    let client = network.client.conn();
    let result = client.open_path(now, local(2), nowhere);
    assert_eq!(result, Err(OpenPathError::InvalidAddress));
    let server = network.server.conn();
    let result = server.open_path(now, local(0), address(THIRD));
    assert_eq!(result, Err(OpenPathError::ServerSide));
}

#[test]
fn a_broken_path_hands_its_data_over() {
    let mut network = two_paths(4);
    let mut lost = 0;
    let start = network.now + ms(50);
    let counts = transfer(&mut network, 1_000_000, ms(1500), &mut |packet| {
        let is_broken = [packet.from, packet.to].contains(&address(CLIENT));
        let is_lost = is_broken && packet.arrives > start;
        lost += u32::from(is_lost);
        !is_lost
    });
    assert!(lost > 5 && counts[&address(SECOND)] > 300, "{counts:?}");
    assert_eq!(ids(network.client.conn()), [(0, false), (1, false)]);

    // It is used again once it works.
    network.run(Duration::from_secs(20));
    // Its window is small now.
    let counts = transfer(&mut network, 1_000_000, ms(1500), &mut |_| true);
    assert!(counts[&address(CLIENT)] > 10, "{counts:?}");
}

#[test]
fn an_abandoned_path_is_forgotten_and_makes_room() {
    let mut network = two_paths(2);
    assert_eq!(open(&mut network, 2), Err(OpenPathError::TooMany));
    let mut events = network.client.events.len();
    for round in 1..20u32 {
        // Alternately from both sides, and with data on its way.
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(100_000));
        network.run(ms(15));
        let (host, now) = if round % 2 == 0 {
            (&mut network.client, network.now)
        } else {
            (&mut network.server, network.now)
        };
        let code = Code::APPLICATION_ABANDON_PATH;
        // The first path is no exception.
        let path = PathId(round - 1);
        host.conn().abandon_path(now, path, code).unwrap();
        assert_eq!(
            host.conn().abandon_path(now, path, code),
            Err(PathError::Unknown)
        );
        assert_eq!(
            host.conn().abandon_path(now, PathId(round), code),
            Err(PathError::Last)
        );
        network.run(ms(40));
        for host in [&mut network.client, &mut network.server] {
            assert_eq!(ids(host.conn()), [(round - 1, true), (round, false)]);
        }
        network.run(Duration::from_secs(4));
        for host in [&mut network.client, &mut network.server] {
            assert_eq!(ids(host.conn()), [(round, false)]);
            let closed = PathEvent::Closed {
                id: path,
                error_code: code,
            };
            let events = path_events(&host.events);
            assert_eq!(events.iter().filter(|event| **event == closed).count(), 1);
        }
        assert_eq!(network.server.received[&id], (pattern(100_000), true));
        let new = path_events(&network.client.events[events..]);
        assert!(new.contains(&PathEvent::Available));
        events = network.client.events.len();
        // Path 0 left from socket 0, path 1 from socket 1, and so on.
        let socket = u64::from(round + 1) % 2;
        assert_eq!(open(&mut network, socket), Ok(PathId(round + 1)));
        assert_eq!(open(&mut network, 2), Err(OpenPathError::TooMany));
        network.run(ms(100));
    }
    // Nothing stays behind in the endpoints.
    for host in [&mut network.client, &mut network.server] {
        assert_eq!(host.is_lost(), None);
        assert!(host.endpoint.issued_ids() <= 2 * 5 + 1);
    }
}

#[test]
fn a_path_that_does_not_work_is_given_up() {
    let mut network = network(3);
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    let fate = &mut |packet: &mut network::Packet| packet.from != address(SECOND);
    network.run_with(Duration::from_secs(5), fate);
    let error_code = Code::PATH_UNSTABLE_OR_POOR;
    let closed = PathEvent::Closed {
        id: FIRST_PATH,
        error_code,
    };
    assert_eq!(path_events(&network.client.events), [closed]);
    // The server never saw a packet from there.
    assert_eq!(path_events(&network.server.events), []);
    assert_eq!(ids(network.client.conn()), [(0, false)]);
    assert_eq!(open(&mut network, 1), Ok(PathId(2)));
    network.run(ms(100));
    let opened = PathEvent::Opened { id: PathId(2) };
    assert!(path_events(&network.server.events).contains(&opened));
}

#[test]
fn backup_paths_carry_data_only_when_needed() {
    for by_client in [true, false] {
        let mut network = two_paths(4);
        let host = if by_client {
            &mut network.client
        } else {
            &mut network.server
        };
        let status = PathStatus::Backup;
        host.conn().set_path_status(FIRST_PATH, status).unwrap();
        network.run(ms(30));
        let (own, peer) = if by_client {
            (&mut network.client, &mut network.server)
        } else {
            (&mut network.server, &mut network.client)
        };
        assert_eq!(own.conn().paths().nth(1).unwrap().status, status);
        assert_eq!(peer.conn().paths().nth(1).unwrap().peer_status, status);
        let changed = PathEvent::StatusChanged {
            id: FIRST_PATH,
            status,
        };
        assert!(path_events(&peer.events).contains(&changed));

        let counts = transfer(&mut network, 300_000, ms(1000), &mut |_| true);
        assert!(!counts.contains_key(&address(SECOND)), "{counts:?}");
        let fate = &mut |packet: &mut network::Packet| packet.from != address(CLIENT);
        transfer(&mut network, 300_000, ms(1500), fate);

        let status = PathStatus::Available;
        let host = if by_client {
            &mut network.client
        } else {
            &mut network.server
        };
        host.conn().set_path_status(FIRST_PATH, status).unwrap();
        network.run(Duration::from_secs(10));
        let counts = transfer(&mut network, 1_000_000, ms(1500), &mut |_| true);
        assert!(counts[&address(SECOND)] > 100, "{counts:?}");
    }
}

#[test]
fn a_path_can_change_its_addresses() {
    // A NAT gives the second path another port.
    let mut network = two_paths(4);
    let rebound = "203.0.113.7:41000";
    network.client_sockets[0] = address(rebound);
    transfer(&mut network, 1_000_000, ms(1500), &mut |_| true);
    let remotes: Vec<_> = network.server.conn().paths().map(|p| p.remote).collect();
    assert_eq!(remotes, [address(CLIENT), address(rebound)]);
    // The client moves it to another socket.
    let now = network.now;
    let client = network.client.conn();
    assert!(client.move_path(now, FIRST_PATH, SocketId(2)));
    assert!(!client.move_path(now, PathId(2), SocketId(2)));
    let counts = transfer(&mut network, 1_000_000, ms(1500), &mut |_| true);
    assert!(counts[&address(THIRD)] > 10, "{counts:?}");
    let paths: Vec<_> = network.server.conn().paths().collect();
    assert_eq!((paths[1].id, paths[1].remote), (FIRST_PATH, address(THIRD)));
    assert_eq!(network.client.is_lost(), None);
}

/// RFC 10069 §3.4: a connection does not outlive its last path.
#[test]
fn the_end_of_the_last_path_is_the_end() {
    let mut network = network(4);
    let abandon = Frame::Multipath(PathFrame::Abandon {
        path: 0,
        error_code: Code::NO_ERROR,
    });
    inject(
        &mut network,
        true,
        EncryptionLevel::OneRtt,
        &frame(&abandon),
    );
    network.run(ms(100));
    for host in [&network.client, &network.server] {
        let code = match host.is_lost() {
            Some(ConnectionError::Transport(error) | ConnectionError::ClosedByPeer(error)) => {
                error.code
            }
            error => panic!("{error:?}"),
        };
        assert_eq!(code, Code::NO_VIABLE_PATH);
    }
}

/// A path that is not validated yet replaces none. If it has to, because the
/// peer abandoned the others, it gets all the time that the connection has.
#[test]
fn a_new_path_may_become_the_only_one() {
    let mut network = network(4);
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    let now = network.now;
    let client = network.client.conn();
    let result = client.abandon_path(now, PathId(0), Code::NO_ERROR);
    assert_eq!(result, Err(PathError::Last));

    let abandon = Frame::Multipath(PathFrame::Abandon {
        path: 0,
        error_code: Code::NO_ERROR,
    });
    let payload = frame(&abandon);
    inject(&mut network, false, EncryptionLevel::OneRtt, &payload);
    let fate = &mut |packet: &mut network::Packet| packet.from != address(SECOND);
    network.run_with(Duration::from_secs(5), fate);
    assert_eq!(network.client.is_lost(), None);
    network.run(Duration::from_secs(15));
    for host in [&mut network.client, &mut network.server] {
        let opened = PathEvent::Opened { id: FIRST_PATH };
        assert!(path_events(&host.events).contains(&opened));
        assert_eq!(ids(host.conn()), [(1, false)]);
    }
}

/// The error with which a server for four paths closes a connection with two.
fn error_for(payload: &[u8]) -> Option<Code> {
    let mut network = two_paths(4);
    inject(&mut network, true, EncryptionLevel::OneRtt, payload);
    network.run(ms(30));
    match network.server.is_lost() {
        Some(ConnectionError::Transport(error)) => Some(error.code),
        None => None,
        error => panic!("{error:?}"),
    }
}

#[test]
fn invalid_frames_close_the_connection() {
    let new_id = |path, sequence, retire_prior_to, byte| PathFrame::NewConnectionId {
        path,
        new: NewConnectionId {
            sequence,
            retire_prior_to,
            id: ConnectionId::new(&[byte; 8]).unwrap(),
            reset_token: ResetToken::new([byte; 16]),
        },
    };
    let status = |path, sequence| PathFrame::Status {
        path,
        sequence,
        status: PathStatus::Backup,
    };
    let abandon = |path| PathFrame::Abandon {
        path,
        error_code: Code::NO_ERROR,
    };
    let retire = |path, sequence| PathFrame::RetireConnectionId { path, sequence };
    let cids_blocked = |path, next_sequence| PathFrame::PathCidsBlocked {
        path,
        next_sequence,
    };
    let violation = Some(Code::PROTOCOL_VIOLATION);
    let too_many = Some(Code::CONNECTION_ID_LIMIT_ERROR);
    let cases = [
        (vec![abandon(3)], None),
        (vec![abandon(4)], violation),
        (vec![abandon(1 << 32)], violation),
        (vec![status(3, 0), status(3, 7), status(3, 6)], None),
        (vec![status(4, 0)], violation),
        // Path 3 has one connection ID of the client, and may have five.
        (vec![new_id(3, 1, 0, 1)], None),
        (vec![new_id(3, 1, 0, 1), new_id(2, 1, 0, 1)], violation),
        (vec![new_id(3, 0, 0, 1)], violation),
        (
            (1..6).map(|n| new_id(3, n.into(), 0, n)).collect(),
            too_many,
        ),
        (vec![new_id(4, 0, 0, 1)], violation),
        // The server has sent one connection ID for path 3.
        (vec![retire(3, 0)], None),
        (vec![retire(3, 1)], violation),
        (vec![retire(4, 0)], violation),
        (vec![PathFrame::MaxPathId(3)], None),
        (vec![PathFrame::MaxPathId(u32::MAX.into())], None),
        (vec![PathFrame::MaxPathId(2)], violation),
        (vec![PathFrame::MaxPathId(1 << 32)], violation),
        (vec![PathFrame::PathsBlocked { max: 3 }], None),
        (vec![PathFrame::PathsBlocked { max: 4 }], violation),
        (vec![cids_blocked(3, 1)], None),
        (vec![cids_blocked(3, 2)], violation),
        (vec![cids_blocked(4, 0)], violation),
        // What is about a path that is abandoned does not matter.
        (vec![abandon(1), status(1, 9), abandon(1)], None),
    ];
    for (frames, code) in cases {
        let mut payload = Vec::new();
        for path_frame in &frames {
            payload.extend(frame(&Frame::Multipath(path_frame.clone())));
        }
        assert_eq!(error_for(&payload), code, "{frames:?}");
    }
    // Acknowledgments of packets that nobody sent, on paths 1, 3 and 4.
    for path in [1, 3, 4] {
        let ack = [0x3e, path, 0x7f, 0xff, 0, 0, 0];
        assert_eq!(error_for(&ack), violation, "{path}");
    }
}

#[test]
fn frames_about_forgotten_paths_are_ignored() {
    let mut network = two_paths(4);
    let now = network.now;
    let client = network.client.conn();
    client
        .abandon_path(now, FIRST_PATH, Code::NO_ERROR)
        .unwrap();
    network.run(Duration::from_secs(5));
    assert_eq!(ids(network.server.conn()), [(0, false)]);
    let mut payload = vec![0x3e, 1, 0x7f, 0xff, 0, 0, 0];
    for path_frame in [
        PathFrame::Abandon {
            path: 1,
            error_code: Code::NO_ERROR,
        },
        PathFrame::RetireConnectionId {
            path: 1,
            sequence: 1000,
        },
        PathFrame::PathCidsBlocked {
            path: 1,
            next_sequence: 1000,
        },
        // The limit went up with the end of path 1.
        PathFrame::PathsBlocked { max: 4 },
    ] {
        payload.extend(frame(&Frame::Multipath(path_frame)));
    }
    inject(&mut network, true, EncryptionLevel::OneRtt, &payload);
    network.run(ms(100));
    assert_eq!(network.server.is_lost(), None);
    assert_eq!(ids(network.server.conn()), [(0, false)]);
}

/// Path IDs that are abandoned before they are used are replaced.
#[test]
fn a_hole_in_the_path_ids_is_no_problem() {
    let mut network = network(3);
    let unused = |network: &mut Network| {
        let client = network.client.conn().unused_path_ids();
        assert_eq!(network.server.conn().unused_path_ids(), client);
        client
    };
    assert_eq!(unused(&mut network), [1, 2]);
    let abandon = Frame::Multipath(PathFrame::Abandon {
        path: 1,
        error_code: Code::NO_ERROR,
    });
    // Each side takes it for the decision of the other one.
    for to_server in [true, false] {
        let payload = frame(&abandon);
        inject(&mut network, to_server, EncryptionLevel::OneRtt, &payload);
    }
    network.run(Duration::from_secs(5));
    assert_eq!(unused(&mut network), [2, 3]);
    assert_eq!(open(&mut network, 1), Ok(PathId(2)));
    network.run(ms(100));
    transfer(&mut network, 1_000_000, ms(1500), &mut |_| true);
}

/// Someone who sees packets sends them from elsewhere, before they arrive.
#[test]
fn copies_of_packets_take_no_path_away() {
    for is_forged in [true, false] {
        let mut network = network(4);
        let mut copies = Vec::new();
        assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
        network.run_with(ms(5), &mut |packet| {
            if packet.from == address(SECOND) {
                copies.push(packet.data.clone());
            }
            true
        });
        let mut data = copies.pop().unwrap();
        if is_forged {
            *data.last_mut().unwrap() ^= 1;
        }
        let packet = network::Packet {
            arrives: network.now,
            from: address(THIRD),
            to: address(SERVER),
            ecn: None,
            data,
        };
        network.deliver_packet(packet);
        let expected: &[_] = if is_forged {
            &[(0, false)]
        } else {
            &[(0, false), (1, false)]
        };
        assert_eq!(ids(network.server.conn()), expected);
        transfer(&mut network, 1_000_000, ms(3000), &mut |_| true);
        let remotes: Vec<_> = network.server.conn().paths().map(|p| p.remote).collect();
        assert_eq!(remotes, [address(CLIENT), address(SECOND)]);
    }
}

/// Neither if the client asks for one, nor if it does not know.
#[test]
fn a_server_without_migration_accepts_no_paths() {
    let (mut server, client) = configs(4, 4);
    server.migration = false;
    let mut network = Network::connected(server, client);
    network.client_sockets = vec![address(SECOND)];
    assert_eq!(open(&mut network, 1), Err(OpenPathError::Forbidden));

    network.client.conn().peer.disable_active_migration = false;
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    network.run(Duration::from_secs(5));
    assert_eq!(ids(network.server.conn()), [(0, false)]);
    assert_eq!(network.server.conn().unused_path_ids(), [2, 3, 4]);
    assert_eq!(ids(network.client.conn()), [(0, false)]);
}

/// The path that carries data may be unable to acknowledge packets of an
/// abandoned path when it is time to.
#[test]
fn any_path_acknowledges_packets_of_abandoned_ones() {
    let mut network = two_paths(4);
    assert_eq!(open(&mut network, 2), Ok(PathId(2)));
    network.run(ms(100));
    let now = network.now;
    let client = network.client.conn();
    let ping = frame(&Frame::Ping);
    let write = |path: &mut Connection| path.write_any(now, EncryptionLevel::OneRtt, &ping);
    let packet = network::Packet {
        arrives: now,
        from: address(THIRD),
        to: address(SERVER),
        ecn: None,
        data: client.with_path(2, write).unwrap(),
    };
    network.deliver_packet(packet);
    let abandon = PathFrame::Abandon {
        path: 2,
        error_code: Code::NO_ERROR,
    };
    let payload = frame(&Frame::Multipath(abandon));
    inject(&mut network, true, EncryptionLevel::OneRtt, &payload);

    let server = network.server.conn();
    // Path 0 cannot send, and path 1 is not known to work.
    server.path.remote_id = u64::MAX;
    server.with_path(1, |path| path.control.is_open = false);
    let now = server.closing_ack_deadline().unwrap();
    server.handle_timeout(now);
    let mut sockets = 0;
    while server.poll_transmit(now, &mut Vec::new(), 1).is_some() {
        sockets += 1;
    }
    assert!(sockets > 0);
    assert_eq!(server.closing_ack_deadline(), None);
    assert!(server.poll_timeout().unwrap() > now);
}

/// A peer may abandon a path ID that this endpoint could use but the peer does
/// not allow. To answer at once would break the peer's rule.
#[test]
fn an_answer_about_a_path_waits_until_the_peer_allows_it() {
    let (server, client) = configs(2, 4);
    let mut network = Network::connected(server, client);
    network.client_sockets = vec![address(SECOND)];
    let frames = |frames: &[PathFrame<'_>]| {
        let frames = frames
            .iter()
            .map(|new| frame(&Frame::Multipath(new.clone())));
        frames.collect::<Vec<_>>().concat()
    };
    let abandon = PathFrame::Abandon {
        path: 3,
        error_code: Code::NO_ERROR,
    };
    inject(
        &mut network,
        true,
        EncryptionLevel::OneRtt,
        &frames(&[abandon]),
    );
    network.run(Duration::from_secs(1));
    assert_eq!(network.client.is_lost(), None);
    assert!(!network.server.conn().has_multipath_frames());

    let allow = PathFrame::MaxPathId(3);
    inject(
        &mut network,
        true,
        EncryptionLevel::OneRtt,
        &frames(&[allow]),
    );
    assert!(network.server.conn().has_multipath_frames());
    let now = network.now;
    let server = network.server.conn();
    assert!(server.poll_transmit(now, &mut Vec::new(), 1).is_some());
    assert!(!server.has_multipath_frames());
}

/// The application may not look at the events for a while.
#[test]
fn changes_of_a_status_do_not_pile_up() {
    let mut network = two_paths(2);
    let count = network.server.events.len();
    let mut payload = Vec::new();
    for sequence in 10..100 {
        let is_backup = sequence % 2 == 0;
        for path in [0, 1] {
            let status = PathFrame::Status {
                path,
                sequence,
                status: if is_backup {
                    PathStatus::Backup
                } else {
                    PathStatus::Available
                },
            };
            payload.extend(frame(&Frame::Multipath(status)));
        }
    }
    let (now, client) = (network.now, network.client.conn());
    let data = client.write_any(now, EncryptionLevel::OneRtt, &payload);
    assert!(data.len() < 1500, "{}", data.len());
    let packet = network::Packet {
        arrives: now,
        from: address(CLIENT),
        to: address(SERVER),
        ecn: None,
        data,
    };
    network.deliver_packet(packet);
    assert_eq!(network.server.conn().events.len(), 2);
    network.run(ms(50));
    let status = PathStatus::Available;
    let expected = [0, 1].map(|id| PathEvent::StatusChanged {
        id: PathId(id),
        status,
    });
    assert_eq!(path_events(&network.server.events[count..]), expected);
}

#[test]
fn the_application_learns_when_to_try_again() {
    let (server, client) = configs(4, 4);
    let mut network = Network::new(server);
    network.connect(client);
    network.client_sockets = vec![address(SECOND)];
    assert_eq!(open(&mut network, 1), Err(OpenPathError::NotConfirmed));
    let end = network.now + ms(1000);
    let is_available = &mut |network: &mut Network| {
        path_events(&network.client.events).contains(&PathEvent::Available)
    };
    assert!(network.run_until(end, &mut |_| true, is_available));
    // The peer's connection IDs may take longer.
    if open(&mut network, 1) == Err(OpenPathError::NoConnectionIds) {
        network.client.events.clear();
        assert!(network.run_until(end, &mut |_| true, is_available));
        assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    }
}

#[test]
fn a_busy_socket_leaves_the_data_to_other_paths() {
    let mut network = two_paths(4);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    let now = network.now;
    let client = network.client.conn();
    client.write(id, &pattern(10_000)).unwrap();
    let mut out = Vec::new();
    let mut sockets = Vec::new();
    let mut busy = |socket| usize::from(socket != SocketId(0));
    while let Some(transmit) = client.poll_transmit_with(now, &mut out, &mut busy) {
        sockets.push(transmit.socket);
    }
    assert!(sockets.len() > 5 && sockets.iter().all(|socket| *socket == SocketId(1)));
}

/// A path may stop answering before the peer sent a connection ID for it.
#[test]
fn a_path_ends_for_want_of_connection_ids() {
    let mut network = network(4);
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    let mut is_known = |network: &mut Network| ids(network.server.conn()).len() == 2;
    let end = network.now + ms(100);
    assert!(network.run_until(end, &mut |_| true, &mut is_known));
    let forget = |path: &mut Connection| path.remote_ids = RemoteIds::unused(0);
    network.server.conn().with_path(1, forget).unwrap();
    let fate = &mut |packet: &mut network::Packet| packet.from != address(SECOND);
    network.run_with(Duration::from_secs(5), fate);
    let closed = PathEvent::Closed {
        id: FIRST_PATH,
        error_code: Code::NO_CID_AVAILABLE_FOR_PATH,
    };
    assert_eq!(path_events(&network.server.events), [closed]);
}

/// What a silent path had on its way goes to another one, except for tokens.
#[test]
fn a_silent_path_repeats_no_token() {
    let mut network = two_paths(4);
    let tokens = |network: &mut Network| {
        let server = network.server.conn();
        let count = |path: &mut Connection| {
            let is_token = |frame: &&SentFrame| matches!(frame, SentFrame::NewToken);
            path.recovery.frames_from(0).filter(is_token).count()
        };
        [0, 1].map(|id| server.with_path(id, count).unwrap())
    };
    let server = network.server.conn();
    server.tokens_pending = 1;
    let id = server.open(Dir::Uni).unwrap();
    network.server.send(id, pattern(100));
    network.run_with(ms(1), &mut |packet| packet.to == address(SERVER));
    assert_eq!(tokens(&mut network), [1, 0]);
    let path_0_is_silent = &mut |packet: &mut network::Packet| packet.to != address(CLIENT);
    let count = network.client.events.len();
    network.run_with(ms(300), path_0_is_silent);
    assert_eq!(network.client.received[&id], (pattern(100), true));
    assert_eq!(network.server.conn().tokens_pending, 0);
    let new = &network.client.events[count..];
    assert!(!new.iter().any(|event| matches!(event, Event::NewToken(_))));
}

/// Loss, reordering, key updates, new connection IDs, and paths that come and
/// go: all data still arrives, and nothing breaks.
#[test]
fn paths_come_and_go_on_a_bad_network() {
    for seed in 0..12 {
        let mut random = seed * 7919 + 1;
        let mut next = move |max: u64| {
            random = u64::wrapping_mul(random, 6_364_136_223_846_793_005).wrapping_add(1);
            (random >> 33) % max
        };
        let mut network = two_paths(3);
        let up = network.client.conn().open(Dir::Bidi).unwrap();
        let down = network.server.conn().open(Dir::Uni).unwrap();
        network.client.send(up, pattern(1_500_000));
        network.server.send(down, pattern(1_500_000));
        for _ in 0..60 {
            let (now, socket) = (network.now, next(3));
            let host = if next(2) == 0 {
                &mut network.client
            } else {
                &mut network.server
            };
            match next(6) {
                0 | 1 => {
                    let _ = open(&mut network, socket);
                }
                // If both sides abandon a path at a time, none may be left.
                2 => {
                    let host = if seed % 2 == 0 {
                        &mut network.client
                    } else {
                        &mut network.server
                    };
                    let paths: Vec<_> = host.conn().paths().collect();
                    let id = paths[next(paths.len() as u64) as usize].id;
                    let _ = host.conn().abandon_path(now, id, Code::NO_ERROR);
                }
                3 => {
                    host.conn().update_keys(now);
                }
                4 => {
                    let handle = *host.connections.keys().next().unwrap();
                    let event = host.endpoint.renew_ids(handle).unwrap();
                    host.conn().handle_event(now, event);
                }
                _ => {
                    let id = host.conn().paths().last().unwrap().id;
                    let _ = host.conn().set_path_status(id, PathStatus::Backup);
                }
            }
            network.run_with(ms(20 + next(100)), &mut |packet| {
                packet.arrives += ms(next(15));
                next(100) >= 3
            });
            for host in [&network.client, &network.server] {
                assert_eq!(host.is_lost(), None, "seed {seed}");
            }
        }
        network.run(Duration::from_secs(20));
        assert!(network.server.received[&up] == (pattern(1_500_000), true));
        assert!(network.client.received[&down] == (pattern(1_500_000), true));
        for host in [&mut network.client, &mut network.server] {
            let open = host.conn().paths().filter(|path| !path.is_closing);
            assert!((1..=3).contains(&open.count()));
        }
    }
}
