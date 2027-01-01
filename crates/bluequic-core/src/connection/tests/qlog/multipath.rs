//! Several paths (RFC 10069) in the logs.

use super::super::multipath::{SECOND, configs, open};
use super::packets::{extra, frames};
use super::paths::steps;
use super::*;
use crate::{PathId, TransportErrorCode};

/// Two endpoints that permit several paths, and two sockets of the client.
fn connected(config: &Config) -> Network {
    let (server, client) = configs(4, 4);
    let mut network = network(server, config);
    network.client_sockets = vec![address(SECOND)];
    network.connect(client);
    network.run(ms(200));
    network
}

/// Two endpoints with two paths in use that log everything since then.
fn two_paths(config: &Config) -> Network {
    let mut network = connected(config);
    let _ = both(&mut network);
    open(&mut network, 1).unwrap();
    network.run(ms(100));
    network
}

/// The events of a kind that are about the second path.
fn second<'a>(log: &'a [Json], name: &str) -> Vec<&'a Json> {
    let all = data(log, name).into_iter();
    all.filter(|data| data.get("tuple").is_some_and(|tuple| tuple.text() == "1"))
        .collect()
}

/// Checks that events are only about tuples that have an ID at that time.
/// Returns the tuples of the events with this name.
pub(super) fn tuples<'a>(log: &'a [Json], name: &str) -> Vec<&'a str> {
    let (mut known, mut found) = (vec![""], Vec::new());
    for event in log.iter().filter(|event| event.get("name").is_some()) {
        let data = &event["data"];
        if event["name"].text() == "quic:tuple_assigned" {
            let id = data["tuple_id"].text();
            known.retain(|known| *known != id);
            known.extend(data.get("tuple_remote").map(|_| id));
            continue;
        }
        let tuple = data.get("tuple").map(Json::text);
        assert!(tuple.is_none_or(|id| known.contains(&id)), "{event:?}");
        if event["name"].text() == name {
            found.push(tuple.unwrap_or_default());
        }
    }
    found
}

fn numbers(packets: &[&Json]) -> Vec<u64> {
    let numbers = packets
        .iter()
        .map(|packet| &packet["header"]["packet_number"]);
    numbers.map(|number| number.number() as u64).collect()
}

#[test]
fn events_name_the_path_they_are_about() {
    let mut network = two_paths(&extra());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(200_000));
    network.run(ms(1000));
    let logs = both(&mut network);
    for log in &logs {
        let tuples = data(log, "quic:tuple_assigned");
        let [tuple] = tuples[..] else {
            panic!("{tuples:?}");
        };
        assert_eq!(tuple["tuple_id"].text(), "1");
        assert_eq!(tuple["path_id"].number(), 1.0);
        for name in [
            "quic:packet_sent",
            "quic:packet_received",
            "quic:packets_acked",
            "quic:recovery_metrics_updated",
            "quic:congestion_state_updated",
        ] {
            assert!(!second(log, name).is_empty(), "{name}");
        }
        // The first path goes on without a name.
        let metrics = data(log, "quic:recovery_metrics_updated");
        assert!(metrics.iter().any(|metrics| metrics.get("tuple").is_none()));
    }
    // Each path has packet numbers of its own, which start low.
    for (from, to) in [(&logs[0], &logs[1]), (&logs[1], &logs[0])] {
        let sent = numbers(&second(from, "quic:packet_sent"));
        assert!(sent[0] < 3 && sent.is_sorted());
        assert_eq!(sent, numbers(&second(to, "quic:packet_received")));
        let acked = second(from, "quic:packets_acked");
        let acked = acked.iter().flat_map(|e| e["packet_numbers"].array());
        for number in acked {
            assert!(sent.contains(&(number.number() as u64)));
        }
    }
}

/// The tuple of the handshake is gone then.
#[test]
fn events_follow_a_path_to_its_new_tuple() {
    let mut network = network(server_config(), &extra());
    network.client_sockets = vec![address(SECOND)];
    network.connect(client_config());
    network.run(ms(200));
    let now = network.now;
    let client = network.client.conn();
    assert!(client.change_local_address(now, SocketId(1)));
    let id = client.open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(50_000));
    network.run(ms(3000));
    for log in both(&mut network) {
        for name in ["quic:packets_acked", "quic:recovery_metrics_updated"] {
            let tuples = tuples(&log, name);
            assert_eq!(tuples.first(), Some(&""));
            assert_eq!(tuples.last(), Some(&"1"), "{name}");
        }
    }
}

#[test]
fn an_abandoned_path_loses_its_tuple() {
    let mut network = two_paths(&Config::default());
    let _ = both(&mut network);
    let now = network.now;
    let code = TransportErrorCode::NO_ERROR;
    let client = network.client.conn();
    client.abandon_path(now, PathId(1), code).unwrap();
    network.run(ms(3000));
    for log in both(&mut network) {
        let tuples = data(&log, "quic:tuple_assigned");
        let [tuple] = tuples[..] else {
            panic!("{tuples:?}");
        };
        assert_eq!(tuple["tuple_id"].text(), "1");
        assert!(tuple.get("tuple_remote").is_none());
    }
}

/// qlog has no names for these frames, but what they say is there. Only the
/// stateless reset token of a PATH_NEW_CONNECTION_ID frame is not.
#[test]
fn frames_of_paths_are_logged_as_bytes() {
    for tokens in [false, true] {
        let mut network = connected(&Config {
            tokens,
            ..Config::default()
        });
        open(&mut network, 1).unwrap();
        network.run(ms(200));
        let [client, _] = both(&mut network);
        let received = data(&client, "quic:packet_received");
        let unknown = frames(&received, "unknown");
        let of = |ty: u64| {
            let is_it = |frame: &&&Json| frame["frame_type_value"].number() as u64 == ty;
            *unknown.iter().find(is_it).unwrap()
        };
        // A PATH_ACK frame with ECN counts.
        assert!(of(0x3f)["raw"]["data"].text().starts_with("3f"));
        let id = &of(0x3e78)["raw"];
        assert!(id["length"].number() > 16.0);
        assert_eq!(id.get("data").is_some(), tokens);
    }
}

/// A further path is no migration, but it is validated, and its datagrams grow.
#[test]
fn a_path_is_logged_from_its_start_to_its_end() {
    let mut network = two_paths(&extra());
    let now = network.now;
    let code = TransportErrorCode::NO_ERROR;
    let client = network.client.conn();
    client.abandon_path(now, PathId(1), code).unwrap();
    network.run(ms(30));
    // The same addresses again, while the first path there is not forgotten.
    assert_eq!(open(&mut network, 1), Ok(PathId(2)));
    network.run(ms(100));
    let logs = both(&mut network);
    for log in &logs {
        let expected = [
            "validation started 1",
            "validation succeeded 1",
            "validation started 2",
            "validation succeeded 2",
        ];
        assert_eq!(steps(log), expected);
        let tuples = data(log, "quic:tuple_assigned");
        let tuples: Vec<_> = tuples
            .iter()
            .map(|tuple| {
                let path = tuple.get("path_id").map(Json::number);
                (tuple["tuple_id"].text(), path)
            })
            .collect();
        assert_eq!(tuples, [("1", Some(1.0)), ("2", Some(2.0))]);

        let mtus = second(log, "quic:mtu_updated");
        let mtus: Vec<_> = mtus.iter().map(|mtu| mtu["new"].number()).collect();
        assert_eq!(mtus, [1200.0, 1452.0]);
        let timers = second(log, "quic:timer_updated");
        assert!(timers.iter().all(|timer| timer["timer_id"].number() == 1.0));
        for ty in ["pto", "path_validation"] {
            let mut of = timers.iter().filter(|t| t["timer_type"].text() == ty);
            assert!(of.any(|timer| timer["event_type"].text() == "set"), "{ty}");
            // None is left.
            let last = of.next_back().unwrap();
            assert_eq!(last["event_type"].text(), "cancelled", "{ty}");
        }
    }
}

#[test]
fn a_validation_ends_with_its_path() {
    let mut network = connected(&extra());
    let _ = both(&mut network);
    open(&mut network, 1).unwrap();
    network.run_with(ms(10), &mut |packet| packet.from != address(SECOND));
    let now = network.now;
    let client = network.client.conn();
    let code = TransportErrorCode::NO_ERROR;
    client.abandon_path(now, PathId(1), code).unwrap();
    let log = records(&take(client));
    let expected = ["validation started 1", "validation abandoned 1"];
    assert_eq!(steps(&log), expected);
}

/// The same for a path that moves.
#[test]
fn a_migration_ends_with_its_path() {
    let mut network = two_paths(&extra());
    let now = network.now;
    let client = network.client.conn();
    assert!(client.move_path(now, PathId(1), SocketId(2)));
    while client.poll_transmit(now, &mut Vec::new(), 1).is_some() {}
    let code = TransportErrorCode::NO_ERROR;
    client.abandon_path(now, PathId(1), code).unwrap();
    let log = records(&take(client));
    let expected = [
        "validation started 1",
        "validation succeeded 1",
        "migration started 2",
        "validation started 2",
        "validation abandoned 2",
        "migration abandoned 2",
    ];
    assert_eq!(steps(&log), expected);
}

#[test]
fn one_path_that_can_send_is_enough() {
    let mut network = two_paths(&extra());
    let now = network.now;
    let client = network.client.conn();
    take(client);
    let id = client.open(Dir::Bidi).unwrap();
    client.write(id, b"abc").unwrap();
    let blocked = |client: &mut Connection| {
        client.log_start(now);
        client.log_changes();
        let log = records(&take(client));
        let updates = data(&log, "quic:connection_data_blocked_updated");
        let reasons = updates.iter().map(|update| update["reason"].text());
        reasons.map(String::from).collect::<Vec<_>>()
    };
    client.paced_until = Some(now + ms(1));
    assert!(blocked(client).is_empty());
    client.with_path(1, |path| path.paced_until = Some(now + ms(1)));
    assert_eq!(blocked(client), ["pacing"]);
}
