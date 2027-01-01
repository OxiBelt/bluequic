//! Events of paths and timers.

use alloc::collections::BTreeSet;

use super::multipath::tuples;
use super::*;

/// The steps of migrations and validations, each with its tuple.
pub(super) fn steps(log: &[Json]) -> Vec<String> {
    tuples(log, "quic:timer_updated");
    let events = log.iter().filter_map(|event| {
        let what = match event.get("name")?.text() {
            "quic:migration_state_updated" => "migration",
            "quic:tuple_validation_updated" => "validation",
            _ => return None,
        };
        let data = &event["data"];
        let new = data["new"].text().trim_start_matches("migration_");
        let old = data.get("old").map(Json::text);
        assert_eq!(old.is_none(), new == "started");
        let tuple = data.get("tuple").map(Json::text).unwrap_or("0");
        Some(alloc::format!("{what} {new} {tuple}"))
    });
    events.collect()
}

fn connected() -> Network {
    let config = Config {
        importance: Importance::Extra,
        ..Config::default()
    };
    let mut network = network(server_config(), &config);
    network.connect(client_config());
    network.run(ms(200));
    let logs = both(&mut network);
    assert!(logs.iter().all(|log| steps(log).is_empty()));
    network
}

#[test]
fn a_migration_is_logged_from_both_sides() {
    let mut network = connected();
    network.client_sockets = vec![address("192.0.2.1:50001")];
    let now = network.now;
    let client = network.client.conn();
    assert!(client.change_local_address(now, SocketId(1)));
    client.ping();
    network.run(ms(5000));
    let [client, server] = both(&mut network);
    let expected = [
        "migration started 1",
        "validation started 1",
        "validation succeeded 1",
        "migration complete 1",
    ];
    assert_eq!(steps(&client), expected);
    let mut steps = steps(&server);
    // Meanwhile it asks whether the client is still at the old address.
    let old = steps.extract_if(.., |step| step.ends_with('0'));
    let old: Vec<_> = old.collect();
    assert_eq!(old, ["validation started 0", "validation failed 0"]);
    assert_eq!(steps, expected);

    // The size of datagrams is found anew.
    let mtus = data(&client, "quic:mtu_updated");
    let mtus = mtus.iter().map(|mtu| {
        let is_done = matches!(mtu["done"], Json::Bool(true));
        (mtu["old"].number(), mtu["new"].number(), is_done)
    });
    let mtus: Vec<_> = mtus.collect();
    assert_eq!(mtus, [(1452.0, 1200.0, false), (1200.0, 1452.0, true)]);
}

/// RFC 9000 §9.3.2.
#[test]
fn a_migration_that_someone_else_made_is_abandoned() {
    let mut network = connected();
    network.client.conn().ping();
    let victim = address("203.0.113.9:99");
    network.run_with(ms(300), &mut |packet| {
        if packet.from == address(CLIENT) {
            packet.from = victim;
        }
        packet.to != victim
    });
    // If the client were to go on, the server would be back at once.
    network.run_with(ms(5000), &mut |packet| packet.from != address(CLIENT));
    let server = network.server.conn();
    assert_eq!(server.remote_address(), address(CLIENT));
    let steps = steps(&records(&take(server)));
    let steps: Vec<_> = steps.iter().filter(|step| step.ends_with('1')).collect();
    let expected = [
        "migration started 1",
        "validation started 1",
        "validation failed 1",
        "migration abandoned 1",
    ];
    assert_eq!(steps, expected);
}

/// Timers expire when they were said to, and not without having been set.
#[test]
fn timers_are_set_before_they_expire() {
    let mut network = connected();
    // The second packet shows that the first one is late, not yet lost.
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(2500));
    let mut is_first = true;
    network.run_with(ms(500), &mut |_| !core::mem::take(&mut is_first));
    assert_eq!(network.server.received[&id], (pattern(2500), true));
    let mut client = network.client.connections.pop_first().unwrap().1;
    // Nothing arrives any more.
    client.ping();
    let (mut now, mut out) = (network.now, Vec::new());
    while !client.is_closed() {
        while client.poll_transmit(now, &mut out, 1).is_some() {}
        now = client.poll_timeout().unwrap();
        client.handle_timeout(now);
    }
    // The records start with those of the handshake, which were taken.
    let log = records(&take(&mut client));
    let mut timers = BTreeMap::new();
    let mut expired = BTreeSet::new();
    for event in &log {
        if event["name"].text() != "quic:timer_updated" {
            continue;
        }
        let (now, data) = (event["time"].number(), &event["data"]);
        let ty = data["timer_type"].text();
        let space = data.get("packet_number_space").map(Json::text);
        match data["event_type"].text() {
            "set" => {
                timers.insert((ty, space), now + data["delta"].number());
            }
            event => {
                let at = timers.remove(&(ty, space));
                if event == "expired" {
                    assert!(at.is_some_and(|at| at <= now + 0.001), "{ty} {at:?} {now}");
                    expired.insert(ty);
                } else {
                    assert_eq!(event, "cancelled");
                }
            }
        }
    }
    assert_eq!(
        expired.into_iter().collect::<Vec<_>>(),
        ["ack", "idle_timeout", "pto"]
    );
    assert!(timers.is_empty(), "{timers:?}");
}
