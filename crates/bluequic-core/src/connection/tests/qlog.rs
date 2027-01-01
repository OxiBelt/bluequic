//! The logs of connections.

use alloc::string::String;

use super::*;
use crate::qlog::{Config, Importance};
use crate::types::{Side, Version};

#[cfg(all(feature = "ack-frequency", feature = "extended-key-update"))]
mod extensions;
mod multipath;
mod packets;
mod paths;
mod records;
mod streams;
mod versions;

use records::{Json, records};

/// A network whose endpoints log.
fn network(server: ServerConfig, config: &Config) -> Network {
    let endpoint = |seed| {
        let mut endpoint = endpoint_config(seed);
        endpoint.qlog = Some(config.clone());
        endpoint
    };
    Network::with(endpoint(1), endpoint(2), Some(server))
}

fn take(connection: &mut Connection) -> Vec<u8> {
    let mut log = Vec::new();
    connection.take_qlog(&mut log);
    log
}

/// The records of the client and the server.
fn both(network: &mut Network) -> [Vec<Json>; 2] {
    [&mut network.client, &mut network.server].map(|host| records(&take(host.conn())))
}

/// The data of all events with this name.
fn data<'a>(records: &'a [Json], name: &str) -> Vec<&'a Json> {
    let events = records.iter().filter(|record| record.get("time").is_some());
    let named = events.filter(|event| event["name"].text() == name);
    named.map(|event| &event["data"]).collect()
}

fn states(records: &[Json]) -> Vec<&str> {
    let updates = data(records, "quic:connection_state_updated");
    let mut old = None;
    for update in &updates {
        assert_eq!(update.get("old").map(Json::text), old);
        old = Some(update["new"].text());
    }
    updates.iter().map(|update| update["new"].text()).collect()
}

#[test]
fn both_sides_log_a_connection_from_start_to_end() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.run(ms(200));
    let now = network.now;
    network
        .client
        .conn()
        .close(now, VarInt::from_u32(7), b"done \"\n\xff");
    network.run(ms(50));

    let logs = both(&mut network);
    let groups = logs.each_ref().map(|log| {
        let trace = &log[0]["trace"];
        trace["common_fields"]["group_id"].text()
    });
    assert_eq!(groups[0], groups[1]);
    assert_eq!(groups[0].len(), 16);
    for (log, side) in logs.iter().zip(["client", "server"]) {
        assert_eq!(log[0]["trace"]["vantage_point"]["type"].text(), side);
        let times = log[1..].iter().map(|event| event["time"].number());
        assert!(times.is_sorted());

        let [started] = data(log, "quic:connection_started")[..] else {
            panic!("{log:?}");
        };
        assert_eq!(started["local"]["connection_ids"].array().len(), 1);
        let versions = data(log, "quic:version_information");
        assert_eq!(versions[0]["chosen_version"]["name"].text(), "v1");
        let initiators = data(log, "quic:parameters_set");
        let initiators = initiators.iter().map(|set| set["initiator"].text());
        assert_eq!(initiators.collect::<Vec<_>>(), ["local", "remote"]);
    }

    // What one side declares, the other learns.
    let [client, server] = &logs;
    let parameters = |log: &[Json], index: usize| {
        let Json::Object(mut fields) = data(log, "quic:parameters_set")[index].clone() else {
            panic!("{log:?}");
        };
        fields.retain(|(name, _)| name != "initiator");
        fields
    };
    assert_eq!(parameters(client, 0), parameters(server, 1));
    assert_eq!(parameters(server, 0), parameters(client, 1));
    assert!(parameters(client, 0).len() > 10);

    let handshake = [
        "attempted",
        "handshake_started",
        "handshake_complete",
        "handshake_confirmed",
    ];
    assert_eq!(states(client), [&handshake[..], &["closing"]].concat());
    assert_eq!(states(server), [&handshake[..], &["draining"]].concat());
    for (log, initiator) in [(client, "local"), (server, "remote")] {
        let [closed] = data(log, "quic:connection_closed")[..] else {
            panic!("{log:?}");
        };
        assert_eq!(closed["initiator"].text(), initiator);
        assert_eq!(closed["application_error"].text(), "unknown");
        assert_eq!(closed["error_code"].number(), 7.0);
        assert_eq!(closed["reason"].text(), "done \"\n\u{fffd}");
    }

    // The end comes later.
    let client = &mut network.client;
    let mut connection = client.connections.pop_first().unwrap().1;
    while let Some(at) = connection.poll_timeout() {
        connection.handle_timeout(at);
    }
    let rest = records(&take(&mut connection));
    let last = &data(&rest, "quic:connection_state_updated")[0]["new"];
    assert_eq!(last.text(), "closed");
}

#[test]
fn connections_log_only_if_told_to() {
    let mut network = Network::connected(server_config(), client_config());
    let now = network.now;
    let connection = network.client.conn();
    assert!(connection.qlog(now).is_none());
    assert_eq!(connection.qlog_file_name(), None);
    assert!(take(connection).is_empty());
}

#[test]
fn a_stopped_log_stays_empty() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.client.conn().stop_qlog();
    network.run(ms(200));
    let client = network.client.conn();
    assert_eq!(client.qlog_file_name(), None);
    assert!(take(client).is_empty());
    assert!(!take(network.server.conn()).is_empty());
}

fn text(log: &[u8]) -> String {
    String::from_utf8(log.to_vec()).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().map(|byte| alloc::format!("{byte:02x}"));
    digits.collect()
}

/// Main schema §14: a log does not hold more secrets than wanted.
#[test]
fn addresses_and_tokens_are_logged_only_on_request() {
    let config = |logs| Config {
        addresses: logs,
        tokens: logs,
        ..Config::default()
    };
    for logs in [false, true] {
        let mut server = server_config();
        server.preferred_address.0 = Some("203.0.113.7:4433".parse().unwrap());
        let mut network = network(server, &config(logs));
        network.connect(client_config());
        network.run(ms(200));
        let peer = &network.client.conn().peer;
        let preferred = peer.preferred_address.as_ref().unwrap();
        let tokens = [
            peer.stateless_reset_token.unwrap(),
            preferred.stateless_reset_token,
        ];
        let [token, preferred] = tokens.map(|token| hex(token.as_bytes()));
        for host in [&mut network.client, &mut network.server] {
            let log = take(host.conn());
            let started = &data(&records(&log), "quic:connection_started")[0]["remote"].clone();
            assert_eq!(started.get("address_v4").is_some(), logs);
            let log = text(&log);
            for secret in [&*token, &*preferred, "203.0.113.7"] {
                assert_eq!(log.contains(secret), logs, "{secret} in {log}");
            }
        }
    }
}

/// The group is the ID of the client's first packet, also after a Retry, so
/// that the logs of both sides match.
#[test]
fn a_retry_does_not_part_the_logs() {
    let mut network = network(server_config(), &Config::default());
    network.server.decision = Decision::Retry;
    network.connect(client_config());
    network.run(ms(200));
    let names = [&mut network.client, &mut network.server]
        .map(|host| String::from(host.conn().qlog_file_name().unwrap()));
    let [client, server] = both(&mut network);
    let group = client[0]["trace"]["common_fields"]["group_id"].text();
    let other = server[0]["trace"]["common_fields"]["group_id"].text();
    assert_eq!(group, other);
    for (name, side) in names.iter().zip([Side::Client, Side::Server]) {
        let side = if side.is_client() { "client" } else { "server" };
        let start = alloc::format!("{group}_{side}_");
        let random = name.strip_prefix(&*start).unwrap();
        assert_eq!(random.len(), "0123456789abcdef.sqlog".len());
        assert!(random.ends_with(".sqlog"));
    }
}

#[test]
fn the_end_of_a_connection_has_a_reason() {
    // The peer is gone.
    let mut lonely = network(server_config(), &Config::default());
    lonely.connect(client_config());
    let mut connection = lonely.client.connections.pop_first().unwrap().1;
    while let Some(at) = connection.poll_timeout() {
        connection.handle_timeout(at);
        while connection.poll_transmit(at, &mut Vec::new(), 1).is_some() {}
    }
    let log = records(&take(&mut connection));
    let closed = data(&log, "quic:connection_closed");
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0]["trigger"].text(), "idle_timeout");
    assert_eq!(states(&log), ["attempted", "closed"]);

    // The server refuses.
    let mut refused = network(server_config(), &Config::default());
    refused.server.decision = Decision::Refuse;
    refused.connect(client_config());
    refused.run(ms(30));
    let log = records(&take(refused.client.conn()));
    let closed = data(&log, "quic:connection_closed");
    assert_eq!(closed[0]["connection_error"].text(), "connection_refused");
    assert_eq!(closed[0]["initiator"].text(), "remote");
    assert_eq!(closed[0]["trigger"].text(), "error");
}

/// A client that has sent its first packet, and that logs.
fn lonely_client(config: &Config) -> Connection {
    let mut network = network(server_config(), config);
    network.connect(client_config());
    network.run(ms(1));
    network.client.connections.pop_first().unwrap().1
}

#[test]
fn every_end_has_its_own_description() {
    type End = fn(&mut Connection, Instant);
    type Fields = &'static [(&'static str, &'static str)];
    let ends: [(End, &str, Fields); 7] = [
        (
            |c, now| {
                c.fail(
                    now,
                    TransportError::new(TransportErrorCode::crypto(120), ""),
                )
            },
            "closing",
            &[
                ("initiator", "local"),
                ("connection_error", "crypto_error_0x178"),
                ("trigger", "error"),
            ],
        ),
        (
            |c, now| {
                let error = TransportError::new(TransportErrorCode::NO_ERROR, "bye");
                c.on_close(now, ConnectionError::ClosedByPeer(error));
            },
            "draining",
            &[
                ("initiator", "remote"),
                ("connection_error", "no_error"),
                ("reason", "bye"),
                ("trigger", "unspecified"),
            ],
        ),
        (
            |c, now| {
                let code = TransportErrorCode::from_u64((1 << 62) - 1).unwrap();
                let error = TransportError::new(code, "");
                c.on_close(now, ConnectionError::ClosedByPeer(error));
            },
            "draining",
            &[
                ("connection_error", "unknown"),
                ("error_code", "4611686018427387903"),
                ("trigger", "error"),
            ],
        ),
        (
            |c, now| c.on_reset(now),
            "draining",
            &[("initiator", "remote"), ("trigger", "stateless_reset")],
        ),
        // The only path failed, long before the idle timeout.
        (
            |c, _| c.abandon(ConnectionError::TimedOut),
            "closed",
            &[("initiator", "local"), ("trigger", "aborted")],
        ),
        (
            |c, _| {
                let supported = vec![Version(0x0a0a_0a0a), Version(0xff00_0022)];
                c.abandon(ConnectionError::VersionMismatch { supported });
            },
            "closed",
            &[("initiator", "local"), ("trigger", "version_mismatch")],
        ),
        (
            |c, now| c.close(now, VarInt::from_u32(1), b""),
            "closing",
            &[
                ("initiator", "local"),
                ("application_error", "unknown"),
                ("trigger", "application"),
            ],
        ),
    ];
    for (end, state, expected) in ends {
        let mut connection = lonely_client(&Config::default());
        let now = Instant::from_origin(ms(1002));
        end(&mut connection, now);
        // What the caller does next writes the state.
        connection.poll_transmit(now, &mut Vec::new(), 1);
        let log = records(&take(&mut connection));
        let closed = data(&log, "quic:connection_closed");
        assert_eq!(closed.len(), 1, "{expected:?}");
        for (field, value) in expected {
            assert_eq!(closed[0][*field].text(), *value, "{expected:?}");
        }
        assert_eq!(states(&log), ["attempted", state], "{expected:?}");
        let versions = data(&log, "quic:version_information");
        assert_eq!(versions.len() > 1, expected[1].1 == "version_mismatch");
        if let Some(second) = versions.get(1) {
            let server = second["server_versions"].array();
            assert_eq!(server[0]["name"].text(), "reserved");
            assert_eq!(server[1]["value"].text(), "ff000022");
        }
    }
}

/// The schema does not name the codes of RFC 10069.
#[test]
fn codes_of_extensions_are_logged_as_numbers() {
    let mut connection = lonely_client(&Config::default());
    let error = TransportError::new(TransportErrorCode::PATH_UNSTABLE_OR_POOR, "");
    connection.on_close(
        Instant::from_origin(ms(1002)),
        ConnectionError::ClosedByPeer(error),
    );
    let log = records(&take(&mut connection));
    let closed = data(&log, "quic:connection_closed")[0];
    assert_eq!(closed["connection_error"].text(), "unknown");
    let code = TransportErrorCode::PATH_UNSTABLE_OR_POOR.into_u64();
    assert_eq!(closed["error_code"].number() as u64, code);
}

/// What is wrong with the parameters of the peer can be seen in the log.
#[test]
fn refused_parameters_are_logged() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.client.conn().original_dst_id = ConnectionId::EMPTY;
    network.run(ms(50));
    let log = records(&take(network.client.conn()));
    let sets = data(&log, "quic:parameters_set");
    assert_eq!(sets.len(), 2);
    assert!(sets[1].get("original_destination_connection_id").is_some());
    let closed = data(&log, "quic:connection_closed");
    let error = closed[0]["connection_error"].text();
    assert_eq!(error, "transport_parameter_error");
}

#[test]
fn less_important_events_can_be_left_out() {
    let mut connection = lonely_client(&Config {
        importance: Importance::Core,
        ..Config::default()
    });
    let log = records(&take(&mut connection));
    assert!(data(&log, "quic:connection_state_updated").is_empty());
    assert!(data(&log, "quic:connection_started").is_empty());
    assert_eq!(data(&log, "quic:parameters_set").len(), 1);
}

#[test]
fn a_resumed_connection_tells_what_it_remembers() {
    let (server, client, _) = handshake::zero_rtt_configs();
    let mut network = network(server, &Config::default());
    network.connect(client);
    network.run(ms(200));
    let [client, server] = both(&mut network);
    let restored = data(&client, "quic:parameters_restored");
    assert_eq!(restored.len(), 1);
    assert!(restored[0]["initial_max_data"].number() > 0.0);
    assert!(data(&server, "quic:parameters_restored").is_empty());
}

#[test]
fn other_layers_add_their_events() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    network.run(ms(200));
    let now = network.now;
    let connection = network.client.conn();
    let trace = connection.qlog(now).unwrap();
    assert!(!trace.logs(Importance::Extra));
    trace.event("own:happened", Importance::Core, |data| {
        data.field("count", 3u8);
    });
    let log = records(&take(connection));
    let last = log.last().unwrap();
    assert_eq!(last["name"].text(), "own:happened");
    assert_eq!(last["time"].number(), 200.0);
}

/// Nobody takes the records, and still they do not pile up.
#[test]
fn a_log_that_nobody_takes_stays_small() {
    let config = Config {
        max_buffer: 1000,
        ..Config::default()
    };
    let mut network = network(server_config(), &config);
    network.connect(client_config());
    network.run(ms(200));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(500_000));
    network.run(ms(5000));
    assert!(network.server.received[&id].1);
    let now = network.now;
    let capacity = network.client.conn().qlog(now).unwrap().capacity();
    assert!(capacity <= 4000, "{capacity}");
    let log = take(network.client.conn());
    assert!(log.len() < 1200, "{}", log.len());
    let log = records(&log);
    let last = log.last().unwrap();
    assert_eq!(last["name"].text(), "loglevel:warning");
}
