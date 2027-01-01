//! Versions of QUIC in the logs.

use super::packets::keys;
use super::*;
use crate::config::ServerVersions;

const V1: Version = Version::V1;
const V2: Version = Version::V2;

/// A connection of a client that has both versions, starts in the first and
/// prefers the second.
fn logs(server: &[Version]) -> [Vec<Json>; 2] {
    let mut config = server_config();
    config.versions = ServerVersions::new(server);
    let mut network = network(config, &Config::default());
    let mut config = client_config();
    config.versions = vec![V2, V1];
    config.first_version = V1;
    network.connect(config);
    network.run(ms(200));
    assert_eq!(network.client.conn().version(), V2);
    both(&mut network)
}

fn names(versions: &Json) -> Vec<&str> {
    let versions = versions.array().iter();
    versions.map(|version| version["name"].text()).collect()
}

/// What the client declares to choose, and the server.
fn declared(log: &[Json], initiator: &str) -> Vec<String> {
    let sets = data(log, "quic:parameters_set").into_iter();
    let sets = sets.filter(|set| set["initiator"].text() == initiator);
    sets.map(|set| {
        let chosen = &set["version_information"]["chosen_version"];
        chosen["name"].text().into()
    })
    .collect()
}

#[test]
fn a_compatible_version_is_logged_when_it_is_known() {
    let [client, server] = logs(&[V2, V1]);
    let [first, changed] = data(&client, "quic:version_information")[..] else {
        panic!("{client:?}");
    };
    assert_eq!(names(&first["client_versions"]), ["v2", "v1"]);
    assert_eq!(first["chosen_version"]["name"].text(), "v1");
    assert_eq!(changed["chosen_version"]["name"].text(), "v2");

    let [accepted] = data(&server, "quic:version_information")[..] else {
        panic!("{server:?}");
    };
    assert_eq!(names(&accepted["server_versions"]), ["v2", "v1"]);
    assert_eq!(accepted["chosen_version"]["name"].text(), "v2");
    for (log, own) in [(&client, "v1"), (&server, "v2")] {
        assert_eq!(declared(log, "local"), [own]);
    }
    assert_eq!(declared(&client, "remote"), ["v2"]);
    // Each version has Initial keys of its own, and all of them go at once.
    for log in [&client, &server] {
        let initial = keys(log).into_iter().filter(|key| key.contains("initial"));
        let signs: String = initial.filter_map(|key| key.chars().next()).collect();
        assert_eq!(signs, "++++--");
    }
}

#[test]
fn a_second_attempt_goes_on_in_the_same_log() {
    let [client, server] = logs(&[V2]);
    assert!(client[0].get("trace").is_some());
    let [first, second] = data(&client, "quic:version_information")[..] else {
        panic!("{client:?}");
    };
    assert_eq!(first["chosen_version"]["name"].text(), "v1");
    assert_eq!(second["chosen_version"]["name"].text(), "v2");
    assert_eq!(names(&second["client_versions"]), ["v2", "v1"]);
    assert_eq!(names(&second["server_versions"]), ["reserved", "v2"]);
    assert_eq!(declared(&client, "local"), ["v1", "v2"]);
    assert_eq!(
        states(&client)[..2],
        ["attempted", "handshake_started"],
        "the phase goes on"
    );
    assert_eq!(declared(&server, "local"), ["v2"]);
    // The log of the server has the ID of the second attempt, which the client
    // learns from the parameters.
    let group = server[0]["trace"]["common_fields"]["group_id"].text();
    let parameters = data(&client, "quic:parameters_set");
    let id = &parameters.last().unwrap()["original_destination_connection_id"];
    assert_eq!(id.text(), group);
    let initial = ["+client_initial tls", "+server_initial tls"];
    let gone = ["-client_initial tls", "-server_initial tls"];
    assert_eq!(keys(&client)[..6], [initial, gone, initial].concat());
}
