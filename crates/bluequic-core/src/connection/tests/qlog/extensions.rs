//! Extensions of QUIC, and algorithms other than those of RFC 9002.

#[cfg(feature = "bbr")]
use super::super::bottleneck::Link;
use super::super::extended;
use super::packets::{extra, frames, keys};
use super::*;
use crate::CongestionControl;
use crate::ack_frequency::AckFrequencyConfig;

#[test]
fn an_exchange_of_keys_has_one_initiator() {
    let server = extended::server(20, extended::eager);
    let mut network = network(server, &Config::default());
    network.connect(extended::client(30, extended::eager));
    network.run(ms(200));
    let _ = both(&mut network);
    let now = network.now;
    assert!(network.server.conn().update_keys(now));
    network.run(ms(1000));
    let [client, server] = both(&mut network);
    let after = |log: &[Json]| keys(&[&log[..1], log].concat());
    for (log, trigger) in [(client, "rem"), (server, "loc")] {
        let keys = after(&log);
        assert_eq!(keys.len(), 4);
        assert!(keys.iter().all(|key| key.ends_with(trigger)), "{keys:?}");
    }
}

#[test]
fn frames_of_extensions_are_logged() {
    let mut network = network(server_config(), &extra());
    let mut config = client_config();
    config.transport = transport(|config| {
        config.datagram_receive_buffer = 10_000;
        config.ack_frequency = Some(AckFrequencyConfig {
            ack_eliciting_threshold: 5,
            max_ack_delay: None,
        });
    });
    network.connect(config);
    network.run(ms(200));
    let client = network.client.conn();
    let id = client.open(Dir::Bidi).unwrap();
    assert_eq!(client.write(id, &pattern(5000)), Ok(5000));
    client.reset_at(id, VarInt::from_u32(9), 2000).unwrap();
    network
        .server
        .conn()
        .send_datagram(&b"secret"[..], 0)
        .unwrap();
    network.run(ms(200));
    let logs = both(&mut network);

    let sent = data(&logs[0], "quic:packet_sent");
    let [reset] = frames(&sent, "reset_stream_at")[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(reset["error_code"].number(), 9.0);
    assert_eq!(reset["reliable_size"].number(), 2000.0);
    assert_eq!(reset["final_size"].number(), 5000.0);
    let unknown = frames(&sent, "unknown");
    // ACK_FREQUENCY, whose bytes follow the type.
    assert_eq!(unknown[0]["frame_type_value"].number(), f64::from(0xaf));
    assert!(unknown[0]["raw"]["data"].text().starts_with("40af0005"));

    let received = data(&logs[0], "quic:packet_received");
    let [datagram] = frames(&received, "datagram")[..] else {
        panic!("{received:?}");
    };
    assert_eq!(datagram["raw"]["payload_length"].number(), 6.0);
    assert_eq!(datagram["raw"].get("data"), None);
}

#[test]
fn the_congestion_controller_has_a_name() {
    for (choice, name, reduction) in [
        (CongestionControl::NewReno, "newreno", 0.5),
        (CongestionControl::Cubic, "cubic", 0.7),
        #[cfg(feature = "bbr")]
        (CongestionControl::Bbr, "bbr", 0.7),
    ] {
        let mut network = network(server_config(), &Config::default());
        let mut config = client_config();
        config.transport = transport(|config| config.congestion_control = choice);
        network.connect(config);
        network.run(ms(200));
        let log = records(&take(network.client.conn()));
        let parameters = data(&log, "quic:recovery_parameters_set")[0];
        assert_eq!(parameters["congestion_controller"].text(), name);
        assert_eq!(parameters["loss_reduction_factor"].number(), reduction);
    }
}

#[test]
#[cfg(feature = "bbr")]
fn bbr_logs_its_own_states() {
    let mut network = network(server_config(), &Config::default());
    let mut config = client_config();
    config.transport = transport(|config| config.congestion_control = CongestionControl::Bbr);
    network.connect(config);
    network.run(ms(200));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(1_000_000));
    let latency = network.latency;
    let mut link = Link::new(500_000, 50_000);
    network.run_with(ms(3000), &mut |packet| link.pass(packet, latency));
    let log = records(&take(network.client.conn()));
    let changes = data(&log, "quic:congestion_state_updated");
    let states: Vec<_> = changes.iter().map(|change| change["new"].text()).collect();
    assert_eq!(states[..2], ["startup", "drain"]);
    assert!(states[2].starts_with("probe_bw_"), "{states:?}");
    assert!(changes.iter().all(|change| change.get("trigger").is_none()));
}
