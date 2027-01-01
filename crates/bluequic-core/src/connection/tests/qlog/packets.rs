//! Events of packets, their protection and what becomes of them.

use super::*;

/// Two endpoints that log and have completed their handshake.
pub(super) fn connected(config: &Config) -> Network {
    let mut network = network(server_config(), config);
    network.connect(client_config());
    network.run(ms(200));
    network
}

pub(super) fn extra() -> Config {
    Config {
        importance: Importance::Extra,
        ..Config::default()
    }
}

/// The packets in an event, without what only one side can know.
fn packets<'a>(log: &'a [Json], name: &str) -> BTreeMap<(&'a str, u64), &'a Json> {
    let packets = data(log, name).into_iter().map(|packet| {
        let header = &packet["header"];
        let number = header["packet_number"].number() as u64;
        ((header["packet_type"].text(), number), packet)
    });
    packets.collect()
}

/// The frames of a kind that these packets have.
pub(super) fn frames<'a>(packets: &[&'a Json], ty: &str) -> Vec<&'a Json> {
    // Retry packets have none.
    let packets = packets.iter().filter_map(|packet| packet.get("frames"));
    let frames = packets.flat_map(Json::array);
    let frames = frames.filter(|frame| frame["frame_type"].text() == ty);
    frames.collect()
}

#[test]
fn what_one_side_sends_the_other_receives() {
    let mut network = connected(&Config::default());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(50_000));
    network.run(ms(500));
    let logs = both(&mut network);
    for (sender, receiver) in [(&logs[0], &logs[1]), (&logs[1], &logs[0])] {
        let sent = packets(sender, "quic:packet_sent");
        let received = packets(receiver, "quic:packet_received");
        assert!(sent.len() > 5);
        assert_eq!(sent.len(), received.len());
        for (packet, sent) in &sent {
            for field in ["frames", "raw"] {
                assert_eq!(sent[field], received[packet][field], "{packet:?}");
            }
            for field in ["packet_number_length", "dcid"] {
                let of = |event: &Json| event["header"][field].clone();
                assert_eq!(of(sent), of(received[packet]), "{packet:?}");
            }
        }
    }

    // The frames tell all of the stream, but not its content.
    let sent = data(&logs[0], "quic:packet_sent");
    let streams = frames(&sent, "stream");
    let lens = streams.iter().map(|frame| {
        assert_eq!(frame["raw"].get("data"), None);
        frame["raw"]["payload_length"].number()
    });
    assert_eq!(lens.sum::<f64>(), 50_000.0);
    assert!(streams.last().unwrap().get("fin").is_some());
    let cryptos = frames(&sent, "crypto");
    assert_eq!(cryptos[0]["offset"].number(), 0.0);
    // A client pads its first datagram with one run of PADDING frames.
    assert_eq!(sent[0]["raw"]["length"].number(), 1200.0);
    assert_eq!(frames(&sent[..1], "padding").len(), 1);

    // Finding the datagram size takes packets that are marked.
    let probes = sent
        .iter()
        .filter(|p| p.get("is_mtu_probe_packet").is_some());
    let sizes = probes.map(|probe| probe["raw"]["length"].number());
    assert_eq!(sizes.collect::<Vec<_>>(), [1452.0]);
}

#[test]
fn losses_and_the_reaction_to_them_are_logged() {
    let mut network = connected(&extra());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100_000));
    let mut count = 0;
    let mut lost = Vec::new();
    network.run_with(ms(2000), &mut |packet| {
        count += usize::from(packet.from == address(CLIENT));
        let is_lost = packet.from == address(CLIENT) && count == 15;
        if is_lost {
            lost.push(packet.data.len());
        }
        !is_lost
    });
    assert_eq!(network.server.received[&id], (pattern(100_000), true));
    let [client, server] = both(&mut network);
    let losses = data(&client, "quic:packet_lost");
    assert_eq!(losses.len(), 1);
    assert_eq!(losses[0]["trigger"].text(), "reordering_threshold");
    let sent = packets(&client, "quic:packet_sent");
    let number = losses[0]["header"]["packet_number"].number() as u64;
    let packet = sent[&("1RTT", number)];
    assert_eq!(packet["raw"]["length"].number(), lost[0] as f64);
    let received = packets(&server, "quic:packet_received");
    assert!(!received.contains_key(&("1RTT", number)));

    // Its content is marked, and goes again.
    let marked = data(&client, "quic:marked_for_retransmit");
    let marked = marked[0]["frames"].array();
    let frame = frames(&[packet], "stream")[0];
    assert_eq!(marked[0]["offset"], frame["offset"]);
    assert_eq!(marked[0]["raw"], frame["raw"]);

    let changes = data(&client, "quic:congestion_state_updated");
    let states = changes.iter().map(|change| change["new"].text());
    let expected = ["slow_start", "recovery", "congestion_avoidance"];
    assert_eq!(states.collect::<Vec<_>>(), expected);
    assert_eq!(changes[1]["trigger"].text(), "packet_loss");

    // All packets have one fate.
    let acked = data(&client, "quic:packets_acked");
    let of_space = acked.iter().filter(|acked| {
        let space = acked["packet_number_space"].text();
        space == "application_data"
    });
    let mut numbers: Vec<_> = of_space
        .flat_map(|acked| acked["packet_numbers"].array())
        .map(|number| number.number() as u64)
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    assert!(!numbers.contains(&number));

    // The last value of each metric is the current one.
    let updates = data(&client, "quic:recovery_metrics_updated");
    let last = |name| updates.iter().rev().find_map(|update| update.get(name));
    let state = &network.client.conn().path.state;
    let window = last("congestion_window").unwrap().number();
    assert_eq!(window, state.congestion.window() as f64);
    let threshold = last("ssthresh").unwrap().number();
    assert!(threshold <= window);
    assert_eq!(last("bytes_in_flight").unwrap().number(), 0.0);
    assert_eq!(last("packets_in_flight").unwrap().number(), 0.0);
    assert_eq!(last("min_rtt").unwrap().number(), 20.0);
    // No event repeats what is known.
    for name in ["congestion_window", "smoothed_rtt", "bytes_in_flight"] {
        let values: Vec<_> = updates.iter().filter_map(|u| u.get(name)).collect();
        assert!(values.windows(2).all(|pair| pair[0] != pair[1]), "{name}");
    }
}

/// The last packet of a flight has no later one that shows its loss.
#[test]
fn probes_say_why_they_are_sent() {
    let mut network = connected(&Config::default());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100));
    let mut is_first = true;
    network.run_with(ms(1000), &mut |_| !core::mem::take(&mut is_first));
    let log = records(&take(network.client.conn()));
    let sent = data(&log, "quic:packet_sent");
    let probes = sent.iter().filter(|packet| packet.get("trigger").is_some());
    let probes: Vec<_> = probes.map(|probe| probe["trigger"].text()).collect();
    assert!(!probes.is_empty() && probes.iter().all(|trigger| *trigger == "pto_probe"));
    let updates = data(&log, "quic:recovery_metrics_updated");
    let counts = updates.iter().filter_map(|update| update.get("pto_count"));
    let counts: Vec<_> = counts.map(Json::number).collect();
    assert_eq!(counts, [0.0, 1.0, 0.0]);
}

/// The events of keys as text: `+` for a new one, `-` for one that is gone.
pub(super) fn keys(log: &[Json]) -> Vec<String> {
    let events = log[1..].iter().filter_map(|event| {
        let sign = match event["name"].text() {
            "quic:key_updated" => '+',
            "quic:key_discarded" => '-',
            _ => return None,
        };
        let data = &event["data"];
        assert!(data.get("key").or(data.get("new")).is_none());
        let phase = data.get("key_phase").map(|phase| phase.number() as u64);
        let phase = phase.map(|phase| alloc::format!(" {phase}"));
        let ty = data["key_type"].text().trim_end_matches("_secret");
        let trigger = &data["trigger"].text()[..3];
        let phase = phase.unwrap_or_default();
        Some(alloc::format!("{sign}{ty}{phase} {trigger}"))
    });
    events.collect()
}

#[test]
fn keys_come_and_go_without_their_value() {
    let mut network = connected(&Config::default());
    let [client, _] = both(&mut network);
    let handshake = [
        "+client_initial tls",
        "+server_initial tls",
        "+client_handshake tls",
        "+server_handshake tls",
        "+client_1rtt 0 tls",
        "+server_1rtt 0 tls",
        "-client_initial tls",
        "-server_initial tls",
        "-client_handshake tls",
        "-server_handshake tls",
    ];
    assert_eq!(keys(&client), handshake);

    let now = network.now;
    assert!(network.client.conn().update_keys(now));
    network.client.conn().ping();
    network.run(ms(1000));
    let [client, server] = both(&mut network);
    let expected = [
        "+client_1rtt 1 loc",
        "+server_1rtt 1 loc",
        "-client_1rtt 0 loc",
        "-server_1rtt 0 loc",
    ];
    // Records of an earlier call have the description of the log.
    let after = |log: &[Json]| keys(&[&log[..1], log].concat());
    assert_eq!(after(&client), expected);
    let server_keys = after(&server);
    let expected = [
        "+server_1rtt 1 rem",
        "+client_1rtt 1 rem",
        "-server_1rtt 0 rem",
        "-client_1rtt 0 rem",
    ];
    assert_eq!(server_keys, expected);
    let phases = data(&server, "quic:packet_received");
    let phases = phases
        .iter()
        .map(|packet| packet["header"]["key_phase"].number());
    assert!(phases.into_iter().all(|phase| phase == 1.0));
}

/// The Initial keys depend on the connection ID, which a Retry changes.
#[test]
fn a_retry_brings_new_keys() {
    let mut network = network(server_config(), &Config::default());
    network.server.decision = Decision::Retry;
    network.connect(client_config());
    network.run(ms(200));
    let client = records(&take(network.client.conn()));
    let initial = ["+client_initial tls", "+server_initial tls"];
    let gone = ["-client_initial tls", "-server_initial tls"];
    assert_eq!(
        keys(&client)[..7],
        [&initial[..], &gone, &initial, &["+client_handshake tls"]].concat()
    );
}

/// A client answers only what the server it asked can have said (RFC 9000
/// §6.2).
#[test]
fn a_version_negotiation_without_effect_is_dropped() {
    let mut network = network(server_config(), &Config::default());
    network.connect(client_config());
    let now = network.now;
    let mut out = Vec::new();
    let client = network.client.conn();
    client.poll_transmit(now, &mut out, 1).unwrap();
    let (dst, src) = (out[6..14].to_vec(), out[15..23].to_vec());
    let packet = |to: &[u8], from: &[u8], version| {
        let mut packet = vec![0x80, 0, 0, 0, 0, 8];
        packet.extend_from_slice(to);
        packet.push(8);
        packet.extend_from_slice(from);
        packet.extend_from_slice(&[0, 0, 0, version]);
        packet
    };
    for (data, is_used) in [
        (packet(&src, &src, 2), false),
        (packet(&src, &dst, 1), false),
        (packet(&src, &dst, 2), true),
    ] {
        take(network.client.conn());
        network.deliver_packet(network::Packet {
            arrives: now,
            from: address(SERVER),
            to: address(CLIENT),
            ecn: None,
            data,
        });
        let client = network.client.conn();
        assert_eq!(client.is_closed(), is_used);
        let log = records(&take(client));
        let count = |name| self::data(&log, name).len();
        assert_eq!(count("quic:packet_dropped"), usize::from(!is_used));
        assert_eq!(count("quic:packet_received"), usize::from(is_used));
    }
}

/// The new states of congestion control and their triggers.
fn congestion(log: &[Json]) -> Vec<(&str, Option<&str>)> {
    let changes = data(log, "quic:congestion_state_updated");
    let changes = changes.iter().map(|change| {
        let trigger = change.get("trigger").map(Json::text);
        (change["new"].text(), trigger)
    });
    changes.collect()
}

#[test]
fn a_second_ack_frame_does_not_hide_the_loss() {
    let mut network = connected(&Config::default());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(12_000));
    network.run_with(ms(1), &mut |_| false);
    let last = network.client.conn().recovery.next_number(Space::Data) - 1;
    let ack = [2, u8::try_from(last).unwrap(), 0, 0, 0];
    let (now, level) = (network.now, EncryptionLevel::OneRtt);
    let data = network
        .server
        .conn()
        .write_any(now, level, &[ack, ack].concat());
    network.deliver_packet(network::Packet {
        arrives: now,
        from: address(SERVER),
        to: address(CLIENT),
        ecn: None,
        data,
    });
    let log = records(&take(network.client.conn()));
    let expected = [("slow_start", None), ("recovery", Some("packet_loss"))];
    assert_eq!(congestion(&log), expected);
}

#[test]
fn congestion_has_other_signs_than_a_loss() {
    let mut network = connected(&Config::default());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100_000));
    let mut count = 0;
    network.run_with(ms(1000), &mut |packet| {
        count += usize::from(packet.from == address(CLIENT));
        if packet.from == address(CLIENT) && count == 15 {
            packet.ecn = Some(EcnCodepoint::Ce);
        }
        true
    });
    // An outage follows.
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100_000));
    network.run(ms(30));
    network.run_with(ms(3000), &mut |_| false);
    network.run(ms(5000));
    assert_eq!(network.server.received[&id], (pattern(100_000), true));
    let log = records(&take(network.client.conn()));
    let expected = [
        ("slow_start", None),
        ("recovery", Some("ecn")),
        ("congestion_avoidance", None),
        ("slow_start", Some("persistent_congestion")),
    ];
    assert_eq!(congestion(&log)[..4], expected);
}

#[test]
fn ignored_packets_have_a_reason() {
    let mut network = connected(&Config::default());
    take(network.server.conn());
    let now = network.now;
    let level = EncryptionLevel::OneRtt;
    let packet = network.client.conn().write_any(now, level, &[1, 0, 0, 0]);
    let mut forged = packet.clone();
    *forged.last_mut().unwrap() ^= 1;
    let mut deliver = |data: &[u8], from: &str| {
        network.deliver_packet(network::Packet {
            arrives: now,
            from: address(from),
            to: address(SERVER),
            ecn: None,
            data: data.to_vec(),
        });
        records(&take(network.server.conn()))
    };
    for (bytes, trigger) in [
        (&forged, Some("decryption_failure")),
        (&packet, None),
        (&packet, Some("duplicate")),
    ] {
        let log = deliver(bytes, CLIENT);
        let drops = data(&log, "quic:packet_dropped");
        let triggers: Vec<_> = drops.iter().map(|drop| drop["trigger"].text()).collect();
        assert_eq!(triggers, trigger.as_slice());
        for drop in drops {
            assert_eq!(drop["header"]["packet_type"].text(), "1RTT");
            assert_eq!(drop["raw"]["length"].number(), bytes.len() as f64);
        }
    }
    // Forged packets of someone else do not stay in the memory of the log.
    for port in 1000..1050 {
        let from = alloc::format!("203.0.113.9:{port}");
        let log = deliver(&forged, &from);
        assert_eq!(data(&log, "quic:packet_dropped").len(), 1);
        let tuples = data(&log, "quic:tuple_assigned");
        assert_eq!(tuples.len(), 2);
        assert_eq!(tuples[0]["tuple_id"], tuples[1]["tuple_id"]);
    }
}

#[test]
fn early_packets_wait_for_their_keys() {
    let (server, client, _) = handshake::zero_rtt_configs();
    let mut network = network(server, &Config::default());
    network.connect(client);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(3000));
    network.run(ms(200));
    let log = records(&take(network.server.conn()));
    let buffered = data(&log, "quic:packet_buffered");
    assert!(!buffered.is_empty());
    let received = data(&log, "quic:packet_received");
    let late = received.iter().filter(|p| p.get("trigger").is_some());
    let late: Vec<_> = late.collect();
    assert_eq!(late.len(), buffered.len());
    for packet in late {
        assert_eq!(packet["trigger"].text(), "keys_available");
        assert_eq!(packet["header"]["packet_type"].text(), "0RTT");
    }
}

/// A stateless reset looks like a packet that cannot be read, but the log
/// tells what it was, whoever recognises it.
#[test]
fn a_stateless_reset_is_no_dropped_packet() {
    for id_len in [0, 8] {
        let mut client = endpoint_config(1);
        client.connection_id_len = id_len;
        client.qlog = Some(Config::default());
        let mut network = Network::with(client, endpoint_config(2), Some(server_config()));
        network.connect(client_config());
        network.run(ms(200));
        network.server.connections.clear();
        network.server.endpoint = Endpoint::new(Arc::new(endpoint_config(2)), None);
        take(network.client.conn());
        network.client.conn().ping();
        network.run(ms(25));
        assert_eq!(network.client.is_lost(), Some(&ConnectionError::Reset));
        let log = records(&take(network.client.conn()));
        assert!(data(&log, "quic:packet_dropped").is_empty());
        let received = data(&log, "quic:packet_received");
        assert_eq!(received.len(), 1);
        let ty = received[0]["header"]["packet_type"].text();
        assert_eq!(ty, "stateless_reset");
        assert_eq!(received[0].get("stateless_reset_token"), None);
    }
}

/// Main schema §14: tokens stay out of all packets, not only out of the
/// transport parameters.
#[test]
fn tokens_in_packets_are_logged_only_on_request() {
    for logs in [false, true] {
        let config = Config {
            tokens: logs,
            ..Config::default()
        };
        let mut network = network(server_config(), &config);
        network.server.decision = Decision::Retry;
        network.connect(client_config());
        network.run(ms(200));
        let [client, server] = both(&mut network);
        let retry = &data(&client, "quic:packet_received")[0];
        assert_eq!(retry["header"]["packet_type"].text(), "retry");
        let sent = data(&client, "quic:packet_sent");
        let received = data(&server, "quic:packet_received");
        let received_tokens = data(&client, "quic:packet_received");
        let new_token = frames(&received_tokens, "new_token")[0];
        for token in [
            &retry["header"]["token"],
            &sent[1]["header"]["token"],
            &received[0]["header"]["token"],
            &new_token["token"],
        ] {
            assert!(token["raw"]["length"].number() > 20.0);
            assert_eq!(token["raw"].get("data").is_some(), logs);
        }
        let ids = frames(&sent, "new_connection_id");
        assert!(!ids.is_empty());
        for id in ids {
            assert_eq!(id.get("stateless_reset_token").is_some(), logs);
        }
    }
}

#[test]
fn packets_name_the_path_they_took() {
    let mut network = connected(&Config::default());
    let _ = both(&mut network);
    network.client_address = address("192.0.2.1:50001");
    let now = network.now;
    let client = network.client.conn();
    assert!(client.change_local_address(now, SocketId(0)));
    client.ping();
    network.run(ms(5000));
    let [_, server] = both(&mut network);
    let tuples = data(&server, "quic:tuple_assigned");
    // The new one comes, and the first one goes once it is of no use.
    let ids: Vec<_> = tuples
        .iter()
        .map(|tuple| tuple["tuple_id"].text())
        .collect();
    assert_eq!(ids, ["1", ""]);
    assert!(tuples[0].get("tuple_remote").is_some());
    assert!(tuples[1].get("tuple_remote").is_none());
    let received = data(&server, "quic:packet_received");
    assert!(received.iter().all(|packet| packet["tuple"].text() == "1"));
    let sent = data(&server, "quic:packet_sent");
    assert!(
        sent.iter()
            .any(|packet| { packet.get("tuple").is_some_and(|tuple| tuple.text() == "1") })
    );
}
