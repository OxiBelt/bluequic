//! The size of datagrams on several paths (RFC 8899).

use super::*;

/// The sizes of the largest datagrams on the first two paths.
fn sizes(connection: &mut Connection) -> [u16; 2] {
    [0, 1].map(|id| {
        let size = connection.with_path(id, |connection| connection.max_datagram_size());
        size.unwrap()
    })
}

/// RFC 8899 §4.6: what a router says is about one of the paths.
#[test]
fn routers_tell_what_each_path_carries() {
    let (server, client) = configs(4, 4);
    let mut network = Network::new(server);
    network.client_sockets = vec![address(SECOND)];
    network.quoted = Some(520);
    network.mtu = 1400;
    network.connect(client);
    network.run(ms(200));
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    network.run(ms(200));
    assert_eq!(sizes(network.client.conn()), [1400; 2]);
    assert_eq!(sizes(network.server.conn()), [1400; 2]);

    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100_000));
    let mut large = Vec::new();
    network.run_with(ms(1), &mut |packet| {
        if packet.from == address(SECOND) && packet.data.len() == 1400 {
            large = packet.data.clone();
        }
        true
    });
    assert!(network.tell_too_big(true, address(SERVER), 1300, &large));
    assert_eq!(sizes(network.client.conn()), [1400, 1200]);
    network.run(ms(500));
    assert_eq!(network.server.received[&id], (pattern(100_000), true));
    assert_eq!(sizes(network.client.conn()), [1400, 1272]);
}

/// The system refuses what the network interface of a path does not carry.
#[test]
fn a_smaller_interface_limits_all_paths() {
    let (server, client) = configs(4, 4);
    let mut network = Network::new(server);
    network.client_sockets = vec![address(SECOND)];
    network.interface_mtu = 1300;
    network.connect(client);
    network.run(ms(200));
    assert_eq!(open(&mut network, 1), Ok(FIRST_PATH));
    network.run(ms(1000));
    for host in [&mut network.client, &mut network.server] {
        let sizes = sizes(host.conn());
        let is_near = |size: &u16| (1280..=1300).contains(size);
        assert!(sizes.iter().all(is_near), "{sizes:?}");
    }
}
