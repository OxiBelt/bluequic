//! Connections whose handshake and data go through the transport's packet
//! protection, as real packets do.

use core::time::Duration;

use bluequic_core::Instant;
use bluequic_core::crypto::{EncryptionLevel as Level, InitialCrypto, PacketProtection, TAG_LEN};
use bluequic_core::{ConnectionId, Version};

use super::*;

const PTO: Duration = Duration::from_millis(100);

struct Endpoint {
    peer: Peer,
    protection: PacketProtection,
    next_pn: u64,
    now: Instant,
    /// Sealed handshake packets.
    outbox: Vec<Message>,
}

impl Endpoint {
    fn new(peer: Peer, crypto: &dyn InitialCrypto, side: Side) -> Self {
        let cid = ConnectionId::new(&[1; 8]).unwrap();
        let keys = crypto.initial_keys(Version::V1, &cid, side).unwrap();
        let mut endpoint = Self {
            peer,
            protection: PacketProtection::new(side, keys),
            next_pn: 0,
            now: Instant::from_origin(Duration::ZERO),
            outbox: Vec::new(),
        };
        if let Some(keys) = endpoint.peer.session.zero_rtt_keys() {
            endpoint.protection.install_zero_rtt_keys(keys);
        }
        endpoint.pump();
        endpoint
    }

    /// A packet with only the header fields that protection looks at.
    fn seal(&mut self, level: Level, payload: &[u8]) -> Vec<u8> {
        let first = match level {
            Level::Initial => 0xc3,
            Level::ZeroRtt => 0xd3,
            Level::Handshake => 0xe3,
            Level::OneRtt => 0x43,
        };
        let mut packet = vec![first];
        packet.extend_from_slice(&(self.next_pn as u32).to_be_bytes());
        packet.extend_from_slice(payload);
        packet.extend_from_slice(&[0; TAG_LEN]);
        self.protection
            .seal(level, self.next_pn, &mut packet, 1)
            .unwrap();
        self.next_pn += 1;
        packet
    }

    /// The payload of a packet and the generation of its keys.
    fn open(&mut self, level: Level, mut packet: Vec<u8>) -> (Vec<u8>, u64) {
        let header = self
            .protection
            .unprotect_header(level, &mut packet, 1)
            .unwrap();
        let pn = u64::from(header.truncated_packet_number());
        let opened = self
            .protection
            .open(header, pn, &mut packet, self.now, PTO)
            .unwrap();
        (packet[opened.payload].to_vec(), opened.key_generation)
    }

    /// Installs the keys TLS provides and seals what it has to send.
    fn pump(&mut self) {
        let (flights, changes) = self.peer.take_output();
        for change in changes {
            self.protection.install_keys(change).unwrap();
        }
        for (level, data) in flights {
            let packet = self.seal(level, &data);
            self.outbox.push((level, packet));
        }
    }

    fn receive_from(&mut self, sender: &mut Self) {
        for (level, packet) in core::mem::take(&mut sender.outbox) {
            let (data, _) = self.open(level, packet);
            self.peer.read(&[(level, data)]).unwrap();
            if !self.peer.session.is_handshaking() {
                self.protection.on_handshake_complete();
            }
            self.pump();
        }
    }
}

fn connect(client_config: &ClientConfig, server_config: &ServerConfig) -> (Endpoint, Endpoint) {
    let c = Endpoint::new(client(client_config), client_config, Side::Client);
    let s = Endpoint::new(server(server_config), server_config, Side::Server);
    (c, s)
}

fn finish(c: &mut Endpoint, s: &mut Endpoint) {
    while !(c.outbox.is_empty() && s.outbox.is_empty()) {
        s.receive_from(c);
        c.receive_from(s);
    }
    assert!(!c.peer.session.is_handshaking() && !s.peer.session.is_handshaking());
}

/// Sends a 1-RTT packet and returns the generation of the keys that opened
/// it.
fn exchange(from: &mut Endpoint, to: &mut Endpoint) -> u64 {
    let packet = from.seal(Level::OneRtt, b"data");
    let (data, generation) = to.open(Level::OneRtt, packet);
    assert_eq!(data, b"data");
    generation
}

#[test]
fn every_suite_protects_a_connection_across_key_updates() {
    let id = identity();
    for suite in native::default_provider().cipher_suites {
        if suite.tls13().is_none() {
            continue;
        }
        // The client offers one suite, and the server follows.
        let mut provider = native::default_provider();
        let name = suite.suite();
        // AES-128-GCM stays for the Initial packets, so prefer `suite` at
        // the server instead of offering it alone.
        provider.cipher_suites.retain(|other| {
            other.suite() == name
                || other.suite() == browntls::CipherSuite::TLS13_AES_128_GCM_SHA256
        });
        provider
            .cipher_suites
            .sort_by_key(|other| other.suite() != name);
        let tls = tls_server(&id, provider.clone());
        let server_config = ServerConfig::new(Arc::new(tls)).unwrap();
        let tls = tls_client(&id, provider);
        let client_config = ClientConfig::new(Arc::new(tls)).unwrap();

        let (mut c, mut s) = connect(&client_config, &server_config);
        finish(&mut c, &mut s);
        let negotiated = c.peer.session.tls().unwrap().negotiated_cipher_suite();
        assert_eq!(negotiated.map(|suite| suite.suite()), Some(name));

        assert_eq!(exchange(&mut c, &mut s), 0);
        assert_eq!(exchange(&mut s, &mut c), 0);
        c.protection.on_handshake_confirmed();
        s.protection.on_handshake_confirmed();
        assert!(c.protection.update_keys(c.now, PTO));
        assert_eq!(exchange(&mut c, &mut s), 1);
        assert_eq!(exchange(&mut s, &mut c), 1);
    }
}

#[test]
fn zero_rtt_data_arrives_before_the_handshake_ends() {
    let (client_config, server_config) = zero_rtt_configs();
    let (mut c, mut s) = connect(&client_config, &server_config);
    finish(&mut c, &mut s);

    let (mut c, mut s) = connect(&client_config, &server_config);
    let early = c.seal(Level::ZeroRtt, b"early data");
    s.receive_from(&mut c);
    let keys = s.peer.session.zero_rtt_keys().unwrap();
    s.protection.install_zero_rtt_keys(keys);
    assert_eq!(s.open(Level::ZeroRtt, early).0, b"early data");
    finish(&mut c, &mut s);
    assert_eq!(c.peer.session.zero_rtt_accepted(), Some(true));
    assert!(!c.protection.can_seal(Level::ZeroRtt));
    assert_eq!(exchange(&mut c, &mut s), 0);
}

/// Two implementations of the cryptography agree, also after a key update.
#[cfg(feature = "rustcrypto")]
#[test]
fn the_providers_work_with_each_other() {
    use browntls::crypto::rustcrypto;

    let id = identity();
    let providers = || [native::default_provider(), rustcrypto::default_provider()];
    let [native, other] = providers().map(|provider| {
        let tls = tls_client(&id, provider);
        ClientConfig::new(Arc::new(tls)).unwrap()
    });
    let [native_server, other_server] = providers().map(|provider| {
        let tls = tls_server(&id, provider);
        ServerConfig::new(Arc::new(tls)).unwrap()
    });
    for (client_config, server_config) in [(native, other_server), (other, native_server)] {
        let (mut c, mut s) = connect(&client_config, &server_config);
        finish(&mut c, &mut s);
        c.protection.on_handshake_confirmed();
        assert_eq!(exchange(&mut c, &mut s), 0);
        assert!(c.protection.update_keys(c.now, PTO));
        assert_eq!(exchange(&mut c, &mut s), 1);
        assert_eq!(exchange(&mut s, &mut c), 1);
    }
}
