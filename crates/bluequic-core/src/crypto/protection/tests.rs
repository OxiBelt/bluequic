use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::cid::ConnectionId;
use crate::crypto::{ClientCrypto, InitialCrypto, KeyUpdate, ServerCrypto, Session};
use crate::testing::TestCrypto;
#[cfg(feature = "extended-key-update")]
use crate::testing::test_keys;
use crate::types::Version;

const PTO: Duration = Duration::from_millis(100);
/// A long header of an Initial or Handshake packet up to the packet number.
const LONG: &[u8] = &[0xc0, 0, 0, 0, 1, 0, 0, 0, 40];
const SHORT: &[u8] = &[0x40, 9, 9, 9, 9];

fn at(ms: u64) -> Instant {
    Instant::from_origin(Duration::from_millis(ms))
}

fn initial(side: Side) -> Keys {
    let cid = ConnectionId::new(&[1, 2, 3, 4]).unwrap();
    TestCrypto::new(1)
        .initial_keys(Version::V1, &cid, side)
        .unwrap()
}

/// The key changes of both sides of a test handshake, client first.
fn key_changes() -> [Vec<KeyChange>; 2] {
    let crypto = TestCrypto::new(1);
    let mut client = ClientCrypto::start_session(&crypto, Version::V1, "test", vec![]).unwrap();
    let mut server = ServerCrypto::start_session(&crypto, Version::V1, vec![]).unwrap();
    let mut changes = [vec![], vec![]];
    let mut levels = [Initial; 2];
    while client.is_handshaking() || server.is_handshaking() {
        for from in 0..2 {
            let (sender, receiver): (&mut Box<dyn Session>, _) = if from == 0 {
                (&mut client, &mut server)
            } else {
                (&mut server, &mut client)
            };
            loop {
                let mut data = vec![];
                let change = sender.write_handshake(&mut data);
                if !data.is_empty() {
                    receiver.read_handshake(levels[from], &data).unwrap();
                }
                let Some(change) = change.unwrap() else { break };
                levels[from] = match change {
                    KeyChange::Handshake(_) => Handshake,
                    _ => OneRtt,
                };
                changes[from].push(change);
            }
        }
    }
    changes
}

/// The 1-RTT keys of both sides of a connection, client first.
pub(super) fn one_rtt_keys() -> [(Keys, Box<dyn KeyUpdate>); 2] {
    key_changes().map(|mut changes| match changes.pop() {
        Some(KeyChange::OneRtt { keys, next }) => (keys, next),
        _ => panic!("the 1-RTT keys come last"),
    })
}

struct Pair {
    client: PacketProtection,
    server: PacketProtection,
}

/// Both sides with every key of the handshake, before it is complete.
fn pair() -> Pair {
    let [client, server] =
        [Side::Client, Side::Server].map(|s| PacketProtection::new(s, initial(s)));
    let mut pair = Pair { client, server };
    let [client, server] = key_changes();
    client
        .into_iter()
        .for_each(|change| pair.client.install_keys(change).unwrap());
    server
        .into_iter()
        .for_each(|change| pair.server.install_keys(change).unwrap());
    pair
}

fn confirmed_pair() -> Pair {
    let mut pair = pair();
    for side in [&mut pair.client, &mut pair.server] {
        side.on_handshake_complete();
        side.on_handshake_confirmed();
        while side.next_discarded().is_some() {}
    }
    pair
}

/// A protected packet with a two-byte packet number, and where that is.
#[derive(Clone)]
struct Packet {
    level: EncryptionLevel,
    number: u64,
    bytes: Vec<u8>,
    pn_offset: usize,
}

fn unsealed(level: EncryptionLevel, number: u64, payload: &[u8]) -> Packet {
    let header = match level {
        OneRtt => SHORT,
        _ => LONG,
    };
    let mut bytes = header.to_vec();
    bytes[0] |= 1;
    bytes.extend_from_slice(&(number as u16).to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&[0; TAG_LEN]);
    Packet {
        level,
        number,
        bytes,
        pn_offset: header.len(),
    }
}

fn seal(
    from: &mut PacketProtection,
    level: EncryptionLevel,
    number: u64,
) -> Result<Packet, SealError> {
    let mut packet = unsealed(level, number, b"payload");
    from.seal(level, number, &mut packet.bytes, packet.pn_offset)?;
    Ok(packet)
}

fn open_at(
    to: &mut PacketProtection,
    packet: &Packet,
    now: Instant,
) -> Result<OpenedPacket, OpenError> {
    let mut bytes = packet.bytes.clone();
    let header = to.unprotect_header(packet.level, &mut bytes, packet.pn_offset)?;
    assert_eq!(header.packet_number_len(), 2);
    let opened = to.open(header, packet.number, &mut bytes, now, PTO)?;
    assert_eq!(header.truncated_packet_number(), packet.number as u32);
    assert_eq!(&bytes[opened.payload.clone()], b"payload");
    Ok(opened)
}

fn open(to: &mut PacketProtection, packet: &Packet) -> Result<OpenedPacket, OpenError> {
    open_at(to, packet, at(0))
}

fn code(error: OpenError) -> TransportErrorCode {
    match error {
        OpenError::Fatal(error) => error.code,
        other => panic!("{other:?}"),
    }
}

use EncryptionLevel::{Handshake, Initial, OneRtt, ZeroRtt};

#[test]
fn packets_of_every_level_open_on_the_other_side() {
    let mut p = pair();
    for (number, level) in [(7, Initial), (0x1234, Handshake)] {
        let packet = seal(&mut p.server, level, number).unwrap();
        // The header is protected, the bytes before it are not.
        assert_eq!(packet.bytes[1..packet.pn_offset], LONG[1..]);
        open(&mut p.client, &packet).unwrap();
        open(&mut p.server, &seal(&mut p.client, level, number).unwrap()).unwrap();
    }
    p.client.on_handshake_complete();
    open(&mut p.client, &seal(&mut p.server, OneRtt, 3).unwrap()).unwrap();
}

#[test]
fn any_changed_byte_fails_authentication() {
    let mut p = confirmed_pair();
    let packet = seal(&mut p.server, OneRtt, 1).unwrap();
    for index in 1..packet.bytes.len() {
        let mut changed = packet.bytes.clone();
        changed[index] ^= 0x10;
        let header = p
            .client
            .unprotect_header(OneRtt, &mut changed, packet.pn_offset);
        let result = p.client.open(header.unwrap(), 1, &mut changed, at(0), PTO);
        assert_eq!(result, Err(OpenError::AuthenticationFailed), "byte {index}");
    }
    open(&mut p.client, &packet).unwrap();
}

#[test]
fn packets_too_short_for_a_sample_are_refused() {
    let mut p = confirmed_pair();
    let mut short = unsealed(OneRtt, 0, b"x");
    assert_eq!(
        p.client.seal(OneRtt, 0, &mut short.bytes, short.pn_offset),
        Err(SealError::TooShort)
    );
    let mut enough = unsealed(OneRtt, 0, b"xy");
    p.client
        .seal(OneRtt, 0, &mut enough.bytes, enough.pn_offset)
        .unwrap();
    for len in 0..enough.bytes.len() {
        let result = p
            .server
            .unprotect_header(OneRtt, &mut enough.bytes[..len], enough.pn_offset);
        assert_eq!(result.err(), Some(OpenError::TooShort));
    }
    assert!(
        p.server
            .unprotect_header(OneRtt, &mut enough.bytes, usize::MAX)
            .is_err()
    );
}

/// RFC 9001 §5.7.
#[test]
fn one_rtt_packets_wait_for_the_handshake_to_complete() {
    let mut p = pair();
    let packet = seal(&mut p.client, OneRtt, 0).unwrap();
    assert_eq!(open(&mut p.server, &packet), Err(OpenError::KeysNotReady));
    // Sending needs no completion.
    seal(&mut p.server, OneRtt, 0).unwrap();
    p.server.on_handshake_complete();
    open(&mut p.server, &packet).unwrap();
}

/// RFC 9001 §4.9.1.
#[test]
fn initial_keys_go_with_the_first_handshake_packet() {
    let mut p = pair();
    let late = seal(&mut p.client, Initial, 1).unwrap();
    // Receiving a Handshake packet is not enough for a client.
    let from_server = seal(&mut p.server, Handshake, 0).unwrap();
    open(&mut p.client, &from_server).unwrap();
    assert!(p.client.can_seal(Initial));
    let packet = seal(&mut p.client, Handshake, 0).unwrap();
    assert!(!p.client.can_seal(Initial));
    assert_eq!(p.client.next_discarded(), Some(Initial));
    assert_eq!(p.client.next_discarded(), None);
    assert_eq!(
        seal(&mut p.client, Initial, 2).err(),
        Some(SealError::NoKeys)
    );

    // Sending one, or receiving a forged one, is not enough for a server.
    let mut forged = packet.clone();
    *forged.bytes.last_mut().unwrap() ^= 1;
    assert_eq!(
        open(&mut p.server, &forged),
        Err(OpenError::AuthenticationFailed)
    );
    assert!(p.server.can_seal(Initial));
    open(&mut p.server, &packet).unwrap();
    assert_eq!(p.server.next_discarded(), Some(Initial));
    assert_eq!(open(&mut p.server, &late), Err(OpenError::KeysUnavailable));
}

/// RFC 9001 §4.9.2.
#[test]
fn handshake_keys_go_when_the_handshake_is_confirmed() {
    let mut p = pair();
    let packet = seal(&mut p.client, Handshake, 0).unwrap();
    p.server.on_handshake_complete();
    p.server.on_handshake_confirmed();
    assert_eq!(p.server.next_discarded(), Some(Initial));
    assert_eq!(p.server.next_discarded(), Some(Handshake));
    assert_eq!(p.server.next_discarded(), None);
    assert_eq!(
        open(&mut p.server, &packet),
        Err(OpenError::KeysUnavailable)
    );
}

#[test]
fn a_retry_changes_the_initial_keys_only_before_the_handshake_keys() {
    let other = |side| {
        TestCrypto::new(1)
            .initial_keys(Version::V1, &ConnectionId::EMPTY, side)
            .unwrap()
    };
    let mut client = PacketProtection::new(Side::Client, initial(Side::Client));
    let mut server = PacketProtection::new(Side::Server, other(Side::Server));
    client.replace_initial_keys(other(Side::Client));
    open(&mut server, &seal(&mut client, Initial, 0).unwrap()).unwrap();

    let mut p = pair();
    p.client.replace_initial_keys(other(Side::Client));
    open(&mut p.server, &seal(&mut p.client, Initial, 0).unwrap()).unwrap();
}

/// A 0-RTT key pair: any one direction serves.
fn zero_rtt() -> (DirectionalKeys, DirectionalKeys) {
    (initial(Side::Client).local, initial(Side::Server).remote)
}

/// RFC 9001 §4.9.3, §5.6.
#[test]
fn zero_rtt_is_one_way_and_ends_with_one_rtt() {
    let (send, receive) = zero_rtt();
    let mut client = PacketProtection::new(Side::Client, initial(Side::Client));
    let mut server = PacketProtection::new(Side::Server, initial(Side::Server));
    client.install_zero_rtt_keys(send);
    let early = seal(&mut client, ZeroRtt, 0).unwrap();
    let late = seal(&mut client, ZeroRtt, 1).unwrap();
    // It may arrive before the ClientHello.
    assert_eq!(open(&mut server, &early), Err(OpenError::KeysNotReady));
    // A client discards what claims to be 0-RTT.
    assert_eq!(open(&mut client, &early), Err(OpenError::KeysUnavailable));

    let [for_client, for_server] = key_changes();
    for_server
        .into_iter()
        .for_each(|change| server.install_keys(change).unwrap());
    // The ClientHello is processed: without keys, 0-RTT was refused.
    assert_eq!(open(&mut server, &early), Err(OpenError::KeysUnavailable));
    server.install_zero_rtt_keys(receive);
    open(&mut server, &early).unwrap();
    assert_eq!(seal(&mut server, ZeroRtt, 0).err(), Some(SealError::NoKeys));

    for_client
        .into_iter()
        .for_each(|change| client.install_keys(change).unwrap());
    assert!(!client.can_seal(ZeroRtt));
    assert_eq!(client.next_discarded(), Some(ZeroRtt));
    client.install_zero_rtt_keys(zero_rtt().0);
    assert!(!client.can_seal(ZeroRtt), "0-RTT after 1-RTT");

    // The server keeps its keys for three PTOs after a 1-RTT packet.
    server.on_handshake_complete();
    assert_eq!(server.poll_timeout(), None);
    for (number, ms) in [(2, 10), (3, 50)] {
        let packet = seal(&mut client, OneRtt, number).unwrap();
        open_at(&mut server, &packet, at(ms)).unwrap();
    }
    assert_eq!(server.poll_timeout(), Some(at(310)));
    server.handle_timeout(at(309));
    open(&mut server, &late).unwrap();
    server.handle_timeout(at(310));
    assert_eq!(open(&mut server, &late), Err(OpenError::KeysUnavailable));
    assert_eq!(server.next_discarded(), Some(ZeroRtt));
    assert_eq!(server.poll_timeout(), None);
}

/// RFC 9000 §17.2, §17.3.1.
#[test]
fn reserved_bits_are_an_error_once_authenticated() {
    for (level, bit) in [
        (Handshake, 0x04),
        (Handshake, 0x08),
        (OneRtt, 0x08),
        (OneRtt, 0x10),
    ] {
        let mut p = pair();
        p.client.on_handshake_complete();
        let mut packet = unsealed(level, 0, b"payload");
        packet.bytes[0] |= bit;
        p.server
            .seal(level, 0, &mut packet.bytes, packet.pn_offset)
            .unwrap();
        let mut forged = packet.clone();
        *forged.bytes.last_mut().unwrap() ^= 1;
        assert_eq!(
            open(&mut p.client, &forged),
            Err(OpenError::AuthenticationFailed)
        );
        assert_eq!(
            code(open(&mut p.client, &packet).unwrap_err()),
            TransportErrorCode::PROTOCOL_VIOLATION
        );
    }
}

/// RFC 9001 §6.1.
#[test]
fn key_updates_wait_for_confirmation_and_acknowledgment() {
    let mut p = pair();
    p.client.on_handshake_complete();
    p.server.on_handshake_complete();
    assert!(!p.client.update_keys(at(0), PTO), "not confirmed");
    p.client.on_handshake_confirmed();
    assert!(p.client.update_keys(at(0), PTO));
    assert!(!p.client.update_keys(at(1_000), PTO), "not acknowledged");

    let packet = seal(&mut p.client, OneRtt, 5).unwrap();
    assert_eq!(open(&mut p.server, &packet).unwrap().key_generation, 1);
    let answer = open(&mut p.client, &seal(&mut p.server, OneRtt, 0).unwrap()).unwrap();
    assert_eq!(answer.key_generation, 1);
    p.client
        .on_ack_received(5, answer.key_generation, at(1_000))
        .unwrap();
    assert!(!p.client.update_keys(at(1_299), PTO));
    assert!(p.client.update_keys(at(1_300), PTO));

    // An acknowledgment of new packets under old keys.
    seal(&mut p.client, OneRtt, 6).unwrap();
    let error = p.client.on_ack_received(6, 1, at(1_300)).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::KEY_UPDATE_ERROR);
}

/// RFC 9001 §6.6.
#[test]
fn too_many_forged_packets_end_the_connection() {
    let mut p = confirmed_pair();
    let good = seal(&mut p.server, OneRtt, 1).unwrap();
    let mut forged = good.clone();
    *forged.bytes.last_mut().unwrap() ^= 1;
    p.client.failed = (1 << 52) - 1;
    assert_eq!(
        open(&mut p.client, &forged),
        Err(OpenError::AuthenticationFailed)
    );
    open(&mut p.client, &good).unwrap();
    // One more than the limit; from then on nothing is opened.
    for packet in [&forged, &good] {
        assert_eq!(
            code(open(&mut p.client, packet).unwrap_err()),
            TransportErrorCode::AEAD_LIMIT_REACHED
        );
    }
}

/// RFC 9001 §6.6.
#[test]
fn keys_without_updates_stop_at_the_confidentiality_limit() {
    let mut p = pair();
    if let Some(keys) = &mut p.server.handshake {
        keys.local.sealed = (1 << 23) - 1;
    }
    seal(&mut p.server, Handshake, 0).unwrap();
    assert_eq!(
        seal(&mut p.server, Handshake, 1).err(),
        Some(SealError::LimitReached)
    );
    assert!(!p.server.is_seal_limit_near());
}

/// RFC 9001 §5.3, RFC 9000 §12.3.
#[test]
fn a_packet_number_is_sealed_once_per_space() {
    let mut client = PacketProtection::new(Side::Client, initial(Side::Client));
    client.install_zero_rtt_keys(zero_rtt().0);
    seal(&mut client, Initial, 5).unwrap();
    seal(&mut client, ZeroRtt, 5).unwrap();
    // Not even with other keys: numbers go on after a Retry.
    client.replace_initial_keys(initial(Side::Client));
    let [changes, _] = key_changes();
    changes
        .into_iter()
        .for_each(|change| client.install_keys(change).unwrap());
    for level in [Initial, OneRtt] {
        for number in [4, 5] {
            assert_eq!(
                seal(&mut client, level, number).err(),
                Some(SealError::PacketNumberReused)
            );
        }
        seal(&mut client, level, 6).unwrap();
    }
    seal(&mut client, Handshake, 0).unwrap();
}

#[cfg(feature = "extended-key-update")]
#[test]
fn extended_key_update_needs_the_one_rtt_keys() {
    let mut client = PacketProtection::new(Side::Client, initial(Side::Client));
    let exchanged = || KeyChange::Extended {
        keys: test_keys([1; TAG_LEN], Side::Client),
        initiated: true,
    };
    let error = client.install_keys(exchanged()).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
    assert!(!client.uses_extended_key_update());
    assert!(!pair().client.uses_extended_key_update());
    let keys = KeyChange::ExtendedOneRtt(initial(Side::Client));
    client.install_keys(keys).unwrap();
    assert!(client.uses_extended_key_update());
    client.install_keys(exchanged()).unwrap();
    assert_eq!(client.key_generation(), 1);
}

#[test]
fn a_packet_without_a_first_byte_is_refused_before_it_is_sealed() {
    let mut p = pair();
    let mut bytes = vec![0; 64];
    let result = p.client.seal(Initial, 0, &mut bytes, 0);
    assert_eq!(result, Err(SealError::TooShort));
    assert_eq!(bytes, [0; 64]);
    seal(&mut p.client, Initial, 0).unwrap();
}

/// RFC 9001 §5.7: a client has to verify the server's Finished first.
#[test]
fn a_client_waits_for_the_handshake_to_complete_too() {
    let mut p = pair();
    let packet = seal(&mut p.server, OneRtt, 0).unwrap();
    assert_eq!(open(&mut p.client, &packet), Err(OpenError::KeysNotReady));
    p.client.on_handshake_complete();
    open(&mut p.client, &packet).unwrap();
}

#[test]
fn zero_rtt_keys_can_be_dropped_and_are_installed_once() {
    let mut client = PacketProtection::new(Side::Client, initial(Side::Client));
    client.install_zero_rtt_keys(zero_rtt().0);
    client.discard_zero_rtt_keys();
    assert!(!client.can_seal(ZeroRtt));
    assert_eq!(client.next_discarded(), Some(ZeroRtt));
    client.install_zero_rtt_keys(zero_rtt().0);
    assert!(!client.can_seal(ZeroRtt), "discarded keys came back");
    assert_eq!(client.next_discarded(), None);

    let mut p = pair();
    p.server.install_zero_rtt_keys(zero_rtt().1);
    p.server.on_handshake_complete();
    let packet = seal(&mut p.client, OneRtt, 0).unwrap();
    let mut forged = packet.clone();
    *forged.bytes.last_mut().unwrap() ^= 1;
    assert!(open(&mut p.server, &forged).is_err());
    assert_eq!(
        p.server.poll_timeout(),
        None,
        "a forged packet proves nothing"
    );
    open(&mut p.server, &packet).unwrap();
    // Installing them again does not prolong them.
    p.server.install_zero_rtt_keys(zero_rtt().1);
    assert_eq!(p.server.poll_timeout(), Some(at(300)));
}

/// RFC 9001 §6.4, §6.5.
#[test]
fn old_one_rtt_keys_stay_for_three_ptos_after_an_update() {
    let mut p = confirmed_pair();
    let late = seal(&mut p.client, OneRtt, 0).unwrap();
    let too_late = seal(&mut p.client, OneRtt, 1).unwrap();
    assert!(p.client.update_keys(at(0), PTO));
    let updated = seal(&mut p.client, OneRtt, 2).unwrap();
    open_at(&mut p.server, &updated, at(10)).unwrap();
    // A duplicate changes nothing.
    open_at(&mut p.server, &updated, at(20)).unwrap();
    assert_eq!(p.server.poll_timeout(), Some(at(310)));
    p.server.handle_timeout(at(309));
    assert_eq!(open(&mut p.server, &late).unwrap().key_generation, 0);
    p.server.handle_timeout(at(310));
    assert_eq!(p.server.poll_timeout(), None);
    assert_eq!(
        open(&mut p.server, &too_late),
        Err(OpenError::AuthenticationFailed)
    );
}

/// RFC 9001 §6.2.
#[test]
fn a_second_update_before_an_acknowledgment_ends_the_connection() {
    let mut p = confirmed_pair();
    assert!(p.client.update_keys(at(0), PTO));
    let first = seal(&mut p.client, OneRtt, 0).unwrap();
    // A client that does not wait for the acknowledgment.
    p.client.one_rtt.as_mut().unwrap().phases.update();
    let second = seal(&mut p.client, OneRtt, 1).unwrap();
    open(&mut p.server, &first).unwrap();
    assert_eq!(
        code(open(&mut p.server, &second).unwrap_err()),
        TransportErrorCode::KEY_UPDATE_ERROR
    );
}

/// RFC 9001 §6.1, §6.6.
#[test]
fn no_update_starts_by_itself_before_confirmation() {
    let mut p = pair();
    p.client.on_handshake_complete();
    p.server.on_handshake_complete();
    // The confidentiality limit of the test keys is 2^23.
    let almost = (1 << 23) - 1;
    let phases = |p: &mut PacketProtection, packets| {
        p.one_rtt.as_mut().unwrap().phases.set_sealed(packets);
    };
    phases(&mut p.server, almost);
    assert!(p.server.is_seal_limit_near());
    let packet = seal(&mut p.server, OneRtt, 0).unwrap();
    assert_eq!(open(&mut p.client, &packet).unwrap().key_generation, 0);
    assert_eq!(
        seal(&mut p.server, OneRtt, 1).err(),
        Some(SealError::LimitReached)
    );

    p.server.on_handshake_confirmed();
    assert!(!p.server.is_seal_limit_near());
    let packet = seal(&mut p.server, OneRtt, 1).unwrap();
    assert_eq!(open(&mut p.client, &packet).unwrap().key_generation, 1);
}

/// RFC 9001 §6.6: the integrity limit counts packets under all keys.
#[test]
fn forged_packets_count_at_every_level() {
    let mut p = pair();
    p.server.on_handshake_complete();
    for (count, level) in [(1, Initial), (2, Handshake), (3, OneRtt)] {
        let mut forged = seal(&mut p.client, level, 0).unwrap();
        *forged.bytes.last_mut().unwrap() ^= 1;
        assert_eq!(
            open(&mut p.server, &forged),
            Err(OpenError::AuthenticationFailed)
        );
        assert_eq!(p.server.failed, count);
    }
}

/// RFC 9369 §4.1: while the version changes, Initial packets come in both.
#[test]
fn the_initial_keys_of_two_versions_are_kept_apart() {
    let cid = ConnectionId::new(&[1, 2, 3, 4]).unwrap();
    let keys = |side| TestCrypto::new(1).initial_keys(Version::V2, &cid, side);
    let mut p = pair();
    let open_other = |to: &mut PacketProtection, packet: &Packet| {
        let mut bytes = packet.bytes.clone();
        let header = to.unprotect_other_initial_header(&mut bytes, packet.pn_offset)?;
        to.open(header, packet.number, &mut bytes, at(0), PTO)
    };
    let first = seal(&mut p.client, Initial, 1).unwrap();
    let unavailable = Err(OpenError::KeysUnavailable);
    assert_eq!(open_other(&mut p.server, &first), unavailable);
    // Without other keys there is nothing to change to.
    p.server.switch_initial_keys();
    open(&mut p.server, &first).unwrap();

    p.server.add_initial_keys(keys(Side::Server).unwrap());
    p.server.switch_initial_keys();
    let failed = Err(OpenError::AuthenticationFailed);
    // The wrong keys show another length of the packet number.
    let open_wrong = |to: &mut PacketProtection, packet: &Packet| {
        let mut bytes = packet.bytes.clone();
        let header = to.unprotect_header(Initial, &mut bytes, packet.pn_offset)?;
        to.open(header, packet.number, &mut bytes, at(0), PTO)
    };
    assert_eq!(open_wrong(&mut p.server, &first), failed);
    open_other(&mut p.server, &first).unwrap();
    let answer = seal(&mut p.server, Initial, 1).unwrap();
    assert_eq!(open_wrong(&mut p.client, &answer), failed);
    p.client.add_initial_keys(keys(Side::Client).unwrap());
    open_other(&mut p.client, &answer).unwrap();
    p.client.switch_initial_keys();
    open(&mut p.client, &answer).unwrap();
    open(&mut p.server, &seal(&mut p.client, Initial, 2).unwrap()).unwrap();

    // They go together.
    seal(&mut p.client, Handshake, 1).unwrap();
    while p.client.next_discarded().is_some() {}
    assert_eq!(open(&mut p.client, &answer), unavailable);
    assert_eq!(open_other(&mut p.client, &answer), unavailable);
    p.client.add_initial_keys(keys(Side::Client).unwrap());
    assert_eq!(open_other(&mut p.client, &answer), unavailable);
}

/// RFC 10069 §2.4.
#[test]
fn each_path_has_packet_numbers_of_its_own() {
    let mut pair = confirmed_pair();
    let mut sealed = Vec::new();
    for path in [0, 1, u32::MAX] {
        let mut packet = unsealed(OneRtt, 7, b"payload");
        let offset = packet.pn_offset;
        let mut seal = |bytes: &mut [u8]| pair.client.seal_on_path(path, 7, bytes, offset);
        seal(&mut packet.bytes).unwrap();
        let again = seal(&mut unsealed(OneRtt, 7, b"payload").bytes);
        assert_eq!(again, Err(SealError::PacketNumberReused));
        sealed.push((path, packet));
    }
    for (path, packet) in &sealed {
        for other in [0, 1, u32::MAX] {
            let mut bytes = packet.bytes.clone();
            let header = pair.server.unprotect_header(OneRtt, &mut bytes, 5).unwrap();
            let opened = pair
                .server
                .open_on_path(other, header, 7, &mut bytes, at(0), PTO);
            assert_eq!(opened.is_ok(), other == *path, "{path} as {other}");
        }
    }

    // Only 1-RTT packets have other paths than 0.
    let mut pair = self::pair();
    let mut packet = seal(&mut pair.client, Handshake, 0).unwrap();
    let offset = packet.pn_offset;
    let header = pair
        .server
        .unprotect_header(Handshake, &mut packet.bytes, offset);
    let opened = pair
        .server
        .open_on_path(1, header.unwrap(), 0, &mut packet.bytes, at(0), PTO);
    assert_eq!(opened, Err(OpenError::KeysUnavailable));
}
