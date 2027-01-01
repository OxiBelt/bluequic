use alloc::vec::Vec;

use super::*;
use crate::crypto::Keys;
use crate::crypto::protection::tests::one_rtt_keys;

pub(super) const PTO: Duration = Duration::from_millis(100);

pub(super) fn at(ms: u64) -> Instant {
    Instant::from_origin(Duration::from_millis(ms))
}

/// Both ends of a connection.
pub(super) fn pair() -> (KeyPhases, KeyPhases) {
    let [client, server] = one_rtt_keys().map(|(Keys { local, remote }, next)| {
        KeyPhases::new(local.packet, remote.packet, Upcoming::derived(next))
    });
    (client, server)
}

/// A sealed packet: its number, Key Phase bit and protected payload.
pub(super) type Packet = (u64, bool, Vec<u8>);

/// The bit is part of the header, which is authenticated.
fn header(phase: bool) -> &'static [u8] {
    if phase { b"header 1" } else { b"header 0" }
}

pub(super) fn seal(from: &mut KeyPhases, pn: u64) -> Packet {
    seal_on(from, 0, pn)
}

pub(super) fn seal_on(from: &mut KeyPhases, path: u32, pn: u64) -> Packet {
    let mut payload = b"ping".to_vec();
    let phase = from.key_phase();
    let tag = from.seal(path, pn, header(phase), &mut payload).unwrap();
    payload.extend_from_slice(&tag);
    (pn, phase, payload)
}

pub(super) fn open(to: &mut KeyPhases, packet: &Packet, now: Instant) -> Result<u64, PhaseError> {
    open_on(to, 0, packet, now)
}

pub(super) fn open_on(
    to: &mut KeyPhases,
    path: u32,
    packet: &Packet,
    now: Instant,
) -> Result<u64, PhaseError> {
    let (pn, phase, mut payload) = packet.clone();
    let (len, generation) = to.open((path, pn), phase, header(phase), &mut payload, (now, PTO))?;
    assert_eq!(&payload[..len], b"ping");
    Ok(generation)
}

#[test]
fn an_update_carries_over_to_the_peer_and_back() {
    let (mut a, mut b) = pair();
    open(&mut b, &seal(&mut a, 0), at(0)).unwrap();
    assert!(a.may_update(at(0), PTO));
    a.update();
    assert!(a.key_phase());
    assert!(!a.may_update(at(1_000_000), PTO), "not acknowledged");

    assert_eq!(open(&mut b, &seal(&mut a, 1), at(1)), Ok(1));
    assert!(b.key_phase(), "the peer sends with the new keys too");
    let ack = seal(&mut b, 0);
    let generation = open(&mut a, &ack, at(2)).unwrap();
    a.on_ack_received((0, 1), generation, at(2)).unwrap();
    assert!(!a.may_update(at(301), PTO), "within three PTOs");
    assert!(a.may_update(at(302), PTO));

    // Many more updates, from alternating sides.
    let mut now = 1_000;
    for round in 2..20 {
        let (x, y) = if round % 2 == 0 {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        // Whoever starts this round has had its keys acknowledged.
        x.acknowledged.get_or_insert(at(now));
        x.update();
        assert_eq!(open(y, &seal(x, round * 2), at(now)), Ok(round));
        assert_eq!(open(x, &seal(y, round * 2), at(now)), Ok(round));
        now += 1_000;
    }
}

#[test]
fn reordered_packets_of_the_old_phase_open_until_the_keys_expire() {
    let (mut a, mut b) = pair();
    let late = [seal(&mut a, 0), seal(&mut a, 1)];
    a.update();
    open(&mut b, &seal(&mut a, 2), at(10)).unwrap();
    assert_eq!(b.expiry(), Some(at(310)));
    assert_eq!(open(&mut b, &late[0], at(20)), Ok(0));
    b.expire(at(309));
    b.expire(at(310));
    assert_eq!(b.expiry(), None);
    assert_eq!(
        open(&mut b, &late[1], at(311)),
        Err(PhaseError::Authentication)
    );
    // The failed attempt with the next keys changed nothing.
    assert_eq!(b.generation, 1);
    assert_eq!(open(&mut b, &seal(&mut a, 3), at(312)), Ok(1));
}

#[test]
fn the_side_that_updates_keeps_the_old_keys_until_the_peer_follows() {
    let (mut a, mut b) = pair();
    a.update();
    a.expire(at(1_000_000));
    assert_eq!(a.expiry(), None);
    // The peer has not seen the update yet.
    assert_eq!(open(&mut a, &seal(&mut b, 5), at(1)), Ok(0));
    open(&mut b, &seal(&mut a, 0), at(2)).unwrap();
    assert_eq!(open(&mut a, &seal(&mut b, 6), at(3)), Ok(1));
    assert_eq!(a.expiry(), Some(at(303)));
}

#[test]
fn a_forged_key_phase_changes_nothing() {
    let (mut a, mut b) = pair();
    let (pn, phase, payload) = seal(&mut a, 0);
    assert_eq!(
        open(&mut b, &(pn, !phase, payload.clone()), at(0)),
        Err(PhaseError::Authentication)
    );
    assert_eq!(b.generation, 0);
    assert_eq!(open(&mut b, &(pn, phase, payload), at(0)), Ok(0));
}

#[test]
fn a_second_update_without_an_answer_is_an_error() {
    let (mut a, mut b) = pair();
    a.update();
    open(&mut b, &seal(&mut a, 0), at(0)).unwrap();
    a.update();
    assert_eq!(
        open(&mut b, &seal(&mut a, 1), at(1)),
        Err(PhaseError::KeyUpdate(
            "two key updates without an acknowledgment"
        ))
    );
}

#[test]
fn old_keys_for_a_higher_packet_number_are_an_error() {
    // Packet 5 under the old keys, packet 4 under the new ones.
    let (mut a, mut b) = pair();
    let old = seal(&mut a, 5);
    a.update();
    let new = seal(&mut a, 4);
    open(&mut b, &old, at(0)).unwrap();
    assert_eq!(
        open(&mut b, &new, at(0)),
        Err(PhaseError::KeyUpdate(OLD_KEYS))
    );

    // The same with the update already seen, and the old packet late.
    let (mut a, mut b) = pair();
    let old = seal(&mut a, 5);
    a.update();
    let (new, last) = (seal(&mut a, 4), seal(&mut a, 6));
    open(&mut b, &last, at(0)).unwrap();
    open(&mut b, &old, at(0)).unwrap();
    assert_eq!(
        open(&mut b, &new, at(0)),
        Err(PhaseError::KeyUpdate(OLD_KEYS))
    );
}

#[test]
fn an_acknowledgment_under_old_keys_for_new_packets_is_an_error() {
    let (mut a, mut b) = pair();
    seal(&mut a, 0);
    a.update();
    seal(&mut a, 1);
    let generation = open(&mut a, &seal(&mut b, 0), at(0)).unwrap();
    assert_eq!(generation, 0);
    // Packet 0 went out under the old keys.
    a.on_ack_received((0, 0), generation, at(0)).unwrap();
    assert_eq!(a.acknowledged, None);
    assert!(a.on_ack_received((0, 1), generation, at(0)).is_err());
}

#[test]
fn keys_are_updated_ahead_of_the_confidentiality_limit() {
    let (mut a, _) = pair();
    let limit = a.sending.key.confidentiality_limit();
    a.sending.packets = limit - limit / 4 - 1;
    a.update_for_limit();
    assert_eq!(a.generation, 0);
    seal(&mut a, 7);
    a.update_for_limit();
    assert_eq!(a.generation, 1);
    assert_eq!(a.sending.packets, 0);

    // The peer never acknowledges: no further update, so the keys run out.
    a.sending.packets = limit - CLOSE_RESERVE - 1;
    a.update_for_limit();
    assert_eq!(a.generation, 1);
    assert!(!a.is_limit_near(true));
    seal(&mut a, 8);
    assert!(a.is_limit_near(true));
    // Enough is left to say so, but nothing goes past the limit.
    for pn in 0..CLOSE_RESERVE {
        assert!(a.seal(0, 9 + pn, b"", &mut []).is_ok());
    }
    assert_eq!(a.sending.packets, limit);
    assert_eq!(a.seal(0, 1_000, b"", &mut []), Err(SealError::LimitReached));
}

/// RFC 10069 §2.5: the paths share the keys, but not the packet numbers.
#[test]
fn packet_numbers_are_compared_within_a_path() {
    let (mut a, mut b) = pair();
    let late = seal_on(&mut a, 1, 90);
    open(&mut b, &seal(&mut a, 80), at(0)).unwrap();
    a.update();
    // Below the number of the other path that the old keys protected.
    assert_eq!(
        open_on(&mut b, 1, &seal_on(&mut a, 1, 91), at(1)),
        Ok(1),
        "an update may come on any path"
    );
    assert_eq!(open(&mut b, &seal(&mut a, 81), at(1)), Ok(1));
    assert_eq!(open_on(&mut b, 1, &late, at(2)), Ok(0));
    // Nothing of the new phase came on path 2 yet.
    let (mut a, mut b) = pair();
    let late = seal_on(&mut a, 2, 5);
    a.update();
    open(&mut b, &seal(&mut a, 0), at(0)).unwrap();
    assert_eq!(open_on(&mut b, 2, &late, at(1)), Ok(0));
    let new = seal_on(&mut a, 2, 4);
    assert_eq!(
        open_on(&mut b, 2, &new, at(1)),
        Err(PhaseError::KeyUpdate(OLD_KEYS))
    );

    // Nor after another update, while the keys of the first one are kept.
    let (mut a, mut b) = pair();
    let late = seal_on(&mut a, 2, 5);
    a.update();
    open(&mut b, &seal(&mut a, 0), at(0)).unwrap();
    seal(&mut b, 0);
    a.update();
    assert!(b.previous.is_some());
    assert_eq!(open_on(&mut b, 2, &seal_on(&mut a, 2, 6), at(1)), Ok(2));
    let forged = open_on(&mut b, 3, &late, at(1));
    assert_eq!(forged, Err(PhaseError::Authentication));

    // The peer acknowledges packet 0 of path 2, not that of path 0.
    let (mut a, _) = pair();
    seal(&mut a, 0);
    a.update();
    seal_on(&mut a, 2, 0);
    a.on_ack_received((0, 0), 0, at(0)).unwrap();
    assert_eq!(a.acknowledged, None);
    a.on_ack_received((2, 0), 1, at(0)).unwrap();
    assert_eq!(a.acknowledged, Some(at(0)));
    a.forget_path(2);
    assert!(a.sending.first.is_empty());
}
