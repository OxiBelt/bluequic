use super::super::tests::{PTO, at, open, open_on, pair, seal, seal_on};
use super::super::{CLOSE_RESERVE, PhaseError};
use super::*;
use crate::testing::test_keys;
use crate::types::Side;

/// Both ends, client first, once Extended Key Update is negotiated.
fn negotiated() -> (KeyPhases, KeyPhases) {
    let (mut a, mut b) = pair();
    for side in [&mut a, &mut b] {
        side.upcoming = Upcoming::Exchanged(None);
    }
    (a, b)
}

fn new_keys(exchange: u8, side: Side) -> PacketKeys {
    test_keys([exchange; 16], side)
}

/// The peer opens packet `pn` and acknowledges it in its own packet `pn`.
fn acknowledge(from: &mut KeyPhases, to: &mut KeyPhases, pn: u64, now: u64) {
    open(to, &seal(from, pn), at(now)).unwrap();
    let generation = open(from, &seal(to, pn), at(now)).unwrap();
    from.on_ack_received((0, pn), generation, at(now)).unwrap();
}

#[test]
fn the_responder_waits_for_a_packet_with_the_new_keys() {
    let (mut a, mut b) = negotiated();
    acknowledge(&mut a, &mut b, 0, 0);
    // The response of `b` is on its way: it has the keys, `a` does not.
    b.on_exchange(new_keys(1, Side::Server), false).unwrap();
    assert!(!b.key_phase());
    assert_eq!(b.exchange_permitted_at(PTO), None);
    assert_eq!(open(&mut b, &seal(&mut a, 1), at(1)), Ok(0));
    assert_eq!(open(&mut a, &seal(&mut b, 1), at(1)), Ok(0));

    a.on_exchange(new_keys(1, Side::Client), true).unwrap();
    assert!(a.key_phase());
    // `b` has not seen that, and `a` still opens the old packets.
    assert_eq!(open(&mut a, &seal(&mut b, 2), at(2)), Ok(0));
    assert_eq!(open(&mut b, &seal(&mut a, 2), at(3)), Ok(1));
    assert!(b.key_phase());
    assert_eq!(open(&mut a, &seal(&mut b, 3), at(4)), Ok(1));
    assert_eq!(a.expiry(), Some(at(304)));
}

#[test]
fn no_key_update_happens_without_an_exchange() {
    // `a` ignores what was negotiated, and derives the keys of RFC 9001 §6.
    let (mut a, _) = pair();
    let (_, mut b) = negotiated();
    a.update();
    let result = open(&mut b, &seal(&mut a, 0), at(0));
    assert_eq!(result, Err(PhaseError::Authentication));
    assert_eq!(b.generation(), 0);

    // It changes the bit, and keeps the keys.
    for generation in 0..2 {
        let (mut a, mut b) = negotiated();
        if generation == 1 {
            b.on_exchange(new_keys(1, Side::Server), false).unwrap();
            a.on_exchange(new_keys(1, Side::Client), true).unwrap();
            acknowledge(&mut a, &mut b, 0, 0);
        }
        a.generation += 1;
        assert_eq!(
            open(&mut b, &seal(&mut a, 1), at(1)),
            Err(PhaseError::KeyUpdate(WITHOUT_EXCHANGE))
        );
        assert_eq!(b.generation(), generation);
    }
}

/// Whoever changes the bit of a genuine packet must not end the connection.
#[test]
fn a_forged_key_phase_is_only_dropped() {
    let (mut a, mut b) = negotiated();
    let (pn, phase, payload) = seal(&mut a, 0);
    assert_eq!(
        open(&mut b, &(pn, !phase, payload.clone()), at(0)),
        Err(PhaseError::Authentication)
    );
    assert_eq!(open(&mut b, &(pn, phase, payload), at(0)), Ok(0));
}

#[test]
fn this_side_changes_keys_only_after_an_exchange() {
    let (mut a, _) = negotiated();
    assert!(!a.may_update(at(1_000), PTO));
    a.update();
    let limit = a.sending.key.confidentiality_limit();
    a.sending.packets = limit - limit / 4 - 1;
    assert!(!a.needs_exchange());
    a.sending.packets += 1;
    assert!(a.needs_exchange());
    a.update_for_limit();
    assert_eq!(a.generation(), 0);
    // No exchange replaced the keys in time.
    a.sending.packets = limit - CLOSE_RESERVE - 1;
    assert!(!a.is_limit_near(true));
    a.sending.packets += 1;
    assert!(a.is_limit_near(true));
}

#[test]
fn the_responder_waits_even_near_the_limit() {
    let (_, mut b) = negotiated();
    b.on_exchange(new_keys(1, Side::Server), false).unwrap();
    b.set_sealed(b.sending.key.confidentiality_limit() - 1);
    b.update_for_limit();
    assert!(!b.may_update(at(1_000), PTO));
    assert_eq!(b.generation(), 0);
    assert!(b.is_limit_near(true));
}

#[test]
fn an_exchange_waits_for_the_last_one() {
    let (mut a, mut b) = negotiated();
    assert_eq!(a.exchange_permitted_at(PTO), Some(at(0)));
    b.on_exchange(new_keys(1, Side::Server), false).unwrap();
    assert!(b.on_exchange(new_keys(2, Side::Server), false).is_err());

    a.on_exchange(new_keys(1, Side::Client), true).unwrap();
    assert_eq!(a.exchange_permitted_at(PTO), None);
    assert_eq!([a.peer_generation(), b.peer_generation()], [0, 0]);
    acknowledge(&mut a, &mut b, 0, 10);
    assert_eq!(a.exchange_permitted_at(PTO), Some(at(310)));
    assert_eq!([a.peer_generation(), b.peer_generation()], [1, 1]);
    assert_eq!(b.exchange_permitted_at(PTO), None);
    acknowledge(&mut b, &mut a, 1, 20);
    assert_eq!(b.exchange_permitted_at(PTO), Some(at(320)));
    a.on_exchange(new_keys(2, Side::Client), false).unwrap();
}

/// RFC 10069 §2.5: any path can show that the peer has the new keys.
#[test]
fn an_exchange_counts_on_every_path() {
    let (mut a, mut b) = negotiated();
    for path in [0, 2] {
        open_on(&mut b, path, &seal_on(&mut a, path, 7), at(0)).unwrap();
    }
    b.on_exchange(new_keys(1, Side::Server), false).unwrap();
    a.on_exchange(new_keys(1, Side::Client), true).unwrap();
    assert_eq!(open_on(&mut b, 2, &seal_on(&mut a, 2, 8), at(1)), Ok(1));
    assert_eq!(open_on(&mut a, 2, &seal_on(&mut b, 2, 0), at(2)), Ok(1));
    a.on_ack_received((2, 8), 1, at(2)).unwrap();
    assert_eq!(a.exchange_permitted_at(PTO), Some(at(302)));
    // That holds when the path is gone.
    b.forget_path(2);
    assert_eq!([b.peer_generation(), b.generation()], [1, 1]);
}

#[test]
fn late_packets_open_across_many_exchanges() {
    let (mut a, mut b) = negotiated();
    for round in 1..20u8 {
        let pn = u64::from(round) * 10;
        let now = u64::from(round) * 1_000;
        let late = seal(&mut a, pn);
        let (starts, answers, sides) = if round % 2 == 0 {
            (&mut a, &mut b, [Side::Client, Side::Server])
        } else {
            (&mut b, &mut a, [Side::Server, Side::Client])
        };
        answers
            .on_exchange(new_keys(round, sides[1]), false)
            .unwrap();
        starts.on_exchange(new_keys(round, sides[0]), true).unwrap();
        acknowledge(starts, answers, pn + 1, now);
        acknowledge(answers, starts, pn + 2, now);
        let generation = u64::from(round);
        assert_eq!((a.generation(), b.generation()), (generation, generation));
        assert_eq!(open(&mut b, &late, at(now + 299)), Ok(generation - 1));
        b.expire(at(now + 300));
        assert_eq!(
            open(&mut b, &late, at(now + 301)),
            Err(PhaseError::Authentication)
        );
        a.expire(at(now + 300));
    }
}

#[test]
fn keys_from_an_exchange_need_the_negotiation() {
    let (mut a, _) = pair();
    assert!(a.on_exchange(new_keys(1, Side::Client), true).is_err());
    assert_eq!(a.generation(), 0);
}
