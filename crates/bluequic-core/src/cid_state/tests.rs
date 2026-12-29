#![allow(clippy::unwrap_used)]

use super::*;

fn cid(value: u8) -> ConnectionId {
    ConnectionId::new(&[value; 8]).unwrap()
}

fn token(value: u8) -> ResetToken {
    ResetToken::new([value; 16])
}

fn new(sequence: u8, retire_prior_to: u64) -> NewConnectionId {
    NewConnectionId {
        sequence: sequence.into(),
        retire_prior_to,
        id: cid(sequence),
        reset_token: token(sequence),
    }
}

fn remote(limit: usize) -> RemoteIds {
    RemoteIds::new(cid(0), limit)
}

/// The sequence numbers of the RETIRE_CONNECTION_ID frames to send.
fn retired(ids: &mut RemoteIds) -> Vec<u64> {
    let mut sent = Vec::new();
    ids.write_frames(&mut Vec::new(), 1000, None, &mut sent);
    let sequence = |frame: &SentFrame| match frame {
        SentFrame::RetireConnectionId { sequence, .. } => *sequence,
        _ => u64::MAX,
    };
    sent.iter().map(sequence).collect()
}

fn code<T>(result: Result<T, TransportError>) -> Option<TransportErrorCode> {
    result.err().map(|error| error.code)
}

const VIOLATION: Option<TransportErrorCode> = Some(TransportErrorCode::PROTOCOL_VIOLATION);
const LIMIT: Option<TransportErrorCode> = Some(TransportErrorCode::CONNECTION_ID_LIMIT_ERROR);

#[test]
fn issues_up_to_the_limit_and_replaces_retired_ones() {
    let mut ids = LocalIds::new(cid(0), token(0));
    assert_eq!(ids.wanted(), 0);
    ids.set_limit(3);
    assert_eq!(ids.wanted(), 2);
    ids.issue(&[(cid(1), token(1)), (cid(2), token(2))]);
    assert_eq!(ids.wanted(), 0);
    // The peer cannot retire what it was not told.
    assert_eq!(code(ids.on_retire(1, &cid(0))), VIOLATION);

    let mut sent = Vec::new();
    ids.write_frames(&mut Vec::new(), 1000, None, &mut sent);
    let frame = |sequence| SentFrame::NewConnectionId { path: 0, sequence };
    assert_eq!(sent, [frame(1), frame(2)]);

    assert_eq!(ids.on_retire(1, &cid(0)), Ok(Some(cid(1))));
    assert_eq!(ids.on_retire(1, &cid(0)), Ok(None));
    assert_eq!(ids.wanted(), 1);
    ids.on_loss(1);
    assert!(!ids.has_pending());
    ids.on_loss(2);
    assert!(ids.has_pending());

    assert_eq!(code(ids.on_retire(3, &cid(0))), VIOLATION);
    assert_eq!(code(ids.on_retire(2, &cid(2))), VIOLATION);
}

#[test]
fn spare_ids_are_known_to_the_peer_and_not_used() {
    let mut ids = LocalIds::new(cid(0), token(0));
    ids.set_limit(5);
    for value in 1..5 {
        ids.issue(&[(cid(value), token(value))]);
    }
    ids.write_frames(&mut Vec::new(), 1000, None, &mut Vec::new());
    // Sent, but maybe lost.
    assert!(!ids.has_spare(0));
    for sequence in 1..5 {
        ids.on_ack(sequence);
    }
    assert!(ids.has_spare(3) && !ids.has_spare(4));

    // The one of the handshake is no news, nor is one from elsewhere.
    assert!(!ids.on_used(&cid(0)) && !ids.on_used(&cid(9)));
    // Whoever uses the second one has used the first.
    assert!(ids.on_used(&cid(2)));
    assert!(ids.has_spare(1) && !ids.has_spare(2));
    assert!(!ids.on_used(&cid(2)) && !ids.on_used(&cid(1)));
    ids.on_ack(1);
    assert!(!ids.has_spare(2));

    // One can be retired without use.
    ids.on_retire(4, &cid(2)).unwrap();
    ids.on_ack(4);
    assert!(ids.has_spare(0) && !ids.has_spare(1));

    let ids = LocalIds::new(ConnectionId::EMPTY, token(0));
    assert!(ids.has_spare(100));
}

#[test]
fn ids_to_be_replaced_are_not_spare() {
    let mut ids = LocalIds::new(cid(0), token(0));
    ids.set_limit(3);
    ids.issue(&[(cid(1), token(1)), (cid(2), token(2))]);
    ids.write_frames(&mut Vec::new(), 1000, None, &mut Vec::new());
    ids.on_ack(1);
    ids.on_ack(2);
    assert!(ids.has_spare(1));

    ids.renew();
    let new = [3, 4, 5].map(|value| (cid(value), token(value)));
    ids.issue(&new);
    assert!(!ids.has_spare(0));
    // An acknowledgment that comes late changes nothing.
    ids.on_ack(2);
    assert!(!ids.has_spare(0));
    ids.write_frames(&mut Vec::new(), 1000, None, &mut Vec::new());
    for sequence in 3..6 {
        ids.on_ack(sequence);
    }
    // The peer needs one of them for the path that it has.
    assert!(ids.has_spare(1) && !ids.has_spare(2));
    assert!(ids.on_used(&cid(3)));
    assert!(ids.has_spare(1) && !ids.has_spare(2));
}

#[test]
fn zero_length_ids_are_never_issued_or_retired() {
    let mut ids = LocalIds::new(ConnectionId::EMPTY, token(0));
    ids.set_limit(4);
    assert_eq!(ids.wanted(), 0);
    assert_eq!(code(ids.on_retire(0, &ConnectionId::EMPTY)), VIOLATION);

    let mut ids = RemoteIds::new(ConnectionId::EMPTY, 4);
    assert_eq!(code(ids.on_new(&new(1, 0))), VIOLATION);
    assert_eq!(ids.take().map(|remote| remote.sequence), Some(0));
    ids.retire(0);
    assert!(!ids.has_pending());
}

#[test]
fn paths_take_ids_and_retire_them() {
    let mut ids = remote(3);
    assert_eq!(ids.take(), None);
    ids.on_new(&new(2, 0)).unwrap();
    ids.on_new(&new(1, 0)).unwrap();
    ids.on_new(&new(1, 0)).unwrap();
    let taken = ids.take().unwrap();
    assert_eq!((taken.sequence, taken.token), (1, Some(token(1))));
    ids.retire(1);
    assert_eq!(retired(&mut ids), [1]);
    // A repeated frame does not bring it back.
    ids.on_new(&new(1, 0)).unwrap();
    assert_eq!(ids.take().map(|remote| remote.sequence), Some(2));
    assert_eq!(ids.take(), None);
    ids.on_loss(1);
    assert_eq!(retired(&mut ids), [1]);
    ids.on_ack(1);
    ids.on_loss(1);
    assert!(!ids.has_pending());
}

#[test]
fn retire_prior_to_displaces_ids_before_the_limit_applies() {
    let mut ids = remote(2);
    ids.on_new(&new(1, 0)).unwrap();
    assert_eq!(ids.on_new(&new(3, 2)), Ok(()));
    assert!(ids.get(0).is_none());
    assert_eq!(retired(&mut ids), [0, 1]);
    assert_eq!(ids.get(0), None);
    // A smaller value than before changes nothing.
    assert_eq!(ids.on_new(&new(2, 1)), Ok(()));
    ids.on_new(&new(1, 1)).unwrap();
    assert!(!ids.has_pending());
    assert_eq!(ids.take().map(|remote| remote.sequence), Some(2));
    assert_eq!(code(ids.on_new(&new(4, 2))), LIMIT);
}

#[test]
fn contradictions_are_violations() {
    let mut ids = remote(4);
    ids.on_new(&new(1, 0)).unwrap();
    for frame in [
        NewConnectionId {
            id: cid(9),
            ..new(1, 0)
        },
        NewConnectionId {
            reset_token: token(9),
            ..new(1, 0)
        },
        NewConnectionId {
            sequence: 2,
            ..new(1, 0)
        },
        NewConnectionId {
            id: cid(0),
            ..new(2, 0)
        },
    ] {
        assert_eq!(code(ids.on_new(&frame)), VIOLATION, "{frame:?}");
    }
}

#[test]
fn a_peer_cannot_make_us_track_endless_retirements() {
    let mut ids = remote(2);
    let result = (1..100).try_for_each(|sequence| {
        let result = ids.on_new(&new(sequence, sequence.into()));
        retired(&mut ids);
        result.map(|_| ())
    });
    assert_eq!(code(result), LIMIT);
}

#[test]
fn left_out_sequence_numbers_are_limited() {
    let mut ids = remote(2);
    let results = (1..20).map(|i| {
        let result = ids.on_new(&new(2 * i, 0));
        if let Some(remote) = ids.take() {
            ids.retire(remote.sequence);
        }
        ids.pending.clear();
        code(result)
    });
    assert_eq!(results.collect::<Vec<_>>()[4..6], [None, LIMIT]);
}
