#![allow(clippy::unwrap_used, clippy::panic, clippy::single_range_in_vec_init)]

use alloc::vec;
use alloc::vec::Vec;
use core::ops::RangeInclusive;

use super::*;

const LEVELS: [EncryptionLevel; 4] = [
    EncryptionLevel::Initial,
    EncryptionLevel::ZeroRtt,
    EncryptionLevel::Handshake,
    EncryptionLevel::OneRtt,
];

fn parse(bytes: &[u8]) -> Result<Vec<Frame<'_>>, TransportError> {
    Frames::new(bytes, EncryptionLevel::OneRtt)?.collect()
}

fn parse_error(bytes: &[u8]) -> TransportErrorCode {
    parse(bytes).unwrap_err().code
}

fn id(value: u64) -> StreamId {
    StreamId::from_u64(value).unwrap()
}

/// One frame of every type but ACK, with fields of all sizes.
fn samples() -> Vec<Frame<'static>> {
    let code = VarInt::from_u32(0x4321);
    #[allow(unused_mut, reason = "extensions add to it")]
    let mut frames = vec![
        Frame::Padding,
        Frame::Ping,
        Frame::ResetStream {
            id: id(4),
            error_code: code,
            final_size: 1 << 40,
        },
        Frame::ResetStreamAt {
            id: id(4),
            error_code: code,
            final_size: 1 << 40,
            reliable_size: 1 << 40,
        },
        Frame::StopSending {
            id: id(9),
            error_code: code,
        },
        Frame::Crypto {
            offset: 70,
            data: b"handshake",
        },
        Frame::NewToken { token: b"token" },
        Frame::Stream {
            id: id(0),
            offset: 0,
            data: b"",
            fin: true,
        },
        Frame::Stream {
            id: id(1000),
            offset: 1 << 30,
            data: b"data",
            fin: false,
        },
        Frame::MaxData((1 << 62) - 1),
        Frame::MaxStreamData { id: id(1), max: 5 },
        Frame::MaxStreams {
            dir: Dir::Bidi,
            max: 1 << 60,
        },
        Frame::MaxStreams {
            dir: Dir::Uni,
            max: 0,
        },
        Frame::DataBlocked { limit: 100 },
        Frame::StreamDataBlocked {
            id: id(3),
            limit: 200,
        },
        Frame::StreamsBlocked {
            dir: Dir::Bidi,
            limit: 3,
        },
        Frame::StreamsBlocked {
            dir: Dir::Uni,
            limit: 4,
        },
        Frame::NewConnectionId(NewConnectionId {
            sequence: 9,
            retire_prior_to: 9,
            id: ConnectionId::new(&[7; 20]).unwrap(),
            reset_token: ResetToken::new([8; 16]),
        }),
        Frame::RetireConnectionId { sequence: 2 },
        Frame::PathChallenge([1; 8]),
        Frame::PathResponse([2; 8]),
        Frame::ConnectionClose {
            code: TransportErrorCode::FLOW_CONTROL_ERROR,
            frame_type: 8,
            reason: b"too much",
        },
        Frame::ApplicationClose {
            code,
            reason: b"bye",
        },
        Frame::HandshakeDone,
        Frame::Multipath(PathFrame::Abandon {
            path: 70_000,
            error_code: TransportErrorCode::PATH_UNSTABLE_OR_POOR,
        }),
        Frame::Multipath(PathFrame::Status {
            path: 1,
            sequence: 2,
            status: PathStatus::Backup,
        }),
        Frame::Multipath(PathFrame::Status {
            path: 2,
            sequence: 1 << 40,
            status: PathStatus::Available,
        }),
        Frame::Multipath(PathFrame::NewConnectionId {
            path: 3,
            new: NewConnectionId {
                sequence: 1,
                retire_prior_to: 0,
                id: ConnectionId::new(&[9; 8]).unwrap(),
                reset_token: ResetToken::new([1; 16]),
            },
        }),
        Frame::Multipath(PathFrame::RetireConnectionId {
            path: 4,
            sequence: 5,
        }),
        Frame::Multipath(PathFrame::MaxPathId(u32::MAX.into())),
        Frame::Multipath(PathFrame::PathsBlocked { max: 6 }),
        Frame::Multipath(PathFrame::PathCidsBlocked {
            path: 7,
            next_sequence: 8,
        }),
        Frame::Datagram {
            data: b"",
            frame_size: 2,
        },
        Frame::Datagram {
            data: &[7; 100],
            frame_size: 103,
        },
    ];
    #[cfg(feature = "ack-frequency")]
    frames.extend([
        Frame::ImmediateAck,
        Frame::AckFrequency(AckFrequency {
            sequence: 70,
            threshold: 0,
            max_ack_delay: 25_000,
            reordering: (1 << 62) - 1,
        }),
    ]);
    frames
}

/// RFC 10069 §4: the types on the wire.
#[test]
fn frames_of_multiple_paths_have_their_types() {
    let types = samples().into_iter().filter_map(|frame| match frame {
        Frame::Multipath(frame) => Some(frame.ty()),
        _ => None,
    });
    let expected = [
        0x3e75, 0x3e76, 0x3e77, 0x3e78, 0x3e79, 0x3e7a, 0x3e7b, 0x3e7c,
    ];
    assert_eq!(types.collect::<Vec<_>>(), expected);
    let mut bytes = Vec::new();
    let max = Frame::Multipath(PathFrame::MaxPathId(5));
    max.write(&mut bytes);
    assert_eq!(bytes, [0x7e, 0x7a, 5]);
}

#[test]
fn path_acks_round_trip() {
    let counts = EcnCounts {
        ect0: 9,
        ect1: 0,
        ce: 1,
    };
    for (ecn, ty) in [(None, 0x3e), (Some(counts), 0x3f)] {
        let mut bytes = Vec::new();
        write_ack(&mut bytes, Some(5), [7..=9, 1..=2].into_iter(), 30, ecn);
        assert_eq!(bytes[..2], [ty, 5]);
        let frames = parse(&bytes).unwrap();
        let [Frame::Multipath(frame @ PathFrame::Ack { path: 5, ack })] = &frames[..] else {
            panic!("not one PATH_ACK: {frames:?}");
        };
        assert_eq!(frame.ty(), ty.into());
        assert_eq!((ack.largest, ack.delay, ack.ecn), (9, 30, ecn));
        assert_eq!(ack.ranges().collect::<Vec<_>>(), [7..=9, 1..=2]);
        assert!(!frames[0].is_ack_eliciting());
    }
}

#[test]
fn frames_round_trip() {
    let frames = samples();
    let mut payload = Vec::new();
    for frame in &frames {
        let start = payload.len();
        frame.write(&mut payload);
        assert_eq!(
            parse(&payload[start..]).unwrap(),
            core::slice::from_ref(frame)
        );
    }
    assert_eq!(parse(&payload).unwrap(), frames);
}

#[test]
fn every_truncation_of_a_frame_is_refused() {
    for frame in samples() {
        let mut bytes = Vec::new();
        frame.write(&mut bytes);
        for len in 1..bytes.len() {
            let code = parse_error(&bytes[..len]);
            assert_eq!(code, TransportErrorCode::FRAME_ENCODING_ERROR, "{frame:?}");
        }
    }
}

#[test]
fn stream_data_without_a_length_fills_the_packet() {
    let mut bytes = Vec::new();
    write_stream_header(&mut bytes, id(5), 77, None, true);
    bytes.extend_from_slice(b"rest");
    let expected = Frame::Stream {
        id: id(5),
        offset: 77,
        data: b"rest",
        fin: true,
    };
    assert_eq!(parse(&bytes).unwrap(), [expected]);
}

/// RFC 9221 §3, §4.
#[test]
fn datagrams_come_with_and_without_a_length() {
    let datagram = |data, frame_size| Frame::Datagram { data, frame_size };
    assert_eq!(parse(&[0x30]).unwrap(), [datagram(b"", 1)]);
    // PADDING and PING would follow if there were a length.
    let bytes = [0x30, 0, 1];
    assert_eq!(parse(&bytes).unwrap(), [datagram(&[0, 1], 3)]);
    let bytes = [0x31, 1, 9, 1];
    assert_eq!(parse(&bytes).unwrap(), [datagram(&[9], 3), Frame::Ping]);
    // The limit counts the length as it was sent.
    let bytes = [0x31, 0x40, 1, 9];
    assert_eq!(parse(&bytes).unwrap(), [datagram(&[9], 4)]);
    let error = parse_error(&[0x31, 2, 9]);
    assert_eq!(error, TransportErrorCode::FRAME_ENCODING_ERROR);
}

/// draft-ietf-quic-reliable-stream-reset §4.
#[test]
fn a_reliable_size_above_the_final_size_is_refused() {
    let frame = |reliable_size| {
        let mut bytes = Vec::new();
        let frame = Frame::ResetStreamAt {
            id: id(4),
            error_code: VarInt::from_u32(1),
            final_size: 10,
            reliable_size,
        };
        frame.write(&mut bytes);
        bytes
    };
    assert!(parse(&frame(10)).is_ok());
    let error = parse(&frame(11)).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::FRAME_ENCODING_ERROR);
    assert_eq!(error.frame_type, Some(ty::RESET_STREAM_AT));
}

#[test]
fn stream_header_length_is_an_upper_bound() {
    for (offset, len) in [(0, 0), (1, 63), (1 << 20, 64), (1 << 40, 1200)] {
        let mut bytes = Vec::new();
        write_stream_header(&mut bytes, id(400), offset, Some(len), false);
        assert_eq!(bytes.len(), stream_header_len(id(400), offset, len));
    }
}

fn ack_bytes(ranges: &[RangeInclusive<u64>], ecn: Option<EcnCounts>) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_ack(&mut bytes, None, ranges.iter().cloned(), 300, ecn);
    bytes
}

#[test]
fn ack_ranges_round_trip() {
    let ecn = EcnCounts {
        ect0: 1,
        ect1: 2,
        ce: 3,
    };
    let cases: [&[RangeInclusive<u64>]; 4] = [
        &[0..=0],
        &[5..=9],
        &[100..=100, 90..=98, 0..=88],
        &[(1 << 62) - 1..=(1 << 62) - 1, 0..=0],
    ];
    for ranges in cases {
        for ecn in [None, Some(ecn)] {
            let bytes = ack_bytes(ranges, ecn);
            let frames = parse(&bytes).unwrap();
            let [Frame::Ack(ack)] = &frames[..] else {
                panic!("not one ACK: {frames:?}");
            };
            assert_eq!(ack.largest, *ranges[0].end());
            assert_eq!(ack.delay, 300);
            assert_eq!(ack.ecn, ecn);
            assert_eq!(ack.ranges().collect::<Vec<_>>(), ranges);
        }
    }
    assert!(ack_bytes(&[], None).is_empty());
}

#[test]
fn acks_below_packet_number_zero_are_refused() {
    // Type, largest, delay, range count, first range, then gap and length.
    for bytes in [
        &[0x02, 5, 0, 0, 6][..],
        &[0x02, 5, 0, 1, 0, 4, 0],
        &[0x02, 5, 0, 1, 0, 3, 1],
        &[0x02, 5, 0, 1, 5, 0, 0],
    ] {
        assert_eq!(parse_error(bytes), TransportErrorCode::FRAME_ENCODING_ERROR);
    }
    // The last packet number that fits.
    assert!(parse(&[0x02, 5, 0, 1, 0, 3, 0]).is_ok());
}

#[test]
fn an_ack_range_count_beyond_the_packet_is_refused() {
    let mut bytes = vec![0x02, 5, 0];
    put_varint(&mut bytes, (1 << 62) - 1);
    bytes.extend_from_slice(&[0, 0, 0]);
    assert_eq!(
        parse_error(&bytes),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
}

#[test]
fn invalid_fields_are_refused() {
    let error = |frame: Frame<'_>| {
        let mut bytes = Vec::new();
        frame.write(&mut bytes);
        parse_error(&bytes)
    };
    let expected = TransportErrorCode::FRAME_ENCODING_ERROR;
    let last = (1 << 62) - 1;
    assert_eq!(error(Frame::NewToken { token: b"" }), expected);
    let max = StreamId::MAX_STREAMS + 1;
    assert_eq!(error(Frame::MaxStreams { dir: Dir::Uni, max }), expected);
    let blocked = Frame::StreamsBlocked {
        dir: Dir::Bidi,
        limit: max,
    };
    assert_eq!(error(blocked), expected);
    let crypto = Frame::Crypto {
        offset: last,
        data: b"x",
    };
    assert_eq!(error(crypto), expected);
    let stream = Frame::Stream {
        id: id(0),
        offset: last,
        data: b"x",
        fin: false,
    };
    assert_eq!(error(stream), expected);
    let new_id = |retire_prior_to, len| {
        Frame::NewConnectionId(NewConnectionId {
            sequence: 1,
            retire_prior_to,
            id: ConnectionId::new(&[1; 20][..len]).unwrap(),
            reset_token: ResetToken::new([0; 16]),
        })
    };
    assert_eq!(error(new_id(2, 8)), expected);
    assert_eq!(error(new_id(0, 0)), expected);
    // Unknown types, with one and two bytes.
    assert_eq!(parse_error(&[0x21]), expected);
    assert_eq!(parse_error(&[0x40, 0x52]), expected);
}

#[test]
fn an_empty_payload_is_a_violation() {
    assert_eq!(parse_error(&[]), TransportErrorCode::PROTOCOL_VIOLATION);
}

#[test]
fn frame_types_must_use_the_shortest_encoding() {
    let error = parse(&[0x40, 0x01]).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
    assert_eq!(error.frame_type, Some(1));
}

#[test]
fn nothing_follows_an_error() {
    let mut frames = Frames::new(&[0x21, 0x01, 0x01], EncryptionLevel::OneRtt).unwrap();
    assert!(frames.next().unwrap().is_err());
    assert!(frames.next().is_none());
}

/// RFC 9000 Table 3, with erratum 7365.
#[test]
fn frames_are_limited_to_their_packet_types() {
    // Initial, 0-RTT, Handshake, 1-RTT.
    let table: [(RangeInclusive<u64>, [bool; 4]); 11] = [
        (0x00..=0x01, [true, true, true, true]),
        (0x02..=0x03, [true, false, true, true]),
        (0x04..=0x05, [false, true, false, true]),
        (0x06..=0x06, [true, false, true, true]),
        (0x07..=0x07, [false, false, false, true]),
        (0x08..=0x18, [false, true, false, true]),
        (0x19..=0x19, [false, false, false, true]),
        (0x1a..=0x1a, [false, true, false, true]),
        (0x1b..=0x1b, [false, false, false, true]),
        (0x1c..=0x1c, [true, true, true, true]),
        (0x1d..=0x1d, [false, true, false, true]),
    ];
    for (types, permitted) in table {
        for ty in types {
            assert_eq!(
                LEVELS.map(|level| is_permitted(ty, level)),
                permitted,
                "{ty:#x}"
            );
        }
    }
    let one_rtt_only = [
        ty::HANDSHAKE_DONE,
        #[cfg(feature = "ack-frequency")]
        ty::IMMEDIATE_ACK,
        #[cfg(feature = "ack-frequency")]
        ty::ACK_FREQUENCY,
        #[cfg(feature = "receive-timestamps")]
        ty::ACK_RECEIVE_TIMESTAMPS,
        #[cfg(feature = "receive-timestamps")]
        ty::ACK_RECEIVE_TIMESTAMPS_ECN,
    ];
    for ty in one_rtt_only {
        assert_eq!(
            LEVELS.map(|level| is_permitted(ty, level)),
            [false, false, false, true],
            "{ty:#x}"
        );
    }

    let mut frames = Frames::new(&[0x1e], EncryptionLevel::Handshake).unwrap();
    let error = frames.next().unwrap().unwrap_err();
    assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
    assert_eq!(error.frame_type, Some(ty::HANDSHAKE_DONE));

    // RFC 10069 §4: only in 1-RTT packets.
    for ty in [0x3e, 0x3f].into_iter().chain(0x3e75..=0x3e7c) {
        let permitted = LEVELS.map(|level| is_permitted(ty, level));
        assert_eq!(permitted, [false, false, false, true], "{ty:#x}");
        let mut bytes = Vec::new();
        put_varint(&mut bytes, ty);
        let mut frames = Frames::new(&bytes, EncryptionLevel::ZeroRtt).unwrap();
        let error = frames.next().unwrap().unwrap_err();
        assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
    }
}

/// RFC 9221 §5, draft-ietf-quic-reliable-stream-reset §4.
#[test]
fn extensions_are_for_application_data() {
    for ty in [ty::RESET_STREAM_AT, ty::DATAGRAM, ty::DATAGRAM_LEN] {
        assert_eq!(
            LEVELS.map(|level| is_permitted(ty, level)),
            [false, true, false, true]
        );
        let bytes = [ty as u8, 0, 0, 0, 0];
        let mut frames = Frames::new(&bytes, EncryptionLevel::Initial).unwrap();
        let error = frames.next().unwrap().unwrap_err();
        assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
    }
}

#[test]
fn only_some_frames_elicit_acknowledgments() {
    let quiet = samples().iter().filter(|f| !f.is_ack_eliciting()).count();
    // PADDING and both kinds of CONNECTION_CLOSE; ACK is not in the samples.
    assert_eq!(quiet, 3);
    assert_eq!(samples().iter().filter(|f| f.is_probing()).count(), 4);
}

/// Whatever arrives, parsing ends without a panic, and what it accepts can be
/// written and read again.
#[test]
fn corrupted_frames_parse_or_fail_cleanly() {
    let mut payload = ack_bytes(&[90..=100, 50..=60, 3..=3], Some(EcnCounts::default()));
    write_ack(&mut payload, Some(300), [3..=9].into_iter(), 0, None);
    for frame in samples() {
        frame.write(&mut payload);
    }
    crate::codec::for_each_corruption(&payload, |bytes| {
        for frame in Frames::new(bytes, EncryptionLevel::OneRtt).unwrap() {
            match frame {
                Ok(Frame::Ack(ack) | Frame::Multipath(PathFrame::Ack { ack, .. })) => {
                    assert!(ack.ranges().all(|r| r.start() <= r.end()));
                }
                // Its size depends on how it was encoded.
                Ok(Frame::Datagram { data, frame_size }) => {
                    assert!((1..=9).contains(&(frame_size - data.len())));
                }
                Ok(frame) => {
                    let mut written = Vec::new();
                    frame.write(&mut written);
                    assert_eq!(parse(&written).unwrap(), [frame]);
                }
                Err(_) => {}
            }
        }
    });
}

/// The encoding in draft-ietf-quic-ack-frequency-14 §4 and §5, and that 0-RTT
/// packets have neither frame (§3).
#[cfg(feature = "ack-frequency")]
#[test]
fn ack_frequency_frames_look_as_in_the_draft() {
    let bytes = [0x40, 0xaf, 1, 10, 0x80, 0, 0x61, 0xa8, 3, 0x1f];
    let frame = AckFrequency {
        sequence: 1,
        threshold: 10,
        max_ack_delay: 25_000,
        reordering: 3,
    };
    let expected = [Frame::AckFrequency(frame), Frame::ImmediateAck];
    assert_eq!(parse(&bytes).unwrap(), expected);
    let mut written = Vec::new();
    for frame in &expected {
        assert!(frame.is_ack_eliciting() && !frame.is_probing());
        frame.write(&mut written);
    }
    assert_eq!(written, bytes);

    for start in [0, 9] {
        let mut frames = Frames::new(&bytes[start..], EncryptionLevel::ZeroRtt).unwrap();
        let error = frames.next().unwrap().unwrap_err();
        assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
    }
}
