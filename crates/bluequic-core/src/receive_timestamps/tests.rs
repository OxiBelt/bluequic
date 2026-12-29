#![allow(clippy::unwrap_used, clippy::panic)]

use alloc::vec;

use super::*;
use crate::crypto::EncryptionLevel;
use crate::error::TransportErrorCode as Code;
use crate::frame::{Frame, Frames, write_ack_with_timestamps};

const PATH: PathId = PathId(0);

fn us(us: u64) -> Duration {
    Duration::from_micros(us)
}

fn at(at: u64) -> Instant {
    Instant::from_origin(us(at))
}

fn peer(max: u64, exponent: u8) -> TransportParameters {
    TransportParameters {
        max_receive_timestamps_per_ack: max,
        receive_timestamps_exponent: exponent,
        ..TransportParameters::default()
    }
}

fn pending(reporter: &Reporter) -> Vec<(u64, u64)> {
    reporter.pending().collect()
}

#[test]
fn timestamps_count_from_the_basis() {
    assert!(Reporter::new(&peer(0, 0), at(0)).is_none());
    let mut reporter = Reporter::new(&peer(9, 0), at(1000)).unwrap();
    // Before the basis there are none, and at the basis it is not zero.
    reporter.on_received(0, at(999));
    reporter.on_received(1, at(1000));
    reporter.on_received(3, at(1300));
    reporter.on_received(2, at(1200));
    assert_eq!(pending(&reporter), [(3, 301), (2, 201), (1, 1)]);
    reporter.on_written(1);
    assert_eq!(pending(&reporter), [(2, 201), (1, 1)]);
    reporter.forget(&(2..5));
    assert_eq!(pending(&reporter), [(1, 1)]);
}

#[test]
fn rounding_errors_do_not_add_up() {
    let mut reporter = Reporter::new(&peer(1000, 4), at(0)).unwrap();
    for number in 0..200 {
        reporter.on_received(number, at(number * 21));
    }
    for (number, time) in reporter.pending() {
        assert_eq!(time, number * 21 / 16 + 1);
    }
    // Those in the same unit of time have the order of their numbers.
    let mut reporter = Reporter::new(&peer(9, 10), at(0)).unwrap();
    for (number, time) in [(5, 0), (4, 1), (6, 2), (3, 3)] {
        reporter.on_received(number, at(time));
    }
    assert_eq!(pending(&reporter), [(6, 1), (5, 1), (4, 1), (3, 1)]);
}

#[test]
fn the_oldest_timestamps_are_left_out() {
    for (max, expected) in [(3, 3), (u64::MAX >> 2, MAX_PENDING)] {
        let mut reporter = Reporter::new(&peer(max, 0), at(0)).unwrap();
        for number in 0..1000 {
            reporter.on_received(number, at(number));
        }
        let pending = pending(&reporter);
        assert_eq!((pending.len(), pending[0]), (expected, (999, 1000)));
    }
}

#[test]
fn timestamps_that_cannot_be_sent_are_left_out() {
    for exponent in [0, 7, 20] {
        let mut reporter = Reporter::new(&peer(9, exponent), at(0)).unwrap();
        reporter.on_received(0, at(MAX_TIMESTAMP - (1 << exponent)));
        assert_eq!(reporter.pending().count(), 1);
        reporter.on_received(1, at(MAX_TIMESTAMP));
        reporter.on_received(2, Instant::from_origin(Duration::MAX));
        let pending = pending(&reporter);
        assert_eq!(pending.len(), 1);
        assert!(pending[0].1 << exponent <= MAX_TIMESTAMP);
    }
}

/// Reads an ACK frame with these timestamps, newest first.
fn read(
    reader: &mut TimestampReader,
    config: &ReceiveTimestampsConfig,
    times: &[(u64, u64)],
) -> Result<Vec<(u64, Duration)>, Code> {
    let mut out = Vec::new();
    let largest = times.iter().map(|(number, _)| *number).max().unwrap();
    let ranges = core::iter::once(0..=largest);
    write_ack_with_timestamps(
        &mut out,
        None,
        usize::MAX,
        ranges,
        0,
        None,
        times.iter().copied(),
    );
    read_bytes(reader, config, &out)
}

fn read_bytes(
    reader: &mut TimestampReader,
    config: &ReceiveTimestampsConfig,
    bytes: &[u8],
) -> Result<Vec<(u64, Duration)>, Code> {
    let mut frames = Frames::new(bytes, EncryptionLevel::OneRtt).unwrap();
    let Some(Ok(Frame::Ack(ack))) = frames.next() else {
        panic!("{bytes:?}");
    };
    let result = reader.on_frame(PATH, ack.timestamps.as_ref().unwrap(), config);
    result.map_err(|error| error.code)?;
    let reports = core::iter::from_fn(|| reader.poll());
    Ok(reports
        .map(|report| (report.packet_number, report.received))
        .collect())
}

/// Packets that were sent one after another every `gap` microseconds and
/// acknowledged after `rtt`.
fn deliver(reader: &mut TimestampReader, numbers: Range<u64>, gap: u64, rtt: u64) {
    for number in numbers {
        let packet = Delivered {
            number,
            size: 1200,
            sent: at(number * gap),
        };
        reader.on_delivered(at(number * gap + rtt), PATH, &[packet]);
    }
}

#[test]
fn timestamps_come_in_the_order_of_time_and_once() {
    let mut reader = TimestampReader::default();
    let config = ReceiveTimestampsConfig {
        exponent: 3,
        ..ReceiveTimestampsConfig::default()
    };
    deliver(&mut reader, 0..5, 10, 1000);
    let times = [(1, 20), (4, 15), (3, 14), (9, 13), (0, 10)];
    // Packet 9 was not acknowledged as far as this endpoint knows.
    let expected = [(0, us(80)), (3, us(112)), (4, us(120)), (1, us(160))];
    let result = read(&mut reader, &config, &times);
    assert_eq!(result, Ok(expected.to_vec()));
    assert_eq!(read(&mut reader, &config, &times), Ok(vec![]));
    assert_eq!(
        read(&mut reader, &config, &[(2, 13)]),
        Ok(vec![(2, us(104))])
    );
}

#[test]
fn invalid_timestamps_are_errors() {
    let mut reader = TimestampReader::default();
    let mut config = ReceiveTimestampsConfig {
        max_per_ack: 2,
        ..ReceiveTimestampsConfig::default()
    };
    let three = [(2, 30), (1, 20), (0, 10)];
    assert!(read(&mut reader, &config, &three[..2]).is_ok());
    let error = read(&mut reader, &config, &three);
    assert_eq!(error, Err(Code::PROTOCOL_VIOLATION));

    // The largest value in the unit of the exponent, and one more.
    for exponent in [1, 20, 255] {
        config.exponent = exponent;
        let largest = MAX_TIMESTAMP >> exponent.min(20);
        assert!(read(&mut reader, &config, &[(0, largest)]).is_ok());
        let error = read(&mut reader, &config, &[(0, largest + 1)]);
        assert_eq!(error, Err(Code::FRAME_ENCODING_ERROR));
        // It holds for each delta, not only for the first one.
        let bytes = [&[0x83, 0x17, 0x83, 0x07, 1, 0, 0, 1, 1, 0, 1, 5][..], &{
            let mut delta = Vec::new();
            crate::codec::put_varint(&mut delta, largest + 1);
            delta
        }]
        .concat();
        let error = read_bytes(&mut reader, &config, &bytes);
        assert_eq!(error, Err(Code::FRAME_ENCODING_ERROR));
    }
}

#[test]
fn what_is_not_after_the_basis_is_ignored() {
    let mut reader = TimestampReader::default();
    let config = ReceiveTimestampsConfig::default();
    deliver(&mut reader, 0..4, 1, 1000);
    // 5, 3, 0 and below.
    let bytes = [
        0x83, 0x17, 0x83, 0x07, 3, 0, 0, 3, 1, 0, 3, 5, 2, 3, 1, 0, 0, 0,
    ];
    let result = read_bytes(&mut reader, &config, &bytes[..16]);
    assert_eq!(result, Ok(vec![(2, us(3)), (3, us(5))]));
}

/// §7.3: a round trip of 10 ms, and a packet each 100 ms.
#[test]
fn implausible_timestamps_are_ignored() {
    let config = ReceiveTimestampsConfig::default();
    let is_plausible = |time: u64| {
        let mut reader = TimestampReader::default();
        deliver(&mut reader, 0..2, 100_000, 10_000);
        assert_eq!(read(&mut reader, &config, &[(0, 50_000)]).unwrap().len(), 1);
        !read(&mut reader, &config, &[(1, time)]).unwrap().is_empty()
    };
    // From 90 to 110 ms later, give or take a little more than 1 ms.
    assert!(is_plausible(150_000));
    assert!(is_plausible(140_000) && is_plausible(160_000));
    assert!(is_plausible(139_000) && is_plausible(161_000));
    assert!(!is_plausible(138_500) && !is_plausible(161_500));
    assert!(!is_plausible(1) && !is_plausible(MAX_TIMESTAMP));
}

#[test]
fn a_peer_with_a_wrong_clock_stands_out() {
    let config = ReceiveTimestampsConfig::default();
    let accepted = |percent: u64| {
        let mut reader = TimestampReader::default();
        let mut count = 0;
        for number in 0..1000 {
            deliver(&mut reader, number..number + 1, 10_000, 20_000);
            let time = (number * 10_000 + 10_000) * percent / 100;
            count += read(&mut reader, &config, &[(number, time)]).unwrap().len();
        }
        count
    };
    assert_eq!(accepted(100), 1000);
    assert!(accepted(150) < 999 && accepted(50) < 999);
}

/// One that jumped, for example because the peer slept, does not spoil what
/// comes later.
#[test]
fn a_clock_that_jumps_costs_one_timestamp() {
    let config = ReceiveTimestampsConfig::default();
    let mut reader = TimestampReader::default();
    deliver(&mut reader, 0..100, 10_000, 20_000);
    let mut missing = Vec::new();
    for number in 0..100 {
        let jump = if number < 50 { 0 } else { 60_000_000 };
        let time = number * 10_000 + 10_000 + jump;
        if read(&mut reader, &config, &[(number, time)])
            .unwrap()
            .is_empty()
        {
            missing.push(number);
        }
    }
    assert_eq!(missing, [50]);
}

#[test]
fn what_is_stored_is_bounded() {
    let config = ReceiveTimestampsConfig {
        max_per_ack: u32::MAX,
        ..ReceiveTimestampsConfig::default()
    };
    let mut reader = TimestampReader::default();
    deliver(&mut reader, 0..3000, 10, 1000);
    assert_eq!(reader.delivered[&PATH].len(), MAX_STORED);
    let mut report = |numbers: Range<u64>| {
        let times: Vec<_> = numbers.rev().map(|n| (n, n * 10 + 500)).collect();
        let mut out = Vec::new();
        let ranges = core::iter::once(0..=3999);
        let times = times.into_iter();
        write_ack_with_timestamps(&mut out, None, usize::MAX, ranges, 0, None, times);
        let mut frames = Frames::new(&out, EncryptionLevel::OneRtt).unwrap();
        let Some(Ok(Frame::Ack(ack))) = frames.next() else {
            panic!("{out:?}");
        };
        reader.on_frame(PATH, ack.timestamps.as_ref().unwrap(), &config)?;
        assert!(reader.delivered[&PATH].is_empty());
        deliver(&mut reader, 3000..4000, 10, 1000);
        Ok::<_, TransportError>(reader.ready.len())
    };
    assert_eq!(report(0..3000).unwrap(), MAX_STORED);
    assert_eq!(report(3000..4000).unwrap(), MAX_STORED);
    assert_eq!(reader.poll().unwrap().packet_number, 2976);
}
