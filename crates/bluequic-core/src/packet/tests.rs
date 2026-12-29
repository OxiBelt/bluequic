#![allow(clippy::unwrap_used, clippy::panic)]

use alloc::vec;
use alloc::vec::Vec;

use super::parse::InvalidPacket;
use super::*;
use crate::cid::ConnectionId;
use crate::crypto::{EncryptionLevel, TAG_LEN};
use crate::types::Version;

fn cid(bytes: &[u8]) -> ConnectionId {
    ConnectionId::new(bytes).unwrap()
}

/// A long header packet with `payload` and a zero tag.
fn long(ty: LongType, token: &[u8], payload: &[u8]) -> Vec<u8> {
    long_in(Version::V1, ty, token, payload)
}

fn long_in(version: Version, ty: LongType, token: &[u8], payload: &[u8]) -> Vec<u8> {
    let header = LongHeader {
        version,
        ty,
        dst_cid: cid(&[1; 8]),
        src_cid: cid(&[2; 5]),
        token,
        number: PacketNumber::truncate(7, None),
    };
    let mut out = Vec::new();
    let number_offset = header.write(&mut out);
    out.extend_from_slice(payload);
    out.extend_from_slice(&[0; TAG_LEN]);
    LongHeader::set_length(&mut out, number_offset);
    out
}

/// RFC 9001 Appendix A.2 shows this header before protection.
#[test]
fn writes_the_rfc_9001_client_initial_header() {
    let header = LongHeader {
        version: Version::V1,
        ty: LongType::Initial,
        dst_cid: cid(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]),
        src_cid: ConnectionId::EMPTY,
        token: &[],
        number: PacketNumber::from_truncated(2, 4),
    };
    let mut out = Vec::new();
    let number_offset = header.write(&mut out);
    let header_len = out.len();
    out.resize(header_len + 1162 + TAG_LEN, 0);
    LongHeader::set_length(&mut out, number_offset);
    let expected = [
        0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00,
        0x00, 0x44, 0x9e, 0x00, 0x00, 0x00, 0x02,
    ];
    assert_eq!(out[..header_len], expected);
}

/// RFC 9001 Appendix A.4: a Retry with an empty Destination Connection ID.
#[test]
fn parses_the_rfc_9001_retry() {
    let packet = [
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x74, 0x6f, 0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58,
        0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
    ];
    let parsed = Packet::parse(&packet, 0, false).unwrap();
    let PacketKind::Retry { src_cid, token, .. } = parsed.kind.clone() else {
        panic!("not a Retry: {parsed:?}");
    };
    assert_eq!(&packet[token], b"token");
    assert_eq!(parsed.dst_cid, ConnectionId::EMPTY);
    assert_eq!(src_cid.as_slice(), &packet[7..15]);
    assert_eq!(parsed.level(), None);

    let mut written = Vec::new();
    write_retry(
        &mut written,
        Version::V1,
        &parsed.dst_cid,
        &src_cid,
        b"token",
    );
    assert_eq!(written[0] & 0xf0, 0xf0);
    assert_eq!(written[1..], packet[1..packet.len() - TAG_LEN]);
}

/// RFC 9369 Appendix A.2, A.3: the headers before protection.
#[test]
fn writes_the_rfc_9369_initial_headers() {
    let id = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let mut header = LongHeader {
        version: Version::V2,
        ty: LongType::Initial,
        dst_cid: cid(&id),
        src_cid: ConnectionId::EMPTY,
        token: &[],
        number: PacketNumber::from_truncated(2, 4),
    };
    let write = |header: &LongHeader<'_>, payload| {
        let mut out = Vec::new();
        let number_offset = header.write(&mut out);
        let header_len = out.len();
        out.resize(header_len + payload + TAG_LEN, 0);
        LongHeader::set_length(&mut out, number_offset);
        out.truncate(header_len);
        out
    };
    let client = [
        0xd3, 0x6b, 0x33, 0x43, 0xcf, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00,
        0x00, 0x44, 0x9e, 0x00, 0x00, 0x00, 0x02,
    ];
    assert_eq!(write(&header, 1162), client);

    header.dst_cid = ConnectionId::EMPTY;
    header.src_cid = cid(&[0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5]);
    header.number = PacketNumber::from_truncated(1, 2);
    let server = [
        0xd1, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x00, 0x40, 0x75, 0x00, 0x01,
    ];
    assert_eq!(write(&header, 99), server);
}

/// RFC 9369 §3.2.
#[test]
fn versions_number_the_packet_types_differently() {
    let types = [LongType::Initial, LongType::ZeroRtt, LongType::Handshake];
    for (version, bits) in [
        (Version::V1, [0x00, 0x10, 0x20, 0x30]),
        (Version::V2, [0x10, 0x20, 0x30, 0x00]),
    ] {
        for (ty, bits) in types.into_iter().zip(bits) {
            let packet = long_in(version, ty, &[], &[0; 30]);
            assert_eq!(packet[0] & 0x30, bits);
            let kind = Packet::parse(&packet, 8, false).unwrap().kind;
            let PacketKind::Long {
                version: parsed,
                ty: parsed_ty,
                ..
            } = kind
            else {
                panic!("{kind:?}");
            };
            assert_eq!((parsed, parsed_ty), (version, ty));
        }
        let mut retry = Vec::new();
        write_retry(&mut retry, version, &cid(&[1]), &cid(&[2]), b"token");
        assert_eq!(retry[0] & 0x30, bits[3]);
        retry.extend_from_slice(&[0; TAG_LEN]);
        let kind = Packet::parse(&retry, 8, false).unwrap().kind;
        assert!(matches!(kind, PacketKind::Retry { version: parsed, .. } if parsed == version));
    }
}

#[test]
fn long_packets_round_trip_and_coalesce() {
    let mut datagram = long(LongType::Initial, b"token", &[3; 40]);
    let initial_len = datagram.len();
    datagram.extend(long(LongType::Handshake, &[], &[4; 30]));

    let initial = Packet::parse(&datagram, 8, false).unwrap();
    assert_eq!(initial.len, initial_len);
    assert_eq!(initial.level(), Some(EncryptionLevel::Initial));
    assert_eq!(initial.dst_cid, cid(&[1; 8]));
    let PacketKind::Long {
        src_cid,
        token,
        number_offset,
        ..
    } = initial.kind
    else {
        panic!("not a long header");
    };
    assert_eq!(src_cid, cid(&[2; 5]));
    assert_eq!(&datagram[token], b"token");
    assert_eq!(datagram[number_offset], 7);
    assert_eq!(datagram[number_offset + 1], 3);

    let handshake = Packet::parse(&datagram[initial_len..], 8, false).unwrap();
    assert_eq!(handshake.level(), Some(EncryptionLevel::Handshake));
    assert_eq!(handshake.len, datagram.len() - initial_len);
}

#[test]
fn short_packets_round_trip() {
    let header = ShortHeader {
        dst_cid: cid(&[9; 4]),
        spin: true,
        number: PacketNumber::truncate(0x1234, Some(0x1200)),
    };
    let mut packet = Vec::new();
    let number_offset = header.write(&mut packet);
    packet.resize(packet.len() + 40, 0);
    assert_eq!(packet[0], FIXED_BIT | SPIN_BIT);

    let parsed = Packet::parse(&packet, 4, false).unwrap();
    assert_eq!(parsed.kind, PacketKind::Short { number_offset });
    assert_eq!(parsed.dst_cid, header.dst_cid);
    assert_eq!(parsed.level(), Some(EncryptionLevel::OneRtt));
    assert_eq!(parsed.len, packet.len());
}

#[test]
fn every_truncation_of_a_packet_is_refused() {
    for packet in [
        long(LongType::Initial, b"token", &[0; 4]),
        long(LongType::ZeroRtt, &[], &[0; 4]),
    ] {
        assert!(Packet::parse(&packet, 8, false).is_ok());
        for len in 0..packet.len() {
            assert_eq!(Packet::parse(&packet[..len], 8, false), Err(InvalidPacket));
        }
    }
}

#[test]
fn packets_too_short_to_sample_are_refused() {
    // One byte of packet number and two of payload: the sample would end one
    // byte past the tag.
    let packet = long(LongType::Handshake, &[], &[0; 2]);
    assert_eq!(Packet::parse(&packet, 8, false), Err(InvalidPacket));
    let packet = long(LongType::Handshake, &[], &[0; 3]);
    assert!(Packet::parse(&packet, 8, false).is_ok());

    let mut short = vec![FIXED_BIT; 1 + 8 + 4 + 16];
    assert!(Packet::parse(&short, 8, false).is_ok());
    short.pop();
    assert_eq!(Packet::parse(&short, 8, false), Err(InvalidPacket));
}

#[test]
fn malformed_headers_are_refused() {
    let packet = long(LongType::Handshake, &[], &[0; 30]);
    let with = |index: usize, value: u8| {
        let mut packet = packet.clone();
        packet[index] = value;
        Packet::parse(&packet, 8, false)
    };
    assert!(with(0, packet[0]).is_ok());
    // No fixed bit, another version, and connection IDs over 20 bytes.
    assert_eq!(with(0, packet[0] & !FIXED_BIT), Err(InvalidPacket));
    let mut greased = packet.clone();
    greased[0] &= !FIXED_BIT;
    let kind = Packet::parse(&greased, 8, true).unwrap();
    assert_eq!(Ok(kind), Packet::parse(&packet, 8, true));
    assert_eq!(with(4, 2), Err(InvalidPacket));
    assert_eq!(with(5, 21), Err(InvalidPacket));
    // A Retry without a token.
    let mut retry = Vec::new();
    write_retry(&mut retry, Version::V1, &cid(&[1; 8]), &cid(&[2; 8]), &[]);
    retry.extend_from_slice(&[0; TAG_LEN]);
    assert_eq!(Packet::parse(&retry, 8, false), Err(InvalidPacket));
}

#[test]
fn version_negotiation_echoes_long_connection_ids() {
    let (dst, src) = ([1; 255], [2; 30]);
    let mut packet = Vec::new();
    let versions = [Version::V1, Version(0x1a2a_3a4a)];
    write_version_negotiation(&mut packet, 0x15, &dst, &src, &versions);
    let InvariantHeader::Long {
        version,
        dst_cid,
        src_cid,
        rest,
    } = InvariantHeader::parse(&packet).unwrap()
    else {
        panic!("not a long header");
    };
    assert_eq!(version, Version::NEGOTIATION);
    assert_eq!((dst_cid, src_cid), (&dst[..], &src[..]));
    assert_eq!(
        supported_versions(rest).unwrap().collect::<Vec<_>>(),
        versions
    );
    assert_eq!(packet[0] & FIXED_BIT, FIXED_BIT);
}

#[test]
fn malformed_version_lists_are_refused() {
    assert!(supported_versions(&[]).is_none());
    assert!(supported_versions(&[0, 0, 0, 1, 0]).is_none());
}

/// RFC 9000 Appendix A.2 and erratum 9281, whose cases differ from the
/// original text at powers of two.
#[test]
fn packet_number_lengths_cover_twice_the_distance() {
    let len = |full, acked| PacketNumber::truncate(full, acked).len();
    assert_eq!(len(0xac_5c02, Some(0xab_e8b3)), 2);
    assert_eq!(len(0xac_e8fe, Some(0xab_e8b3)), 3);
    assert_eq!(len(127, Some(0)), 1);
    assert_eq!(len(128, Some(0)), 2);
    assert_eq!(len((1 << 15) - 1, Some(0)), 2);
    assert_eq!(len(1 << 15, Some(0)), 3);
    assert_eq!(len(1 << 23, Some(0)), 4);
    assert_eq!(len(126, None), 1);
    assert_eq!(len(127, None), 2);
}

#[test]
fn packet_numbers_expand_to_the_closest_value() {
    // RFC 9000 Appendix A.3.
    let number = PacketNumber::from_truncated(0x9b32, 2);
    assert_eq!(number.expand(Some(0xa82f_30ea)), 0xa82f_9b32);

    let one_byte = |value| PacketNumber::from_truncated(value, 1);
    assert_eq!(one_byte(5).expand(None), 5);
    assert_eq!(one_byte(0xff).expand(None), 0xff);
    assert_eq!(one_byte(0x01).expand(Some(0xfe)), 0x101);
    assert_eq!(one_byte(0xfe).expand(Some(0x101)), 0xfe);
    // At the end of the number space there is nothing above.
    let last = (1 << 62) - 1;
    assert_eq!(one_byte(0xff).expand(Some(last - 1)), last);
    // RFC 9000's algorithm would return 2^62 here, which is no packet number.
    assert_eq!(one_byte(0x00).expand(Some(last)), last - 0xff);
}

#[test]
fn truncated_numbers_expand_back() {
    for full in [
        0,
        1,
        0x7f,
        0x80,
        0xffff,
        0x1_0000,
        0xff_ffff,
        0x1234_5678_9abc,
    ] {
        for distance in [1, 2, 0x7f, 0x80, 0x7fff, 0x8000, 0x7f_ffff, 0x80_0000] {
            let Some(acked) = u64::checked_sub(full, distance) else {
                continue;
            };
            let number = PacketNumber::truncate(full, Some(acked));
            // The peer has received at least what it acknowledged, and at
            // most everything before this packet.
            assert_eq!(number.expand(Some(acked)), full);
            assert_eq!(number.expand(Some(full - 1)), full);
        }
    }
}

/// Whatever arrives, the parts of an accepted packet are inside it.
#[test]
fn corrupted_datagrams_parse_or_fail_cleanly() {
    let mut datagram = long(LongType::Initial, b"token", &[3; 40]);
    datagram.extend(long(LongType::ZeroRtt, &[], &[4; 30]));
    crate::codec::for_each_corruption(&datagram, |bytes| {
        let _ = InvariantHeader::parse(bytes);
        let mut rest = bytes;
        while let Ok(packet) = Packet::parse(rest, 8, false) {
            assert!(packet.number_offset() <= packet.len && packet.len <= rest.len());
            if let PacketKind::Long { token, .. } | PacketKind::Retry { token, .. } = &packet.kind {
                assert!(token.end <= packet.len);
            }
            rest = &rest[packet.len..];
        }
    });
}
