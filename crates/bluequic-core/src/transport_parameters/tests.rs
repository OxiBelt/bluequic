#![allow(clippy::unwrap_used)]

use alloc::vec;

use super::*;

fn all() -> TransportParameters {
    let cid = |byte, len| ConnectionId::new(&vec![byte; len]).unwrap();
    TransportParameters {
        original_destination_connection_id: Some(cid(1, 20)),
        max_idle_timeout: 30_000,
        stateless_reset_token: Some(ResetToken::new([2; 16])),
        max_udp_payload_size: 1452,
        initial_max_data: 1 << 40,
        initial_max_stream_data_bidi_local: 1,
        initial_max_stream_data_bidi_remote: 2,
        initial_max_stream_data_uni: 3,
        initial_max_streams_bidi: 1 << 60,
        initial_max_streams_uni: 5,
        ack_delay_exponent: 20,
        max_ack_delay: (1 << 14) - 1,
        disable_active_migration: true,
        preferred_address: Some(PreferredAddress {
            ipv4: Some("192.0.2.1:443".parse().unwrap()),
            ipv6: Some("[2001:db8::1]:8443".parse().unwrap()),
            connection_id: cid(3, 8),
            stateless_reset_token: ResetToken::new([4; 16]),
        }),
        active_connection_id_limit: 8,
        initial_source_connection_id: Some(ConnectionId::EMPTY),
        retry_source_connection_id: Some(cid(5, 8)),
        version_information: Some(VersionInformation {
            chosen: Version::V1,
            available: vec![Version::V1, Version(0x0a1a_2a3a)],
        }),
        #[cfg(feature = "ack-frequency")]
        min_ack_delay: Some(1000),
        #[cfg(feature = "receive-timestamps")]
        max_receive_timestamps_per_ack: 300,
        #[cfg(feature = "receive-timestamps")]
        receive_timestamps_exponent: 20,
        max_datagram_frame_size: 65535,
        reset_stream_at: true,
        grease_quic_bit: true,
        initial_max_path_id: Some(u32::MAX),
    }
}

fn decode(sender: Side, encoded: &[u8]) -> Result<TransportParameters, TransportErrorCode> {
    TransportParameters::decode(sender, encoded).map_err(|error| error.code)
}

const INVALID: Result<TransportParameters, TransportErrorCode> =
    Err(TransportErrorCode::TRANSPORT_PARAMETER_ERROR);

#[test]
fn parameters_round_trip() {
    assert_eq!(
        decode(Side::Server, &all().encode(Side::Server).unwrap()),
        Ok(all())
    );
    let one_family = TransportParameters {
        preferred_address: all().preferred_address.map(|preferred| PreferredAddress {
            ipv6: None,
            ..preferred
        }),
        ..all()
    };
    assert_eq!(
        decode(Side::Server, &one_family.encode(Side::Server).unwrap()),
        Ok(one_family)
    );
}

#[test]
fn defaults_are_not_sent_and_apply_when_absent() {
    let defaults = TransportParameters::default();
    assert!(defaults.encode(Side::Client).unwrap().is_empty());
    assert_eq!(decode(Side::Client, &[]), Ok(defaults));
}

#[test]
fn clients_must_not_send_the_parameters_of_servers() {
    let client = TransportParameters {
        original_destination_connection_id: None,
        stateless_reset_token: None,
        preferred_address: None,
        retry_source_connection_id: None,
        ..all()
    };
    assert_eq!(
        decode(Side::Client, &client.encode(Side::Client).unwrap()),
        Ok(client.clone())
    );
    for server_only in [
        TransportParameters {
            original_destination_connection_id: all().original_destination_connection_id,
            ..client.clone()
        },
        TransportParameters {
            stateless_reset_token: all().stateless_reset_token,
            ..client.clone()
        },
        TransportParameters {
            preferred_address: all().preferred_address,
            ..client.clone()
        },
        TransportParameters {
            retry_source_connection_id: all().retry_source_connection_id,
            ..client.clone()
        },
    ] {
        let encoded = server_only.encode(Side::Server).unwrap();
        assert_eq!(decode(Side::Client, &encoded), INVALID);
        assert!(server_only.encode(Side::Client).is_err());
    }
}

/// Every field is public, so the values may be anything.
#[test]
fn invalid_parameters_are_not_encoded() {
    let invalidate: [fn(&mut TransportParameters); 9] = [
        |p| p.initial_max_data = u64::MAX,
        |p| p.max_idle_timeout = 1 << 62,
        |p| p.max_udp_payload_size = 1199,
        |p| p.initial_max_streams_bidi = (1 << 60) + 1,
        |p| p.ack_delay_exponent = 21,
        |p| p.max_ack_delay = 1 << 14,
        |p| p.active_connection_id_limit = 1,
        |p| p.preferred_address.as_mut().unwrap().connection_id = ConnectionId::EMPTY,
        |p| p.version_information.as_mut().unwrap().chosen = Version::NEGOTIATION,
    ];
    for invalidate in invalidate {
        let mut params = all();
        invalidate(&mut params);
        assert!(params.encode(Side::Server).is_err(), "{params:?}");
    }
    let unlisted = TransportParameters {
        version_information: Some(VersionInformation {
            chosen: Version::V1,
            available: vec![],
        }),
        ..Default::default()
    };
    assert!(unlisted.encode(Side::Client).is_err());
    assert!(unlisted.encode(Side::Server).is_ok());
}

#[test]
fn unknown_parameters_are_ignored() {
    // 31 * 1 + 27, reserved to exercise this, and one with an 8-byte ID.
    let encoded = [0x3a, 2, 9, 9, 0x01, 1, 7, 0xc0, 0, 0, 0, 0, 0, 0, 0x7f, 0];
    let expected = TransportParameters {
        max_idle_timeout: 7,
        ..Default::default()
    };
    assert_eq!(decode(Side::Client, &encoded), Ok(expected));
}

#[test]
fn malformed_parameters_are_refused() {
    let cases: &[&[u8]] = &[
        // Truncated: an ID alone, a length beyond the end, a cut integer.
        &[0x01],
        &[0x01, 2, 0x40],
        &[0x01, 1, 0x40],
        // An integer with trailing bytes, and an empty one.
        &[0x01, 2, 1, 1],
        &[0x01, 0],
        // Duplicates.
        &[0x01, 1, 1, 0x01, 1, 1],
        // Out of range: max_udp_payload_size 1199, ack_delay_exponent 21,
        // max_ack_delay 2^14, active_connection_id_limit 1.
        &[0x03, 2, 0x44, 0xaf],
        &[0x0a, 1, 21],
        &[0x0b, 4, 0x80, 0, 0x40, 0],
        &[0x0e, 1, 1],
        // 2^60 + 1 streams.
        &[0x08, 8, 0xd0, 0, 0, 0, 0, 0, 0, 1],
        // initial_max_path_id of 2^32, and twice.
        &[0x3e, 8, 0xc0, 0, 0, 1, 0, 0, 0, 0],
        &[0x3e, 1, 1, 0x3e, 1, 1],
        // A flag with a value, and a connection ID of 21 bytes.
        &[0x0c, 1, 0],
        &[
            0x0f, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        // Extensions: a flag with a value, an integer with trailing bytes, and
        // duplicates.
        &[0x1d, 1, 0],
        &[0x20, 2, 1, 1],
        &[0x1d, 0, 0x1d, 0],
        &[0x20, 1, 1, 0x20, 1, 1],
        // A reset token of 15 bytes.
        &[0x02, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    for case in cases {
        assert_eq!(decode(Side::Server, case), INVALID, "{case:x?}");
    }
    assert!(decode(Side::Server, &[0x03, 2, 0x44, 0xb0]).is_ok());
}

#[test]
fn malformed_preferred_addresses_are_refused() {
    let good = all().preferred_address.unwrap();
    let decode_value = |value: &[u8]| {
        let mut encoded = vec![0x0d, value.len() as u8];
        encoded.extend_from_slice(value);
        decode(Side::Server, &encoded)
    };
    let mut value = good.encode();
    assert!(decode_value(&value).is_ok());
    assert_eq!(decode_value(&value[..value.len() - 1]), INVALID);
    value.push(0);
    assert_eq!(decode_value(&value), INVALID);
    let without_id = PreferredAddress {
        connection_id: ConnectionId::EMPTY,
        ..good
    };
    assert_eq!(decode_value(&without_id.encode()), INVALID);
}

/// RFC 9368 §4.
#[test]
fn malformed_version_information_is_refused() {
    let v1 = [0, 0, 0, 1];
    let decode_value = |sender, value: &[u8]| {
        let mut encoded = vec![0x11, value.len() as u8];
        encoded.extend_from_slice(value);
        decode(sender, &encoded)
    };
    assert!(decode_value(Side::Client, &[v1, v1].concat()).is_ok());
    // A server need not list the version it chose; a client must.
    assert!(decode_value(Side::Server, &v1).is_ok());
    assert_eq!(decode_value(Side::Client, &v1), INVALID);
    assert_eq!(decode_value(Side::Server, &[]), INVALID);
    assert_eq!(decode_value(Side::Server, &[0, 0, 0, 1, 0]), INVALID);
    assert_eq!(decode_value(Side::Server, &[0; 4]), INVALID);
    assert_eq!(decode_value(Side::Server, &[v1, [0; 4]].concat()), INVALID);
}

#[test]
fn zero_rtt_needs_limits_that_did_not_shrink() {
    let old = all();
    assert!(old.permits_zero_rtt_under(&old));
    let lowered: [fn(&mut TransportParameters); 14] = [
        |p| p.active_connection_id_limit -= 1,
        |p| p.initial_max_data -= 1,
        |p| p.initial_max_stream_data_bidi_local -= 1,
        |p| p.initial_max_stream_data_bidi_remote -= 1,
        |p| p.initial_max_stream_data_uni -= 1,
        |p| p.initial_max_streams_bidi -= 1,
        |p| p.initial_max_streams_uni -= 1,
        |p| p.max_udp_payload_size -= 1,
        |p| p.max_idle_timeout -= 1,
        |p| p.initial_max_data = 0,
        |p| p.initial_max_streams_uni = 0,
        |p| p.max_datagram_frame_size -= 1,
        |p| p.max_datagram_frame_size = 0,
        |p| p.reset_stream_at = false,
    ];
    for lower in lowered {
        let mut new = all();
        lower(&mut new);
        assert!(!new.permits_zero_rtt_under(&old));
        assert!(old.permits_zero_rtt_under(&new));
    }

    let mut unlimited = all();
    unlimited.max_idle_timeout = 0;
    assert!(unlimited.permits_zero_rtt_under(&old));
    assert!(!old.permits_zero_rtt_under(&unlimited));

    let mut mobile = all();
    mobile.disable_active_migration = false;
    assert!(mobile.permits_zero_rtt_under(&old));
    assert!(!old.permits_zero_rtt_under(&mobile));
}

#[test]
fn remembered_parameters_leave_out_the_old_connection() {
    let remembered = all().remembered_for_zero_rtt();
    assert_eq!(remembered.ack_delay_exponent, 3);
    assert_eq!(remembered.max_ack_delay, 25);
    assert_eq!(remembered.stateless_reset_token, None);
    assert_eq!(remembered.preferred_address, None);
    // RFC 10069 §2.1.
    assert_eq!(remembered.initial_max_path_id, None);
    assert_eq!(remembered.initial_max_data, all().initial_max_data);
    assert_eq!(remembered.max_datagram_frame_size, 65535);
    assert!(remembered.reset_stream_at);
    // What is left is what a client may store and send 0-RTT under.
    assert!(decode(Side::Client, &remembered.encode(Side::Client).unwrap()).is_ok());
}

#[test]
fn an_idle_timeout_of_zero_is_none() {
    assert_eq!(TransportParameters::default().idle_timeout(), None);
    assert_eq!(all().idle_timeout(), Some(Duration::from_secs(30)));
}

/// Whatever arrives, decoding ends without a panic, and what it accepts can
/// be encoded and decoded again.
#[test]
fn corrupted_parameters_decode_or_fail_cleanly() {
    crate::codec::for_each_corruption(&all().encode(Side::Server).unwrap(), |bytes| {
        for sender in [Side::Client, Side::Server] {
            if let Ok(params) = decode(sender, bytes) {
                assert_eq!(decode(sender, &params.encode(sender).unwrap()), Ok(params));
            }
        }
    });
}

#[cfg(feature = "ack-frequency")]
#[test]
fn min_ack_delay_is_at_most_max_ack_delay() {
    // The value 0xff04de1b takes 8 bytes as an ID.
    let id = [0xc0, 0, 0, 0, 0xff, 0x04, 0xde, 0x1b];
    let min = |value: &[u8]| [&id, &[value.len() as u8][..], value].concat();
    // The default max_ack_delay is 25 ms.
    let params = decode(Side::Client, &min(&[0x80, 0, 0x61, 0xa8])).unwrap();
    assert_eq!(params.min_ack_delay, Some(25_000));
    let above = min(&[0x80, 0, 0x61, 0xa9]);
    assert_eq!(decode(Side::Client, &above), INVALID);
    // A larger max_ack_delay permits it, also if it comes later.
    let max = [0x0b, 1, 26];
    for encoded in [[&above[..], &max].concat(), [&max[..], &above].concat()] {
        assert!(decode(Side::Server, &encoded).is_ok());
    }
    // Zero is a value, not the absence of one.
    let zero = decode(Side::Client, &min(&[0])).unwrap();
    assert_eq!(zero.min_ack_delay, Some(0));
    assert_eq!(
        decode(Side::Client, &zero.encode(Side::Client).unwrap()),
        Ok(zero)
    );
    // Duplicates, and an empty value.
    assert_eq!(
        decode(Side::Client, &[min(&[1]), min(&[1])].concat()),
        INVALID
    );
    assert_eq!(decode(Side::Client, &min(&[])), INVALID);

    assert_eq!(all().remembered_for_zero_rtt().min_ack_delay, None);
    let mut params = all();
    params.min_ack_delay = Some(1000 * params.max_ack_delay + 1);
    assert!(params.encode(Side::Server).is_err());
}

#[cfg(feature = "receive-timestamps")]
#[test]
fn the_timestamp_exponent_matters_only_with_timestamps() {
    let max = |value: u8| vec![0x9f, 0xed, 0x53, 0x11, 1, value];
    let exponent = |value: u8| vec![0x9f, 0xed, 0x53, 0x12, 1, value];
    let decoded = |parts: &[Vec<u8>]| {
        decode(Side::Client, &parts.concat()).map(|params| {
            (
                params.max_receive_timestamps_per_ack,
                params.receive_timestamps_exponent,
            )
        })
    };
    let invalid = Err(TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    assert_eq!(decoded(&[max(9)]), Ok((9, 0)));
    assert_eq!(decoded(&[max(9), exponent(20)]), Ok((9, 20)));
    assert_eq!(decoded(&[exponent(3), max(9)]), Ok((9, 3)));
    assert_eq!(decoded(&[exponent(21), max(9)]), invalid);
    assert_eq!(decoded(&[max(9), exponent(21)]), invalid);
    // Without timestamps it is ignored, whatever it is.
    assert_eq!(decoded(&[exponent(21)]), Ok((0, 0)));
    assert_eq!(decoded(&[max(0), exponent(21)]), Ok((0, 0)));
    let garbage = vec![0x9f, 0xed, 0x53, 0x12, 2, 1, 1];
    assert_eq!(decoded(core::slice::from_ref(&garbage)), Ok((0, 0)));
    assert_eq!(decoded(&[max(9), garbage]), invalid);
    // Duplicates.
    assert_eq!(decoded(&[max(9), max(9)]), invalid);
    assert_eq!(decoded(&[exponent(1), exponent(1)]), invalid);

    let remembered = all().remembered_for_zero_rtt();
    assert_eq!(remembered.max_receive_timestamps_per_ack, 0);
    let mut params = all();
    params.receive_timestamps_exponent = 21;
    assert!(params.encode(Side::Server).is_err());
}

/// RFC 9287 §3.
#[test]
fn the_quic_bit_parameter_is_empty_and_comes_once() {
    let params = TransportParameters {
        grease_quic_bit: true,
        ..Default::default()
    };
    let encoded = params.encode(Side::Client).unwrap();
    assert_eq!(encoded, [0x6a, 0xb2, 0]);
    assert_eq!(decode(Side::Client, &encoded), Ok(params.clone()));
    assert_eq!(decode(Side::Client, &[0x6a, 0xb2, 1, 0]), INVALID);
    assert_eq!(decode(Side::Client, &encoded.repeat(2)), INVALID);
    assert!(!params.remembered_for_zero_rtt().grease_quic_bit);
}
