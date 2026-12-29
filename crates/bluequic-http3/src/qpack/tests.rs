#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use bluequic_core::{Dir, Side, StreamId};

use super::*;
use crate::error::ErrorCode;
use crate::fields::Field;

type Lines = Vec<(String, Vec<u8>, bool)>;

const MAX_SIZE: usize = 10_000;

fn stream(index: u64) -> StreamId {
    StreamId::new(Side::Client, Dir::Bidi, index).unwrap()
}

fn bytes(hex: &str) -> Vec<u8> {
    let digits: Vec<_> = hex.chars().filter_map(|digit| digit.to_digit(16)).collect();
    digits
        .chunks(2)
        .map(|pair| (pair[0] << 4 | pair[1]) as u8)
        .collect()
}

fn decode(decoder: &mut Decoder, id: StreamId, section: &[u8]) -> (Decoded, Lines) {
    let mut lines = Vec::new();
    let mut sink = |name: &[u8], value: &[u8], sensitive| {
        let name = String::from_utf8(name.to_vec()).unwrap();
        lines.push((name, value.to_vec(), sensitive));
    };
    let decoded = decoder.decode(id, section, MAX_SIZE, &mut sink).unwrap();
    (decoded, lines)
}

fn lines(list: &[(&str, &str)]) -> Lines {
    let line = |(name, value): &(&str, &str)| (name.to_string(), value.as_bytes().to_vec(), false);
    list.iter().map(line).collect()
}

fn fields(lines: &Lines) -> impl Iterator<Item = Field<'_>> {
    lines.iter().map(|(name, value, sensitive)| Field {
        name,
        value,
        sensitive: *sensitive,
    })
}

fn encode(encoder: &mut Encoder, id: StreamId, lines: &Lines) -> Vec<u8> {
    let mut out = Vec::new();
    encoder.encode(id, fields(lines), usize::MAX, &mut out);
    out
}

/// RFC 9204 Appendix B, from the side of the decoder.
#[test]
fn the_decoder_follows_the_rfc_9204_example() {
    let mut decoder = Decoder::new(220, 1);
    let (decoded, got) = decode(
        &mut decoder,
        stream(0),
        &bytes("0000 510b 2f69 6e64 6578 2e68 746d 6c"),
    );
    assert_eq!(decoded, Decoded::Done);
    assert_eq!(got, lines(&[(":path", "/index.html")]));
    assert!(decoder.take_output().is_empty());

    // B.2, with the section before the instructions.
    let section = bytes("0381 10 11");
    let (decoded, _) = decode(&mut decoder, stream(1), &section);
    assert_eq!(decoded, Decoded::Blocked);
    assert_eq!(decoder.take_unblocked(), None);
    let instructions = "3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d
        c10c 2f73 616d 706c 652f 7061 7468";
    decoder.on_encoder_data(&bytes(instructions)).unwrap();
    assert_eq!(decoder.take_unblocked(), Some(stream(1)));
    assert_eq!(decoder.take_unblocked(), None);
    let (decoded, got) = decode(&mut decoder, stream(1), &section);
    assert_eq!(decoded, Decoded::Done);
    let expected = [(":authority", "www.example.com"), (":path", "/sample/path")];
    assert_eq!(got, lines(&expected));
    assert_eq!(decoder.take_output(), bytes("02 84"));

    // B.3, one byte at a time.
    for byte in bytes("4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565") {
        assert!(decoder.take_output().is_empty());
        decoder.on_encoder_data(&[byte]).unwrap();
    }
    assert_eq!(decoder.take_output(), bytes("01"));

    // B.4. The stream is cancelled before the instruction arrives.
    let section = bytes("0500 80 c1 81");
    assert_eq!(
        decode(&mut decoder, stream(2), &section).0,
        Decoded::Blocked
    );
    decoder.cancel(stream(2));
    assert_eq!(decoder.take_output(), bytes("48"));
    decoder.on_encoder_data(&bytes("02")).unwrap();
    assert_eq!(decoder.take_unblocked(), None);
    let (_, got) = decode(&mut decoder, stream(3), &section);
    let expected = [
        (":authority", "www.example.com"),
        (":path", "/"),
        ("custom-key", "custom-value"),
    ];
    assert_eq!(got, lines(&expected));

    // B.5. The first entry goes.
    decoder
        .on_encoder_data(&bytes("810d 6375 7374 6f6d 2d76 616c 7565 32"))
        .unwrap();
    // Required Insert Count 5, Base 5; relative index 0, 3, and 4, which is
    // gone.
    let (_, got) = decode(&mut decoder, stream(4), &bytes("0600 80 83"));
    let expected = [("custom-key", "custom-value2"), (":path", "/sample/path")];
    assert_eq!(got, lines(&expected));
    let result = decoder.decode(stream(4), &bytes("0600 84"), MAX_SIZE, &mut |_, _, _| {});
    let error = result.unwrap_err();
    assert_eq!(error.code, ErrorCode::QPACK_DECOMPRESSION_FAILED);
}

#[test]
fn invalid_encoder_instructions_are_refused() {
    for instructions in [
        // A capacity above the limit.
        "3fbe01",
        // An entry while the capacity is zero.
        "c000",
        // An entry larger than the capacity of 31, and one of 33.
        "3f00 c000",
        "3f02 c002 6161",
        // Static index 99.
        "3fbd01 ff24 00",
        // Relative index 0 of an empty table, and a duplicate of it.
        "3fbd01 80 00",
        "3fbd01 00",
        // The second is evicted when the third comes.
        "3f21 c000 c000 02",
        // An invalid Huffman code.
        "3fbd01 c081 00",
        // An integer without end.
        "3fff ffff ffff ffff ffff ffff ff",
    ] {
        let mut decoder = Decoder::new(220, 0);
        let error = decoder.on_encoder_data(&bytes(instructions));
        let error = error.expect_err(instructions);
        assert_eq!(error.code, ErrorCode::QPACK_ENCODER_STREAM_ERROR);
    }
}

#[test]
fn invalid_sections_are_refused() {
    // Two entries, of which only the second fits.
    let mut decoder = Decoder::new(64, 0);
    let instructions = "3f21 c001 61 c001 62";
    decoder.on_encoder_data(&bytes(instructions)).unwrap();
    decoder.take_output();
    let (_, got) = decode(&mut decoder, stream(0), &bytes("0300 80"));
    assert_eq!(got, lines(&[(":authority", "b")]));
    for section in [
        // Too short.
        "",
        "00",
        "0000 c0 50",
        "0000 5002 61",
        // Required Insert Count: too large for the table, zero, and beyond
        // what is there without a permission to block.
        "0600 c0",
        "0100 c0",
        "0400 c0",
        // A negative base.
        "0382 10",
        // Static index 99.
        "0000 ff24",
        "0000 5f54 00",
        // Dynamic: evicted, before the first, and not below the Required
        // Insert Count.
        "0300 81",
        "0300 82",
        "0300 10",
        "0000 80",
        "0201 80",
        // An invalid Huffman code.
        "0000 5081 00",
    ] {
        let result = decoder.decode(stream(0), &bytes(section), MAX_SIZE, &mut |_, _, _| {});
        let error = result.expect_err(section);
        assert_eq!(error.code, ErrorCode::QPACK_DECOMPRESSION_FAILED);
    }
}

#[test]
fn large_sections_are_given_up() {
    let mut decoder = Decoder::new(0, 0);
    let mut size = 0;
    let section = bytes("0000 c1 2161 03 626262");
    let expected = (5 + 1 + 32) + (1 + 3 + 32);
    let mut sink = |name: &[u8], value: &[u8], _| size += name.len() + value.len() + 32;
    let result = decoder.decode(stream(0), &section, expected, &mut sink);
    assert_eq!((result.unwrap(), size), (Decoded::Done, expected));
    let mut decode = |section: &str, max| {
        decoder
            .decode(stream(0), &bytes(section), max, &mut |_, _, _| {})
            .unwrap()
    };
    assert_eq!(
        decode("0000 c1 2161 03 626262", expected - 1),
        Decoded::TooLarge
    );
    // By the declared length alone.
    assert_eq!(decode("0000 507f ff7f", 100), Decoded::TooLarge);
    let integer = "0000 ffff ffff ffff ffff ffff ffff";
    assert_eq!(decode(integer, MAX_SIZE), Decoded::Unsupported);
}

#[test]
fn an_encoder_without_a_table_sends_no_instructions() {
    let mut encoder = Encoder::new(4096);
    let list = lines(&[
        (":method", "GET"),
        (":path", "/x"),
        ("custom", "value"),
        ("custom", "value"),
    ]);
    let section = encode(&mut encoder, stream(0), &list);
    assert!(encoder.take_output().is_empty());
    let mut decoder = Decoder::new(0, 0);
    assert_eq!(decode(&mut decoder, stream(0), &section).1, list);
    decoder.cancel(stream(0));
    assert!(decoder.take_output().is_empty());

    encoder.set_peer_limits(31, 10);
    encode(&mut encoder, stream(1), &list);
    assert!(encoder.take_output().is_empty());
}

#[test]
fn repeated_lines_become_references() {
    let mut encoder = Encoder::new(4096);
    let mut decoder = Decoder::new(4096, 1);
    encoder.set_peer_limits(4096, 1);
    let list = lines(&[("user-agent", "a browser"), ("custom", "value")]);
    let first = encode(&mut encoder, stream(0), &list);
    // The prefix and one byte for each line: the insertion is on the other
    // stream.
    assert_eq!(first.len(), 4);
    // Only one stream may block, so the second avoids the new entries.
    let second = encode(&mut encoder, stream(1), &list);
    assert!(second.len() > 10);
    assert_eq!(second[0], 0);
    // The first stream already is at risk.
    assert_eq!(encode(&mut encoder, stream(0), &list).len(), 4);

    assert_eq!(decode(&mut decoder, stream(1), &second).1, list);
    decoder.on_encoder_data(&encoder.take_output()).unwrap();
    assert_eq!(decode(&mut decoder, stream(0), &first).1, list);
    encoder.on_decoder_data(&decoder.take_output()).unwrap();
    let third = encode(&mut encoder, stream(1), &list);
    assert_eq!(third.len(), 4);
    assert!(encoder.take_output().is_empty());
    assert_eq!(decode(&mut decoder, stream(1), &third).1, list);
}

#[test]
fn sensitive_values_are_never_indexed() {
    let mut encoder = Encoder::new(4096);
    let mut decoder = Decoder::new(4096, 1);
    encoder.set_peer_limits(4096, 1);
    encoder.take_output();
    let mut list = lines(&[
        ("authorization", "Basic abc"),
        ("cookie", "id=1"),
        ("x-secret", "1234"),
        // A value of the static table.
        ("content-length", "0"),
    ]);
    for line in &mut list[2..] {
        line.2 = true;
    }
    let section = encode(&mut encoder, stream(0), &list);
    assert!(encoder.take_output().is_empty());
    let (_, got) = decode(&mut decoder, stream(0), &section);
    for (line, sent) in got.iter().zip(&list) {
        assert_eq!((&line.0, &line.1, line.2), (&sent.0, &sent.1, true));
    }
}

#[test]
fn instructions_keep_to_the_budget() {
    let mut encoder = Encoder::new(4096);
    encoder.set_peer_limits(4096, 10);
    encoder.take_output();
    let list = lines(&[("a", "1"), ("b", "2"), ("c", "3")]);
    let mut section = Vec::new();
    // Each insertion takes four bytes.
    encoder.encode(stream(0), fields(&list), 9, &mut section);
    let instructions = encoder.take_output();
    assert_eq!(instructions.len(), 8);
    let mut decoder = Decoder::new(4096, 10);
    decoder.on_encoder_data(&bytes("3fe11f")).unwrap();
    decoder.on_encoder_data(&instructions).unwrap();
    assert_eq!(decode(&mut decoder, stream(0), &section).1, list);
}

#[test]
fn invalid_decoder_instructions_are_refused() {
    let mut encoder = Encoder::new(4096);
    encoder.set_peer_limits(4096, 10);
    encode(&mut encoder, stream(0), &lines(&[("a", "1")]));
    encoder.on_decoder_data(&bytes("80")).unwrap();
    for instruction in [
        // Acknowledged twice, and never sent.
        "80",
        "84",
        // An increment of zero, and one of more than was inserted.
        "00",
        "01",
        "ffff ffff ffff ffff ffff ffff",
    ] {
        let error = encoder.on_decoder_data(&bytes(instruction));
        let error = error.expect_err(instruction);
        assert_eq!(error.code, ErrorCode::QPACK_DECODER_STREAM_ERROR);
    }
    // A cancellation says nothing about the state.
    encoder.on_decoder_data(&bytes("44 40")).unwrap();
}

/// Sections of many streams, whose parts arrive late and in any order, while
/// streams are cancelled and the small table overflows again and again.
#[test]
fn random_traffic_arrives_intact() {
    let mut state = 7u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) % below
    };
    for (capacity, max_blocked) in [(0, 0), (100, 0), (300, 3), (1000, 100), (4096, 2)] {
        let mut encoder = Encoder::new(2000);
        let mut decoder = Decoder::new(capacity, max_blocked);
        encoder.set_peer_limits(capacity.into(), max_blocked.into());
        let mut to_decoder: Vec<u8> = Vec::new();
        let mut to_encoder: Vec<u8> = Vec::new();
        // Sections on their way, in order within a stream.
        let mut sections: Vec<(StreamId, Vec<u8>, Lines)> = Vec::new();
        let mut waiting: Vec<StreamId> = Vec::new();
        let mut cancelled: Vec<StreamId> = Vec::new();
        let (mut done, mut blocked, mut referring) = (0, 0, 0);
        for step in 0..6000 {
            if random(3) == 0 && sections.len() < 50 {
                let list = (0..random(8))
                    .map(|_| {
                        let name = format!("name-{}", random(12));
                        let value = "v".repeat(random(9) as usize * 5).into_bytes();
                        (name, value, random(10) == 0)
                    })
                    .collect();
                // A stream has several sections now and then.
                let id = stream(step / 7);
                let mut section = Vec::new();
                let budget = random(200) as usize;
                encoder.encode(id, fields(&list), budget, &mut section);
                referring += usize::from(section[0] != 0);
                assert!(encoder.table().size() <= u64::from(capacity));
                to_decoder.extend(encoder.take_output());
                if !cancelled.contains(&id) {
                    sections.push((id, section, list));
                }
            }
            if random(4) == 0 {
                let len = random(1 + to_decoder.len().min(60) as u64) as usize;
                let data: Vec<_> = to_decoder.drain(..len).collect();
                decoder.on_encoder_data(&data).unwrap();
                while let Some(id) = decoder.take_unblocked() {
                    waiting.retain(|waiting| *waiting != id);
                }
            }
            if !sections.is_empty() {
                let index = random(sections.len() as u64) as usize;
                let id = sections[index].0;
                // The first one of the stream.
                let index = sections.iter().position(|it| it.0 == id).unwrap();
                if random(40) == 0 {
                    sections.retain(|section| section.0 != id);
                    waiting.retain(|waiting| *waiting != id);
                    decoder.cancel(id);
                    cancelled.push(id);
                } else if !waiting.contains(&id) {
                    let (decoded, got) = decode(&mut decoder, id, &sections[index].1);
                    if decoded == Decoded::Blocked {
                        blocked += 1;
                        waiting.push(id);
                    } else {
                        assert_eq!(got, sections.remove(index).2);
                        done += 1;
                    }
                }
            }
            to_encoder.extend(decoder.take_output());
            if random(3) == 0 {
                let len = random(1 + to_encoder.len() as u64) as usize;
                let data: Vec<_> = to_encoder.drain(..len).collect();
                encoder.on_decoder_data(&data).unwrap();
            }
        }
        assert!(done > 1000, "{done}");
        assert_eq!(blocked > 0, max_blocked > 0);
        assert_eq!(referring > 100, capacity > 0, "{capacity}: {referring}");
    }
}

/// Whatever arrives, the decoder neither panics nor exceeds its table.
#[test]
fn corrupted_input_is_handled() {
    let mut encoder = Encoder::new(4096);
    encoder.set_peer_limits(500, 10);
    let list = lines(&[
        (":path", "/some/path"),
        ("a-long-name", "with a value"),
        ("user-agent", "x"),
        ("a-long-name", "with another"),
    ]);
    let section = encode(&mut encoder, stream(0), &list);
    let instructions = encoder.take_output();
    let mut state = 3u64;
    let mut random = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as usize % below
    };
    for _ in 0..20_000 {
        let mut corrupt = |bytes: &[u8]| {
            let mut bytes = bytes.to_vec();
            for _ in 0..random(3) {
                let index = random(bytes.len());
                bytes[index] = random(256) as u8;
            }
            bytes.truncate(1 + random(2 * bytes.len()));
            bytes
        };
        let mut decoder = Decoder::new(500, 1);
        if decoder.on_encoder_data(&corrupt(&instructions)).is_ok() {
            let _ = decoder.decode(stream(0), &corrupt(&section), 200, &mut |_, _, _| {});
        }
        let mut encoder = Encoder::new(100);
        let _ = encoder.on_decoder_data(&corrupt(&section));
    }
}
