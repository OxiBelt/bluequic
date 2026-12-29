//! Resets that still deliver the beginning of a stream
//! (draft-ietf-quic-reliable-stream-reset).

use super::*;

const OTHER: VarInt = VarInt::from_u32(8);

fn reset(id: StreamId, error_code: VarInt, final_size: u64, reliable_size: u64) -> Frame<'static> {
    Frame::ResetStreamAt {
        id,
        error_code,
        final_size,
        reliable_size,
    }
}

fn peer_stream() -> StreamId {
    id(Side::Client, Dir::Uni, 0)
}

fn lose((_, sent): &Packet, from: &mut Streams) {
    sent.iter().for_each(|frame| from.on_loss(frame));
}

fn acknowledge((_, sent): &Packet, from: &mut Streams) {
    sent.iter().for_each(|frame| from.on_ack(frame));
}

/// Nothing is left of any stream, and the windows are open again.
fn assert_done(sender: &Streams, receiver: &Streams) {
    assert!(sender.send.is_empty() && receiver.recv.is_empty());
    assert_eq!(sender.buffered, 0);
    assert_eq!(receiver.data_received, sender.data_written);
    assert_eq!(receiver.data_released, receiver.data_received);
}

#[test]
fn the_beginning_arrives_before_the_reset() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[1; 900]).unwrap();
    // Everything is lost, but only the first 300 bytes are sent again.
    let lost = packet(&mut client, 2000);
    assert_eq!(client.reset_at(id, CODE, 300), Ok(()));
    assert_eq!(client.bytes_written(id), Some(900));
    assert_eq!(client.buffered, 300);
    assert_eq!(client.write(id, b"x"), Err(WriteError::Closed));
    assert_eq!(client.finish(id), Err(WriteError::Closed));
    lose(&lost, &mut client);

    let first = packet(&mut client, 100);
    assert!(first.1.contains(&SentFrame::ResetStream {
        id,
        reliable_size: 300
    }));
    receive(&mut server, &first.0);
    acknowledge(&first, &mut client);
    assert_eq!(server.data_received, 900);
    assert_eq!(server.data_released, 600);
    assert!(events(&mut client).is_empty());
    flush(&mut client, &mut server);
    assert_eq!(events(&mut client), [StreamEvent::Finished { id }]);
    let error = Err(ReadError::Reset(CODE));
    assert_eq!(read_all(&mut server, id), (vec![1; 300], error));
    assert_eq!(server.read(id, &mut [0]), Err(ReadError::Closed));
    assert_done(&client, &server);
}

/// §5.3: the end is known at once if the peer has all of the part.
#[test]
fn a_part_that_arrived_before_needs_only_the_frame() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[1; 200]).unwrap();
    flush(&mut client, &mut server);
    assert_eq!(server.read(id, &mut [0; 300]), Ok(200));
    assert_eq!(server.read(id, &mut [0; 300]), Err(ReadError::Blocked));
    events(&mut server);
    client.reset_at(id, CODE, 200).unwrap();
    flush(&mut client, &mut server);
    assert_eq!(events(&mut client), [StreamEvent::Finished { id }]);
    // The reset alone is reason enough to read.
    assert_eq!(events(&mut server), [StreamEvent::Readable { id }]);
    assert_eq!(server.read(id, &mut [0]), Err(ReadError::Reset(CODE)));
    assert_done(&client, &server);
}

/// §5.1.
#[test]
fn a_finished_stream_can_still_be_reset() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[1; 200]).unwrap();
    client.finish(id).unwrap();
    let lost = packet(&mut client, 1000);
    client.reset_at(id, CODE, 100).unwrap();
    lose(&lost, &mut client);
    flush(&mut client, &mut server);
    let error = Err(ReadError::Reset(CODE));
    assert_eq!(read_all(&mut server, id), (vec![1; 100], error));
    // The frame with the FIN bit comes late.
    receive(&mut server, &lost.0);
    assert_done(&client, &server);
}

/// §5.2: only the size changes, and it only goes down.
#[test]
fn another_reset_can_only_lower_the_size() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[1; 500]).unwrap();
    let too_large = Err(ResetAtError::InvalidSize);
    assert_eq!(client.reset_at(id, CODE, 501), too_large);
    assert_eq!(client.write(id, &[1; 100]), Ok(100), "still open");
    client.reset_at(id, CODE, 400).unwrap();
    let first = packet(&mut client, 1000);
    assert_eq!(client.reset_at(id, CODE, 401), too_large);
    let changed = Err(ResetAtError::CodeChanged);
    assert_eq!(client.reset_at(id, OTHER, 300), changed);
    // The same again changes nothing.
    client.reset_at(id, CODE, 400).unwrap();
    assert_eq!(packet(&mut client, 1000).1, []);
    client.reset_at(id, CODE, 300).unwrap();
    let second = packet(&mut client, 1000);
    let reliable_size = 300;
    assert_eq!(second.1, [SentFrame::ResetStream { id, reliable_size }]);
    // The loss of a frame that was replaced does not matter, and neither does
    // its acknowledgment.
    lose(&first, &mut client);
    let third = packet(&mut client, 1000);
    assert!(matches!(third.1[..], [SentFrame::Stream { .. }]));
    acknowledge(&first, &mut client);
    assert!(client.send.contains_key(&id));
    acknowledge(&second, &mut client);
    assert!(client.send.is_empty());
    assert_eq!(client.reset_at(id, CODE, 1), Err(ResetAtError::Closed));

    // The older frame arrives last, and does not raise the size.
    receive(&mut server, &second.0);
    receive(&mut server, &first.0);
    let error = Err(ReadError::Reset(CODE));
    assert_eq!(read_all(&mut server, id), (vec![1; 300], error));
    assert_done(&client, &server);
}

#[test]
fn a_reset_after_a_partial_one_keeps_the_code() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[1; 500]).unwrap();
    client.reset_at(id, CODE, 400).unwrap();
    let first = packet(&mut client, 200);
    receive(&mut server, &first.0);
    client.reset(id, OTHER).unwrap();
    assert_eq!(client.reset(id, OTHER), Err(WriteError::Closed));
    assert_eq!(client.reset_at(id, CODE, 0), Err(ResetAtError::Closed));
    assert_eq!(client.buffered, 0);
    flush(&mut client, &mut server);
    assert_eq!(events(&mut client), []);
    assert_eq!(server.read(id, &mut [0]), Err(ReadError::Reset(CODE)));
    assert_done(&client, &server);
}

/// §5.4.
#[test]
fn stop_sending_ends_the_promise() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[1; 500]).unwrap();
    client.reset_at(id, CODE, 400).unwrap();
    let first = packet(&mut client, 200);
    receive(&mut server, &first.0);
    events(&mut server);
    server.stop(id, OTHER).unwrap();
    assert_eq!(server.data_released, 500);
    flush(&mut server, &mut client);
    let error_code = OTHER;
    let stopped = StreamEvent::Stopped { id, error_code };
    assert_eq!(events(&mut client), [stopped]);
    let second = packet(&mut client, 200);
    let mut frames = Frames::new(&second.0, EncryptionLevel::OneRtt).unwrap();
    let expected = Frame::ResetStream {
        id,
        error_code: CODE,
        final_size: 500,
    };
    assert_eq!(frames.next().unwrap(), Ok(expected));
    receive(&mut server, &second.0);
    acknowledge(&second, &mut client);
    assert_eq!(events(&mut client), []);
    assert_done(&client, &server);
}

#[test]
fn support_is_up_to_the_peer() {
    let without = StreamConfig {
        reset_stream_at: false,
        ..CONFIG
    };
    let mut client = Streams::new(Side::Client, CONFIG);
    let mut server = Streams::new(Side::Server, without);
    client.set_peer_limits(&params(&without));
    server.set_peer_limits(&params(&CONFIG));
    assert!(!client.supports_reset_at() && server.supports_reset_at());
    let own = client.open(Dir::Uni).unwrap();
    let unsupported = Err(ResetAtError::Unsupported);
    assert_eq!(client.reset_at(own, CODE, 0), unsupported);
    let expected = TransportErrorCode::FRAME_ENCODING_ERROR;
    assert_eq!(error_code(&mut server, &reset(own, CODE, 0, 0)), expected);
}

/// §5.2, and §4 for the limits.
#[test]
fn contradictions_are_errors() {
    let id = peer_stream();
    let after = |frames: &[Frame<'_>], last: &Frame<'_>| {
        let (_, mut server) = pair();
        for frame in frames {
            server.on_frame(frame).unwrap();
        }
        error_code(&mut server, last)
    };
    let first = [reset(id, CODE, 500, 300)];
    let plain = |error_code, final_size| Frame::ResetStream {
        id,
        error_code,
        final_size,
    };
    let state = TransportErrorCode::STREAM_STATE_ERROR;
    assert_eq!(after(&first, &reset(id, OTHER, 500, 200)), state);
    assert_eq!(after(&first, &plain(OTHER, 500)), state);
    let size = TransportErrorCode::FINAL_SIZE_ERROR;
    assert_eq!(after(&first, &reset(id, CODE, 501, 300)), size);
    assert_eq!(after(&first, &plain(CODE, 499)), size);
    assert_eq!(after(&first, &stream(id, 498, b"abc", false)), size);
    assert_eq!(after(&first, &stream(id, 0, b"abc", true)), size);
    let flow = TransportErrorCode::FLOW_CONTROL_ERROR;
    assert_eq!(after(&[], &reset(id, CODE, 1001, 0)), flow);
    let own = self::id(Side::Server, Dir::Uni, 0);
    assert_eq!(after(&[], &reset(own, CODE, 0, 0)), state);
}

/// Reordering can bring a RESET_STREAM frame before the one it replaces.
#[test]
fn a_larger_size_after_a_smaller_one_is_ignored() {
    let (_, mut server) = pair();
    let id = peer_stream();
    server.on_frame(&stream(id, 0, b"abc", false)).unwrap();
    let plain = Frame::ResetStream {
        id,
        error_code: CODE,
        final_size: 3,
    };
    server.on_frame(&plain).unwrap();
    server.on_frame(&reset(id, CODE, 3, 3)).unwrap();
    assert_eq!(server.data_released, 3);
    assert_eq!(server.read(id, &mut [0]), Err(ReadError::Reset(CODE)));
    assert_eq!(server.data_released, 3);
}

/// Data beyond the reliable size takes no memory, and the application gets
/// none of it.
#[test]
fn data_after_the_part_is_dropped() {
    let (_, mut server) = pair();
    let id = peer_stream();
    server.on_frame(&stream(id, 5, b"fghij", false)).unwrap();
    server.on_frame(&reset(id, CODE, 10, 7)).unwrap();
    assert_eq!(server.data_released, 3);
    server.on_frame(&stream(id, 7, b"hij", true)).unwrap();
    server.on_frame(&stream(id, 0, b"abcdef", false)).unwrap();
    let error = Err(ReadError::Reset(CODE));
    assert_eq!(read_all(&mut server, id), (b"abcdefg".to_vec(), error));
    assert_eq!(server.data_released, 10);
}

/// A size below what was read already leaves only the reset.
#[test]
fn a_size_below_what_was_read_ends_the_stream() {
    let (_, mut server) = pair();
    let id = peer_stream();
    server.on_frame(&stream(id, 0, b"abcdef", false)).unwrap();
    assert_eq!(server.read(id, &mut [0; 4]), Ok(4));
    server.on_frame(&reset(id, CODE, 9, 2)).unwrap();
    assert_eq!(server.read(id, &mut [0; 4]), Err(ReadError::Reset(CODE)));
    assert_eq!((server.data_received, server.data_released), (9, 9));
}

/// Streams end at random with resets that shrink, while packets are lost,
/// reordered and stopped. The reader gets at least what the last one promised.
#[test]
fn promises_survive_loss_and_reordering() {
    let mut state = 4711u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) % below
    };
    let content: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
    for round in 0..500 {
        let (mut client, mut server) = pair();
        let id = client.open(Dir::Uni).unwrap();
        let mut flying: Vec<Packet> = Vec::new();
        let (mut written, mut promise, mut received) = (0, None, Vec::new());
        let (mut is_done, mut finished, mut is_stopped) = (false, 0, false);
        for step in 0.. {
            assert!(step < 10_000, "{round}: {client:?} {server:?}");
            match random(8) {
                0 if promise.is_none() => {
                    let end = content.len().min(written + random(300) as usize);
                    written += client.write(id, &content[written..end]).unwrap_or(0);
                }
                1 if promise != Some(0) => {
                    let size = random(promise.unwrap_or(written as u64) + 1);
                    if client.reset_at(id, CODE, size).is_ok() {
                        promise = Some(size);
                    }
                }
                2 if random(40) == 0 && !is_done && server.recv.contains_key(&id) => {
                    is_stopped = server.stop(id, OTHER).is_ok();
                    is_done |= is_stopped;
                }
                3 => {
                    let mut chunk = [0; 100];
                    match server.read(id, &mut chunk) {
                        Ok(len) => received.extend_from_slice(&chunk[..len]),
                        Err(ReadError::Reset(code)) => {
                            assert_eq!(code, CODE);
                            is_done = true;
                        }
                        Err(_) => {}
                    }
                }
                4 | 5 => flying.push(packet(&mut client, 50 + random(200) as usize)),
                _ if !flying.is_empty() => {
                    let index = random(flying.len() as u64) as usize;
                    let packet = flying.swap_remove(index);
                    let fate = random(4);
                    if fate > 0 && !packet.0.is_empty() {
                        receive(&mut server, &packet.0);
                    }
                    match fate {
                        0 | 1 => lose(&packet, &mut client),
                        _ => acknowledge(&packet, &mut client),
                    }
                }
                _ => {}
            }
            // STOP_SENDING always gets through.
            flush(&mut server, &mut client);
            let ends = events(&mut client).into_iter();
            finished += ends
                .filter(|event| matches!(event, StreamEvent::Finished { .. }))
                .count();
            if is_done && client.send.is_empty() && server.recv.is_empty() {
                break;
            }
        }
        assert_eq!(received, content[..received.len()]);
        let promise = promise.unwrap_or(0);
        if !is_stopped {
            assert!(received.len() as u64 >= promise, "{round}");
            assert_eq!(finished, usize::from(promise > 0), "{round}");
        }
        assert_eq!(client.buffered, 0);
        assert_eq!(server.data_received, written as u64, "{round}");
        assert_eq!(server.data_released, server.data_received, "{round}");
    }
}

/// A reader that takes no data hears only of a reset without data before it.
#[test]
fn an_empty_read_waits_until_the_reset_takes_effect() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[1; 200]).unwrap();
    flush(&mut client, &mut server);
    assert_eq!(server.read(id, &mut [0; 100]), Ok(100));
    assert_eq!(server.read(id, &mut []), Ok(0));
    events(&mut server);

    // The application can still read what this one promises.
    let frame = reset(id, CODE, 200, 150);
    server.on_frame(&frame).unwrap();
    server.on_frame(&frame).unwrap();
    assert_eq!(events(&mut server), []);
    assert_eq!(server.read(id, &mut []), Ok(0));

    let frame = reset(id, CODE, 200, 100);
    server.on_frame(&frame).unwrap();
    assert_eq!(events(&mut server), [StreamEvent::Readable { id }]);
    assert_eq!(server.read(id, &mut []), Err(ReadError::Reset(CODE)));
}
