#![allow(clippy::unwrap_used, clippy::panic)]

use alloc::vec;

use super::*;
use crate::crypto::EncryptionLevel;
use crate::frame::Frames;

const CONFIG: StreamConfig = StreamConfig {
    max_concurrent: [4, 4],
    stream_window: 1000,
    window: 2500,
    send_buffer: 5000,
    reset_stream_at: true,
};
const CODE: VarInt = VarInt::from_u32(7);

fn params(config: &StreamConfig) -> TransportParameters {
    TransportParameters {
        initial_max_data: config.window,
        initial_max_stream_data_bidi_local: config.stream_window,
        initial_max_stream_data_bidi_remote: config.stream_window,
        initial_max_stream_data_uni: config.stream_window,
        initial_max_streams_bidi: config.max_concurrent[0],
        initial_max_streams_uni: config.max_concurrent[1],
        reset_stream_at: config.reset_stream_at,
        ..Default::default()
    }
}

fn pair() -> (Streams, Streams) {
    let mut client = Streams::new(Side::Client, CONFIG);
    let mut server = Streams::new(Side::Server, CONFIG);
    client.set_peer_limits(&params(&CONFIG));
    server.set_peer_limits(&params(&CONFIG));
    (client, server)
}

type Packet = (Vec<u8>, Vec<SentFrame>);

fn packet(from: &mut Streams, limit: usize) -> Packet {
    let (mut out, mut sent) = (Vec::new(), Vec::new());
    if from.write_control_frames(&mut out, limit, &mut sent) {
        from.write_data(&mut out, limit, None, &mut sent);
    }
    assert!(out.len() <= limit);
    (out, sent)
}

fn receive(to: &mut Streams, payload: &[u8]) {
    for frame in Frames::new(payload, EncryptionLevel::OneRtt).unwrap() {
        to.on_frame(&frame.unwrap()).unwrap();
    }
}

/// Delivers everything `from` has to send, and acknowledges it.
fn flush(from: &mut Streams, to: &mut Streams) {
    while from.has_pending() {
        let (payload, sent) = packet(from, 300);
        if !payload.is_empty() {
            receive(to, &payload);
        }
        sent.iter().for_each(|frame| from.on_ack(frame));
    }
}

fn events(streams: &mut Streams) -> Vec<StreamEvent> {
    core::iter::from_fn(|| streams.poll()).collect()
}

fn read_all(streams: &mut Streams, id: StreamId) -> (Vec<u8>, Result<usize, ReadError>) {
    let (mut data, mut chunk) = (Vec::new(), [0; 77]);
    loop {
        match streams.read(id, &mut chunk) {
            Ok(0) => return (data, Ok(0)),
            Ok(len) => data.extend_from_slice(&chunk[..len]),
            Err(error) => return (data, Err(error)),
        }
    }
}

fn error_code(streams: &mut Streams, frame: &Frame<'_>) -> TransportErrorCode {
    streams.on_frame(frame).unwrap_err().code
}

fn stream(id: StreamId, offset: u64, data: &[u8], fin: bool) -> Frame<'_> {
    Frame::Stream {
        id,
        offset,
        data,
        fin,
    }
}

fn id(initiator: Side, dir: Dir, index: u64) -> StreamId {
    StreamId::new(initiator, dir, index).unwrap()
}

#[test]
fn a_bidirectional_stream_carries_data_both_ways() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Bidi).unwrap();
    assert_eq!(client.write(id, b"request"), Ok(7));
    client.finish(id).unwrap();
    assert_eq!(client.write(id, b"more"), Err(WriteError::Closed));
    flush(&mut client, &mut server);
    assert_eq!(events(&mut client), [StreamEvent::Finished { id }]);

    let opened = StreamEvent::Opened { dir: Dir::Bidi };
    assert_eq!(events(&mut server), [opened, StreamEvent::Readable { id }]);
    assert_eq!(server.accept(Dir::Bidi), Some(id));
    assert_eq!(server.accept(Dir::Bidi), None);
    assert_eq!(read_all(&mut server, id), (b"request".to_vec(), Ok(0)));
    assert_eq!(server.read(id, &mut [0]), Err(ReadError::Closed));
    server.write(id, b"response").unwrap();
    server.finish(id).unwrap();
    flush(&mut server, &mut client);
    assert_eq!(read_all(&mut client, id), (b"response".to_vec(), Ok(0)));
    assert!(client.send.is_empty() && client.recv.is_empty());
    assert!(server.send.is_empty() && server.recv.is_empty());
}

#[test]
fn an_empty_stream_delivers_its_end() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.finish(id).unwrap();
    flush(&mut client, &mut server);
    assert_eq!(server.read(id, &mut []), Ok(0));
    assert_eq!(server.read(id, &mut [0]), Ok(0));
    assert_eq!(server.read(id, &mut [0]), Err(ReadError::Closed));
}

#[test]
fn the_stream_window_blocks_and_reading_opens_it() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    assert_eq!(client.write(id, &[1; 1500]), Ok(1000));
    assert_eq!(client.write(id, &[1; 500]), Err(WriteError::Blocked));
    assert_eq!(client.write(id, &[1; 500]), Err(WriteError::Blocked));
    let (payload, sent) = packet(&mut client, 2000);
    let blocked = SentFrame::StreamDataBlocked(id);
    assert_eq!(sent.iter().filter(|frame| **frame == blocked).count(), 1);
    receive(&mut server, &payload);

    // Less than a quarter of the window is not worth a frame.
    assert_eq!(server.read(id, &mut [0; 200]), Ok(200));
    assert!(!server.has_pending());
    assert_eq!(server.read(id, &mut [0; 100]), Ok(100));
    flush(&mut server, &mut client);
    assert_eq!(events(&mut client), [StreamEvent::Writable { id }]);
    assert_eq!(client.write(id, &[1; 500]), Ok(300));
}

#[test]
fn the_connection_window_blocks_all_streams() {
    let (mut client, mut server) = pair();
    let ids: Vec<_> = (0..3).map(|_| client.open(Dir::Uni).unwrap()).collect();
    assert_eq!(client.write(ids[0], &[0; 1000]), Ok(1000));
    assert_eq!(client.write(ids[1], &[0; 1000]), Ok(1000));
    assert_eq!(client.write(ids[2], &[0; 1000]), Ok(500));
    assert_eq!(client.write(ids[2], &[0; 500]), Err(WriteError::Blocked));
    let (payload, sent) = packet(&mut client, 3000);
    assert!(sent.contains(&SentFrame::DataBlocked));
    receive(&mut server, &payload);
    // What the peer does not read keeps the window closed.
    flush(&mut server, &mut client);
    assert_eq!(client.write(ids[2], &[0; 500]), Err(WriteError::Blocked));
    // Discarding data opens it as reading does.
    server.stop(ids[0], CODE).unwrap();
    flush(&mut server, &mut client);
    assert_eq!(client.write(ids[2], &[0; 500]), Ok(500));
}

#[test]
fn the_send_buffer_blocks_until_data_is_acknowledged() {
    let config = StreamConfig {
        send_buffer: 100,
        ..CONFIG
    };
    let mut client = Streams::new(Side::Client, config);
    client.set_peer_limits(&params(&CONFIG));
    let id = client.open(Dir::Uni).unwrap();
    assert_eq!(client.write(id, &[0; 150]), Ok(100));
    assert_eq!(client.write(id, &[0; 50]), Err(WriteError::Blocked));
    let (_, sent) = packet(&mut client, 300);
    assert_eq!(sent.len(), 1, "no DATA_BLOCKED: {sent:?}");
    client.on_ack(&sent[0]);
    assert_eq!(events(&mut client), [StreamEvent::Writable { id }]);
    assert_eq!(client.write(id, &[0; 50]), Ok(50));
}

#[test]
fn stream_limits_are_reported_and_raised_as_streams_close() {
    let (mut client, mut server) = pair();
    let ids: Vec<_> = (0..4).map(|_| client.open(Dir::Uni).unwrap()).collect();
    assert_eq!(client.open(Dir::Uni), None);
    assert_eq!(client.open(Dir::Uni), None);
    let (_, sent) = packet(&mut client, 300);
    assert_eq!(sent, [SentFrame::StreamsBlocked(Dir::Uni)]);
    client.finish(ids[1]).unwrap();
    flush(&mut client, &mut server);
    // The frame opened the lower stream too.
    assert_eq!(server.accept(Dir::Uni), Some(ids[0]));
    assert_eq!(server.accept(Dir::Uni), Some(ids[1]));
    assert_eq!(read_all(&mut server, ids[1]), (vec![], Ok(0)));
    flush(&mut server, &mut client);
    let available = StreamEvent::Available { dir: Dir::Uni };
    assert!(events(&mut client).contains(&available));
    assert_eq!(client.open(Dir::Uni).map(StreamId::index), Some(4));
    assert_eq!(client.open(Dir::Uni), None);
}

#[test]
fn a_reset_reaches_the_reader_and_frees_the_window() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, &[0; 900]).unwrap();
    let (payload, _lost) = packet(&mut client, 100);
    receive(&mut server, &payload);
    client.reset(id, CODE).unwrap();
    assert_eq!(client.reset(id, CODE), Err(WriteError::Closed));
    assert_eq!(client.buffered, 0);
    flush(&mut client, &mut server);
    assert_eq!(server.data_received, 900);
    assert_eq!(server.data_released, 900);
    assert_eq!(server.read(id, &mut [0; 10]), Err(ReadError::Reset(CODE)));
    assert_eq!(server.read(id, &mut [0; 10]), Err(ReadError::Closed));
    assert!(client.send.is_empty() && server.recv.is_empty());
}

/// A reader that takes no data for now learns of a reset all the same.
#[test]
fn an_empty_read_waits_for_a_reset() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, b"data").unwrap();
    flush(&mut client, &mut server);
    events(&mut server);
    assert_eq!(server.read(id, &mut [0]), Ok(1));
    assert_eq!(server.read(id, &mut []), Ok(0));
    // More data is no reason to wake it.
    client.write(id, b"mor").unwrap();
    flush(&mut client, &mut server);
    assert_eq!(events(&mut server), []);
    // Nor does data that another read waits for end the wait.
    while server.read(id, &mut [0]).is_ok() {}
    assert_eq!(server.read(id, &mut []), Ok(0));
    client.write(id, b"e").unwrap();
    flush(&mut client, &mut server);
    assert_eq!(events(&mut server), [StreamEvent::Readable { id }]);
    client.reset(id, CODE).unwrap();
    flush(&mut client, &mut server);
    assert_eq!(events(&mut server), [StreamEvent::Readable { id }]);
    assert_eq!(server.read(id, &mut []), Err(ReadError::Reset(CODE)));
}

#[test]
fn a_reset_after_all_data_does_not_take_it_away() {
    let (_, mut server) = pair();
    let id = id(Side::Client, Dir::Uni, 0);
    let reset = Frame::ResetStream {
        id,
        error_code: CODE,
        final_size: 3,
    };
    server.on_frame(&stream(id, 0, b"abc", true)).unwrap();
    server.on_frame(&reset).unwrap();
    assert_eq!(read_all(&mut server, id), (b"abc".to_vec(), Ok(0)));

    // Without the FIN bit, the end is that of the reset.
    let id = self::id(Side::Client, Dir::Uni, 1);
    let reset = Frame::ResetStream {
        id,
        error_code: CODE,
        final_size: 3,
    };
    server.on_frame(&stream(id, 0, b"abc", false)).unwrap();
    server.on_frame(&reset).unwrap();
    let error = Err(ReadError::Reset(CODE));
    assert_eq!(read_all(&mut server, id), (vec![], error));
}

#[test]
fn stop_sending_makes_the_peer_reset_the_stream() {
    let (mut client, mut server) = pair();
    let id = client.open(Dir::Bidi).unwrap();
    client.write(id, &[0; 500]).unwrap();
    flush(&mut client, &mut server);
    server.stop(id, CODE).unwrap();
    assert_eq!(server.read(id, &mut [0]), Err(ReadError::Closed));
    let error_code = CODE;
    flush(&mut server, &mut client);
    let stopped = StreamEvent::Stopped { id, error_code };
    assert_eq!(events(&mut client), [stopped]);
    assert_eq!(client.write(id, b"x"), Err(WriteError::Stopped(CODE)));
    flush(&mut client, &mut server);
    assert!(server.recv.is_empty() && client.send.is_empty());
    assert_eq!(server.data_received, server.data_released);
    // The other direction is not affected.
    assert_eq!(server.write(id, b"still open"), Ok(10));
}

#[test]
fn final_sizes_do_not_change() {
    let (_, mut server) = pair();
    let id = id(Side::Client, Dir::Bidi, 0);
    server.on_frame(&stream(id, 5, b"fghij", false)).unwrap();
    let reset = |final_size| Frame::ResetStream {
        id,
        error_code: CODE,
        final_size,
    };
    let expected = TransportErrorCode::FINAL_SIZE_ERROR;
    assert_eq!(
        error_code(&mut server, &stream(id, 0, b"abc", true)),
        expected
    );
    assert_eq!(error_code(&mut server, &reset(9)), expected);
    server.on_frame(&stream(id, 10, b"", true)).unwrap();
    assert_eq!(
        error_code(&mut server, &stream(id, 10, b"k", false)),
        expected
    );
    assert_eq!(
        error_code(&mut server, &stream(id, 0, b"ab", true)),
        expected
    );
    assert_eq!(error_code(&mut server, &reset(11)), expected);
    server.on_frame(&reset(10)).unwrap();
    assert_eq!(
        error_code(&mut server, &stream(id, 10, b"k", false)),
        expected
    );
}

#[test]
fn limits_are_enforced() {
    let (_, mut server) = pair();
    let uni = |index| id(Side::Client, Dir::Uni, index);
    let expected = TransportErrorCode::FLOW_CONTROL_ERROR;
    let too_far = stream(uni(0), 1000, b"x", false);
    assert_eq!(error_code(&mut server, &too_far), expected);
    for index in 0..2 {
        let frame = stream(uni(index), 999, b"x", false);
        server.on_frame(&frame).unwrap();
    }
    server.on_frame(&stream(uni(2), 499, b"x", false)).unwrap();
    let above_connection = Frame::ResetStream {
        id: uni(2),
        error_code: CODE,
        final_size: 501,
    };
    assert_eq!(error_code(&mut server, &above_connection), expected);
    let too_many = stream(uni(4), 0, b"", false);
    let expected = TransportErrorCode::STREAM_LIMIT_ERROR;
    assert_eq!(error_code(&mut server, &too_many), expected);
}

#[test]
fn frames_must_fit_the_kind_of_stream() {
    let (mut client, mut server) = pair();
    let expected = TransportErrorCode::STREAM_STATE_ERROR;
    let own_uni = id(Side::Server, Dir::Uni, 0);
    let own_bidi = id(Side::Server, Dir::Bidi, 0);
    let peer_uni = id(Side::Client, Dir::Uni, 0);
    let stop = |id| Frame::StopSending {
        id,
        error_code: CODE,
    };
    server.open(Dir::Uni).unwrap();
    for frame in [
        stream(own_uni, 0, b"x", false),
        Frame::StreamDataBlocked {
            id: own_uni,
            limit: 0,
        },
        stream(own_bidi, 0, b"x", false),
        stop(own_bidi),
        stop(peer_uni),
        Frame::MaxStreamData {
            id: peer_uni,
            max: 1,
        },
    ] {
        assert_eq!(error_code(&mut server, &frame), expected, "{frame:?}");
    }
    // A receiver's frame opens a bidirectional stream as data does.
    let frame = Frame::MaxStreamData {
        id: own_bidi,
        max: 1,
    };
    client.on_frame(&frame).unwrap();
    assert_eq!(client.accept(Dir::Bidi), Some(own_bidi));
}

#[test]
fn higher_priorities_go_first_and_equal_ones_take_turns() {
    let (mut client, _) = pair();
    let ids: Vec<_> = (0..3).map(|_| client.open(Dir::Uni).unwrap()).collect();
    for id in &ids {
        client.write(*id, &[0; 200]).unwrap();
    }
    client.set_priority(ids[2], 1).unwrap();
    let mut order = Vec::new();
    while client.has_pending() {
        for frame in packet(&mut client, 104).1 {
            let SentFrame::Stream { id, .. } = frame else {
                panic!("{frame:?}");
            };
            order.push(id.index());
        }
    }
    let (first, rest) = order.split_at(3);
    assert_eq!(first, [2, 2, 2]);
    let firsts = rest.windows(2).filter(|pair| pair[0] != pair[1]);
    assert!(firsts.count() >= 3, "{order:?}");
}

/// Sends everything in small packets and returns which stream was in each.
fn send_order(client: &mut Streams) -> Vec<u64> {
    let mut order = Vec::new();
    while client.has_pending() {
        for frame in packet(client, 104).1 {
            let SentFrame::Stream { id, .. } = frame else {
                panic!("{frame:?}");
            };
            order.push(id.index());
        }
    }
    order
}

#[test]
fn streams_that_are_not_incremental_go_one_after_another() {
    let (mut client, _) = pair();
    let ids: Vec<_> = (0..3).map(|_| client.open(Dir::Uni).unwrap()).collect();
    // The order of the IDs counts, not that of the writes.
    for id in ids.iter().rev() {
        client.set_incremental(*id, false).unwrap();
        client.write(*id, &[0; 200]).unwrap();
    }
    assert_eq!(send_order(&mut client), [0, 0, 0, 1, 1, 1, 2, 2, 2]);

    // A stream without data holds up no other.
    client.write(ids[1], &[0; 50]).unwrap();
    assert_eq!(send_order(&mut client), [1]);
    client.write(ids[2], &[0; 300]).unwrap();
    client.set_priority(ids[2], -1).unwrap();
    client.write(ids[1], &[0; 200]).unwrap();
    client.set_incremental(ids[1], true).unwrap();
    client.set_incremental(ids[1], false).unwrap();
    assert_eq!(send_order(&mut client), [1, 1, 1, 2, 2, 2, 2]);
}

#[test]
fn incremental_streams_keep_their_share_next_to_others() {
    let (mut client, _) = pair();
    let ids: Vec<_> = (0..4).map(|_| client.open(Dir::Uni).unwrap()).collect();
    for id in &ids {
        client.write(*id, &[0; 200]).unwrap();
    }
    client.set_incremental(ids[0], false).unwrap();
    client.set_incremental(ids[1], false).unwrap();
    let order = send_order(&mut client);
    let position = |index, nth| {
        let mut of = order.iter().enumerate().filter(|(_, id)| **id == index);
        of.nth(nth).unwrap().0
    };
    // The first two in their order, while the last two take turns.
    assert!(position(0, 2) < position(1, 0), "{order:?}");
    assert!(position(2, 0) < position(0, 2), "{order:?}");
    assert!(position(3, 0) < position(0, 2), "{order:?}");
    assert!(position(2, 1) < position(3, 2), "{order:?}");
    assert!(position(3, 1) < position(2, 2), "{order:?}");
}

/// A reset with partial delivery keeps the place of its stream until the part
/// that it promises was sent.
#[test]
fn a_partial_reset_keeps_the_order() {
    let (mut client, mut server) = pair();
    let ids: Vec<_> = (0..3).map(|_| client.open(Dir::Uni).unwrap()).collect();
    for id in &ids {
        client.set_incremental(*id, false).unwrap();
        client.write(*id, &[0; 200]).unwrap();
    }
    client.reset_at(ids[0], CODE, 150).unwrap();
    client.reset_at(ids[1], CODE, 0).unwrap();
    let mut out = Vec::new();
    client.write_control_frames(&mut out, 2000, &mut Vec::new());
    receive(&mut server, &out);
    assert_eq!(client.writable(ids[0]), Err(WriteError::Closed));
    assert_eq!(send_order(&mut client), [0, 0, 2, 2, 2]);
    assert!(client.schedule.is_empty());
}

/// Datagrams of the application go between priorities, whatever the order of
/// the streams in them.
#[test]
fn only_streams_above_a_priority_are_sent_if_asked() {
    let (mut client, _) = pair();
    let ids: Vec<_> = (0..3).map(|_| client.open(Dir::Uni).unwrap()).collect();
    for (id, priority) in ids.iter().zip([1, 2, 2]).rev() {
        client.set_incremental(*id, false).unwrap();
        client.set_priority(*id, priority).unwrap();
        client.write(*id, &[0; 50]).unwrap();
    }
    for (above, expected) in [(2, &[][..]), (1, &[1, 2]), (1, &[]), (0, &[0])] {
        let mut sent = Vec::new();
        client.write_data(&mut Vec::new(), 2000, Some(above), &mut sent);
        let order = sent.iter().map(|frame| match frame {
            SentFrame::Stream { id, .. } => id.index(),
            _ => panic!("{frame:?}"),
        });
        assert!(order.eq(expected.iter().copied()), "{sent:?}");
    }
}

#[test]
fn the_writable_size_is_what_a_write_takes() {
    let (mut client, _) = pair();
    let ids: Vec<_> = (0..3).map(|_| client.open(Dir::Uni).unwrap()).collect();
    for (id, takes) in ids.iter().zip([1000, 1000, 500]) {
        assert_eq!(client.writable(*id), Ok(takes));
        assert_eq!(client.write(*id, &[0; 2000]), Ok(takes as usize));
        assert_eq!(client.writable(*id), Ok(0));
    }
    client.finish(ids[0]).unwrap();
    assert_eq!(client.writable(ids[0]), Err(WriteError::Closed));
    let unknown = id(Side::Client, Dir::Uni, 3);
    assert_eq!(client.writable(unknown), Err(WriteError::Closed));
}

mod partial;

/// Both sides send on several streams while packets are lost, duplicated and
/// reordered; everything arrives once and in order, and nothing is left.
#[test]
fn data_survives_loss_and_reordering() {
    let mut state = 99u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) % below
    };
    let content = |id: StreamId, len: usize| -> Vec<u8> {
        (0..len)
            .map(|i| (i as u64 * 31 + id.into_u64()) as u8)
            .collect()
    };
    let (client, server) = pair();
    let mut sides = [client, server];
    let mut flying: Vec<(usize, Packet)> = Vec::new();
    // Streams with how much of them was written, and what was read.
    let mut writing: Vec<(usize, StreamId, usize)> = Vec::new();
    let mut reading: BTreeMap<(usize, StreamId), Vec<u8>> = BTreeMap::new();
    let mut opened = [0; 2];
    let mut finished = 0;
    const STREAMS: usize = 20;
    const LEN: usize = 3000;
    for _ in 0..200_000 {
        let me = random(2) as usize;
        if opened[me] < STREAMS
            && let Some(id) = sides[me].open(Dir::Uni)
        {
            opened[me] += 1;
            writing.push((me, id, 0));
        }
        writing.retain_mut(|(side, id, written)| {
            let content = content(*id, LEN);
            let end = LEN.min(*written + 1 + random(400) as usize);
            if let Ok(len) = sides[*side].write(*id, &content[*written..end]) {
                *written += len;
            }
            if *written == LEN {
                sides[*side].finish(*id).unwrap();
            }
            *written < LEN
        });
        if sides[me].has_pending() {
            let packet = packet(&mut sides[me], 50 + random(400) as usize);
            flying.push((me, packet));
        }
        if !flying.is_empty() {
            let index = random(flying.len() as u64) as usize;
            let (from, (payload, sent)) = &flying[index];
            let from = *from;
            let fate = random(4);
            if fate > 0 && !payload.is_empty() {
                receive(&mut sides[1 - from], payload);
            }
            match fate {
                0 => sent.iter().for_each(|frame| sides[from].on_loss(frame)),
                // Delivered, but declared lost.
                1 => sent.iter().for_each(|frame| sides[from].on_loss(frame)),
                _ => sent.iter().for_each(|frame| sides[from].on_ack(frame)),
            }
            flying.swap_remove(index);
        }
        while let Some(id) = sides[me].accept(Dir::Uni) {
            reading.insert((me, id), Vec::new());
        }
        reading.retain(|(side, id), data| {
            let mut chunk = [0; 300];
            match sides[*side].read(*id, &mut chunk[..1 + random(299) as usize]) {
                Ok(0) => {
                    assert_eq!(*data, content(*id, LEN));
                    finished += 1;
                    return false;
                }
                Ok(len) => data.extend_from_slice(&chunk[..len]),
                Err(error) => assert_eq!(error, ReadError::Blocked),
            }
            true
        });
        if finished == 2 * STREAMS && flying.is_empty() && !sides.iter().any(Streams::has_pending) {
            break;
        }
    }
    assert_eq!(finished, 2 * STREAMS);
    for side in &sides {
        assert!(side.send.is_empty() && side.recv.is_empty());
        assert_eq!(side.buffered, 0);
        assert_eq!(side.data_written, (STREAMS * LEN) as u64);
        assert_eq!(side.data_received, side.data_released);
    }
}
