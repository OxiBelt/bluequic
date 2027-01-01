//! Datagrams of the application (RFC 9221).
//!
//! The UDP datagrams that carry the packets are in [`datagram`](crate::datagram).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;

use crate::codec::varint_len;
use crate::frame::{Frame, ty};
use crate::streams::{Part, StreamChange, StreamLog};

/// What a waiting datagram counts besides its content, so that empty ones do
/// not take memory for nothing.
const OVERHEAD: usize = 32;

/// Why a datagram was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendDatagramError {
    /// The peer receives no datagrams, or its transport parameters are not
    /// known yet.
    Unsupported,
    /// The datagram is above
    /// [`Connection::max_datagram_payload`](crate::Connection::max_datagram_payload).
    TooLarge,
    /// Too many datagrams wait to be sent. An
    /// [`Event::DatagramsWritable`](crate::Event::DatagramsWritable) follows
    /// once there is room.
    Blocked,
    /// The connection is closed.
    Closed,
}

impl fmt::Display for SendDatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "the peer receives no datagrams",
            Self::TooLarge => "the datagram does not fit into a packet",
            Self::Blocked => "too many datagrams wait to be sent",
            Self::Closed => "the connection is closed",
        })
    }
}

impl core::error::Error for SendDatagramError {}

/// The datagrams that wait to be sent and to be read.
#[derive(Debug)]
pub(crate) struct Datagrams {
    /// The highest priority first, then the oldest.
    outgoing: BTreeMap<(Reverse<i32>, u64), Vec<u8>>,
    next_number: u64,
    /// The size of all of them, with [`OVERHEAD`], and its limit.
    outgoing_size: usize,
    send_buffer: usize,
    /// Whether the application waits for room.
    sender_waits: bool,
    /// Whether an acknowledgment took the room that the next one needs.
    pub(crate) is_postponed: bool,

    incoming: VecDeque<Vec<u8>>,
    incoming_size: usize,
    receive_buffer: usize,
    /// Whether the application waits for a datagram.
    reader_waits: bool,
    pub(crate) log: StreamLog,
}

impl Datagrams {
    pub(crate) fn new(send_buffer: usize, receive_buffer: usize) -> Self {
        Self {
            outgoing: BTreeMap::new(),
            next_number: 0,
            outgoing_size: 0,
            send_buffer,
            sender_waits: false,
            is_postponed: false,
            incoming: VecDeque::new(),
            incoming_size: 0,
            receive_buffer,
            reader_waits: true,
            log: StreamLog::default(),
        }
    }

    /// Queues a datagram, unless the buffer is full. One that is larger than
    /// the buffer is taken alone.
    pub(crate) fn push(&mut self, data: &[u8], priority: i32) -> Result<(), SendDatagramError> {
        let size = self.outgoing_size.saturating_add(data.len() + OVERHEAD);
        if size > self.send_buffer && !self.outgoing.is_empty() {
            if !core::mem::replace(&mut self.sender_waits, true) {
                self.log.push(StreamChange::DatagramsBlocked(true));
            }
            return Err(SendDatagramError::Blocked);
        }
        self.outgoing_size = size;
        let key = (Reverse(priority), self.next_number);
        self.next_number += 1;
        self.outgoing.insert(key, data.to_vec());
        let len = data.len() as u64;
        self.log
            .push(StreamChange::DatagramMoved(Part::Sending, len));
        Ok(())
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.outgoing.is_empty()
    }

    /// The priority of the next datagram to send, and the size of its frame.
    pub(crate) fn next(&self) -> Option<(i32, usize)> {
        let ((Reverse(priority), _), data) = self.outgoing.first_key_value()?;
        Some((*priority, frame_size(data.len())))
    }

    /// Takes the next datagram to send.
    pub(crate) fn pop(&mut self) -> Option<Vec<u8>> {
        let (_, data) = self.outgoing.pop_first()?;
        self.outgoing_size -= data.len() + OVERHEAD;
        Some(data)
    }

    /// Drops the next datagram, which became too large.
    pub(crate) fn drop_next(&mut self) {
        if let Some(data) = self.pop() {
            self.log_dropped(Part::Sending, &data, "too_large");
        }
    }

    fn log_dropped(&mut self, part: Part, data: &[u8], reason: &'static str) {
        let len = data.len() as u64;
        self.log
            .push(StreamChange::DatagramDropped(part, len, reason));
    }

    /// Drops what waits to be sent.
    pub(crate) fn clear_outgoing(&mut self) {
        while let Some(data) = self.pop() {
            self.log_dropped(Part::Sending, &data, "zero_rtt_rejected");
        }
    }

    /// Whether the waiting application can send again. It stops waiting then.
    pub(crate) fn wake_sender(&mut self) -> bool {
        let has_room = self.outgoing.is_empty() || self.outgoing_size < self.send_buffer;
        let is_over = has_room && core::mem::take(&mut self.sender_waits);
        if is_over {
            self.log.push(StreamChange::DatagramsBlocked(false));
        }
        is_over
    }

    /// Stores a datagram that arrived, dropping the oldest ones if there is no
    /// room. Returns whether the application waited for it.
    pub(crate) fn receive(&mut self, data: &[u8]) -> bool {
        let size = data.len() + OVERHEAD;
        while self.incoming_size + size > self.receive_buffer
            && let Some(dropped) = self.incoming.pop_front()
        {
            self.incoming_size -= dropped.len() + OVERHEAD;
            self.log_dropped(Part::Receiving, &dropped, "buffer_full");
        }
        self.incoming_size += size;
        self.incoming.push_back(data.to_vec());
        core::mem::take(&mut self.reader_waits)
    }

    pub(crate) fn read(&mut self) -> Option<Vec<u8>> {
        let data = self.incoming.pop_front();
        match &data {
            Some(data) => {
                self.incoming_size -= data.len() + OVERHEAD;
                let change = StreamChange::DatagramMoved(Part::Receiving, data.len() as u64);
                self.log.push(change);
            }
            None => self.reader_waits = true,
        }
        data
    }
}

/// The size of the frame of a datagram with `len` bytes, as
/// [`Frame::write`] writes it.
const fn frame_size(len: usize) -> usize {
    varint_len(ty::DATAGRAM_LEN) + varint_len(len as u64) + len
}

/// The largest datagram whose frame has at most `size` bytes, or `None` if not
/// even an empty one fits.
pub(crate) fn largest_payload(size: usize) -> Option<usize> {
    // The length takes 1, 2 or 4 bytes; a longer one is never needed.
    let fits = |(header, max): (usize, usize)| Some(size.checked_sub(header)?.min(max));
    [(2, 0x3f), (3, 0x3fff), (5, 0x3fff_ffff)]
        .into_iter()
        .filter_map(fits)
        .max()
}

/// Writes a datagram that fits.
pub(crate) fn write(data: &[u8], out: &mut Vec<u8>) {
    let frame_size = frame_size(data.len());
    Frame::Datagram { data, frame_size }.write(out);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use alloc::vec;

    use super::*;

    #[test]
    fn the_largest_payload_fills_the_frame() {
        assert_eq!((largest_payload(1), largest_payload(2)), (None, Some(0)));
        for size in (2..200).chain(16_300..16_500) {
            let len = largest_payload(size).unwrap();
            assert!(frame_size(len) <= size && frame_size(len + 1) > size);
            let mut out = Vec::new();
            write(&vec![0; len], &mut out);
            assert_eq!(out.len(), frame_size(len));
        }
    }

    #[test]
    fn the_send_buffer_is_bounded() {
        let mut datagrams = Datagrams::new(100, 0);
        // Larger than the buffer, but alone.
        assert_eq!(datagrams.push(&[0; 200], 0), Ok(()));
        assert_eq!(datagrams.push(&[], 0), Err(SendDatagramError::Blocked));
        assert!(!datagrams.wake_sender());
        datagrams.pop();
        assert!(datagrams.wake_sender() && !datagrams.wake_sender());
        let taken = (0..100).take_while(|_| datagrams.push(&[], 0).is_ok());
        assert_eq!(taken.count(), 3);
        datagrams.pop();
        assert!(datagrams.wake_sender());
        datagrams.clear_outgoing();
        assert_eq!((datagrams.outgoing_size, datagrams.next()), (0, None));
    }

    #[test]
    fn priorities_come_before_age() {
        let mut datagrams = Datagrams::new(1000, 0);
        for (byte, priority) in [(1, 0), (2, 5), (3, -5), (4, 5), (5, 0)] {
            datagrams.push(&[byte], priority).unwrap();
        }
        let order: Vec<_> = core::iter::from_fn(|| datagrams.pop()).flatten().collect();
        assert_eq!(order, [2, 4, 1, 5, 3]);
    }

    #[test]
    fn the_oldest_datagrams_make_room() {
        let mut datagrams = Datagrams::new(0, 100);
        assert!(datagrams.receive(&[0; 10]));
        assert!(!datagrams.receive(&[1; 10]));
        assert!(!datagrams.receive(&[2; 60]));
        assert_eq!(datagrams.incoming, [vec![2; 60]]);
        // Empty ones count too.
        for _ in 0..1000 {
            datagrams.receive(&[]);
        }
        assert_eq!(datagrams.incoming.len(), 3);
        while datagrams.read().is_some() {}
        assert_eq!(datagrams.incoming_size, 0);
        assert!(datagrams.receive(&[3]));
        assert_eq!(datagrams.read(), Some(vec![3]));
        assert!(!datagrams.receive(&[4]));
    }
}
