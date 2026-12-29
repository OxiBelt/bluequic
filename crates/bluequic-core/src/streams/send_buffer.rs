//! The bytes of a stream from when they are written until they are
//! acknowledged.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ops::Range;

use crate::range_set::RangeSet;

/// Outgoing bytes of a stream or of CRYPTO data at one level.
#[derive(Debug, Default)]
pub(crate) struct SendBuffer {
    /// The bytes from `base` on.
    data: VecDeque<u8>,
    /// Every byte below this offset is acknowledged and gone.
    base: u64,
    /// What is acknowledged above `base`.
    acked: RangeSet,
    /// What was lost and must be sent again.
    lost: RangeSet,
    /// The first byte that was never sent.
    unsent: u64,
}

impl SendBuffer {
    pub(crate) fn write(&mut self, data: &[u8]) {
        self.data.extend(data);
    }

    /// Drops all bytes from the offset `end` on, as if they had never been
    /// written. Returns how many were held.
    pub(crate) fn truncate(&mut self, end: u64) -> usize {
        let end = end.clamp(self.base, self.end());
        let len = self.len();
        self.data.truncate((end - self.base) as usize);
        self.lost.remove(end..u64::MAX);
        self.acked.remove(end..u64::MAX);
        self.unsent = self.unsent.min(end);
        len - self.len()
    }

    /// The part of a sent range that is still held.
    fn held(&self, range: Range<u64>) -> Range<u64> {
        let start = range.start.max(self.base);
        start..range.end.min(self.end()).max(start)
    }

    /// The offset after the last byte written.
    pub(crate) fn end(&self) -> u64 {
        self.base + self.data.len() as u64
    }

    /// How many bytes are held.
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether every byte written is acknowledged.
    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Whether there is anything to send, new or again.
    pub(crate) fn has_pending(&self) -> bool {
        !self.lost.is_empty() || self.unsent < self.end()
    }

    /// The offset at which the next range of [`Self::take_pending`] starts.
    pub(crate) fn pending_offset(&self) -> u64 {
        self.lost.first().map_or(self.unsent, |range| range.start)
    }

    /// Takes the next range to send, of at most `max` bytes; lost data comes
    /// first. The range is empty if nothing is pending.
    pub(crate) fn take_pending(&mut self, max: usize) -> Range<u64> {
        let max = max as u64;
        if let Some(range) = self.lost.first() {
            let range = range.start..range.end.min(range.start.saturating_add(max));
            self.lost.remove(range.clone());
            return range;
        }
        let range = self.unsent..self.end().min(self.unsent.saturating_add(max));
        self.unsent = range.end;
        range
    }

    /// Appends the bytes of `range`, which must have come from
    /// [`Self::take_pending`] and not be acknowledged yet.
    pub(crate) fn copy(&self, range: &Range<u64>, out: &mut Vec<u8>) {
        debug_assert!(self.base <= range.start && range.end <= self.end());
        let start = range.start.saturating_sub(self.base) as usize;
        let len = (range.end - range.start) as usize;
        let (front, back) = self.data.as_slices();
        let in_front = front.get(start..).unwrap_or_default();
        let in_front = &in_front[..len.min(in_front.len())];
        out.extend_from_slice(in_front);
        let back = back.get(start.saturating_sub(front.len())..);
        let rest = len - in_front.len();
        out.extend_from_slice(back.and_then(|back| back.get(..rest)).unwrap_or_default());
    }

    /// Marks a range as acknowledged, and returns how many bytes this freed.
    pub(crate) fn on_ack(&mut self, range: Range<u64>) -> usize {
        let range = self.held(range);
        self.lost.remove(range.clone());
        self.acked.insert(range);
        match self.acked.first() {
            Some(first) if first.start == self.base => {
                self.acked.pop_first();
                let freed = (first.end - self.base) as usize;
                self.base = first.end;
                self.data.drain(..freed.min(self.data.len()));
                freed
            }
            _ => 0,
        }
    }

    /// Marks a range for sending again, except for what another packet
    /// delivered.
    pub(crate) fn on_loss(&mut self, range: Range<u64>) {
        let range = self.held(range);
        self.lost.insert(range.clone());
        for acked in self.acked.overlapping(range) {
            self.lost.remove(acked);
        }
    }

    /// Marks everything sent but not acknowledged for sending again.
    pub(crate) fn resend_all(&mut self) {
        self.on_loss(self.base..self.unsent);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(buffer: &SendBuffer, range: &Range<u64>) -> Vec<u8> {
        let mut out = Vec::new();
        buffer.copy(range, &mut out);
        out
    }

    #[test]
    fn lost_data_is_sent_first_and_only_where_not_acknowledged() {
        let mut buffer = SendBuffer::default();
        buffer.write(b"abcdefghij");
        assert_eq!(buffer.take_pending(4), 0..4);
        assert_eq!(buffer.take_pending(4), 4..8);
        assert_eq!(buffer.on_ack(2..5), 0);
        buffer.on_loss(0..4);
        assert_eq!(buffer.pending_offset(), 0);
        assert_eq!(buffer.take_pending(100), 0..2);
        assert_eq!(bytes(&buffer, &(0..2)), b"ab");
        assert_eq!(buffer.take_pending(100), 8..10);
        assert!(!buffer.has_pending());

        assert_eq!(buffer.on_ack(0..2), 5);
        assert_eq!(bytes(&buffer, &(5..8)), b"fgh");
        // A late acknowledgment of what is gone frees nothing.
        assert_eq!(buffer.on_ack(0..4), 0);
        buffer.on_loss(4..8);
        assert_eq!(buffer.take_pending(100), 5..8);
        assert_eq!(buffer.on_ack(5..10), 5);
        assert!(buffer.is_empty());
        assert_eq!(buffer.end(), 10);
    }

    #[test]
    fn a_shorter_buffer_forgets_the_rest() {
        let mut buffer = SendBuffer::default();
        buffer.write(b"abcdefghij");
        assert_eq!(buffer.take_pending(8), 0..8);
        buffer.on_loss(0..6);
        assert_eq!(buffer.on_ack(3..8), 0);
        assert_eq!(buffer.truncate(100), 0);
        assert_eq!(buffer.truncate(5), 5);
        assert_eq!(buffer.end(), 5);
        // The fate of what is gone does not matter.
        buffer.on_loss(6..8);
        assert_eq!(buffer.on_ack(6..8), 0);
        assert_eq!(buffer.take_pending(100), 0..3);
        assert!(!buffer.has_pending());
        assert_eq!(buffer.on_ack(0..8), 5);
        assert!(buffer.is_empty() && !buffer.has_pending());
        // What was acknowledged cannot come back.
        assert_eq!((buffer.truncate(2), buffer.end()), (0, 5));
    }

    #[test]
    fn copies_across_the_seam_of_the_ring() {
        let mut buffer = SendBuffer::default();
        let mut next = 0u8;
        for _ in 0..50 {
            let data: Vec<u8> = (0..13).map(|i| next.wrapping_add(i)).collect();
            next = next.wrapping_add(13);
            buffer.write(&data);
            let range = buffer.take_pending(usize::MAX);
            let expected: Vec<u8> = range.clone().map(|i| i as u8).collect();
            assert_eq!(bytes(&buffer, &range), expected);
            buffer.on_ack(range.start.saturating_sub(5)..range.end - 5);
        }
    }

    #[test]
    fn resending_everything_leaves_out_what_was_never_sent() {
        let mut buffer = SendBuffer::default();
        buffer.write(b"abcdef");
        buffer.take_pending(4);
        buffer.resend_all();
        assert_eq!(buffer.take_pending(100), 0..4);
        assert_eq!(buffer.take_pending(100), 4..6);
    }
}
