//! The Receive Timestamps extension (draft-ietf-quic-receive-ts-04).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::ops::Range;
use core::time::Duration;

use crate::connection::PathId;
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{MAX_TIMESTAMP, Timestamps};
use crate::time::Instant;
use crate::transport_parameters::{MAX_RECEIVE_TIMESTAMPS_EXPONENT, TransportParameters};

/// What to ask of a peer that can tell when it received packets, see
/// [`TransportConfig::receive_timestamps`](crate::TransportConfig::receive_timestamps).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveTimestampsConfig {
    /// How many timestamps an acknowledgment may have at most. Zero turns the
    /// extension off. The default is 64.
    pub max_per_ack: u32,
    /// The precision of the timestamps: two to the power of this, in
    /// microseconds. A lower precision makes acknowledgments shorter. The
    /// default is 0, and values above 20 count as 20.
    pub exponent: u8,
}

impl Default for ReceiveTimestampsConfig {
    fn default() -> Self {
        Self {
            max_per_ack: 64,
            exponent: 0,
        }
    }
}

impl ReceiveTimestampsConfig {
    /// The exponent that the peer is told.
    pub(crate) const fn exponent(&self) -> u8 {
        if self.exponent > MAX_RECEIVE_TIMESTAMPS_EXPONENT {
            return MAX_RECEIVE_TIMESTAMPS_EXPONENT;
        }
        self.exponent
    }
}

/// When a packet of this endpoint left, and when it arrived according to the
/// peer.
///
/// The peer can claim anything, but the connection leaves out what cannot be
/// true given when packets were sent and acknowledged (§7.3 of the draft).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveTimestamp {
    /// The path that it went on. Each numbers its packets itself.
    pub path: PathId,
    /// The number of the 0-RTT or 1-RTT packet.
    pub packet_number: u64,
    /// The size of the packet in bytes.
    pub size: u16,
    /// When this endpoint sent it.
    pub sent: Instant,
    /// When the peer received it, as the time since a moment that the peer
    /// chose and does not tell. Only the differences between the timestamps
    /// of a connection mean something.
    pub received: Duration,
}

/// How many timestamps wait for an ACK frame. There are more only if frames
/// have no room for them for long.
const MAX_PENDING: usize = 256;
/// How many timestamps wait for the application, and how many acknowledged
/// packets of each path for their timestamps.
pub(crate) const MAX_STORED: usize = 1024;
/// How much two clocks and their readers may disagree about a moment.
const GRANULARITY: Duration = Duration::from_millis(1);
/// By which part of the time between two packets the clocks may drift apart.
/// Real ones differ by less than a tenth of this.
const DRIFT_DIVISOR: u32 = 1000;
/// For how long timestamps are compared with the same one. A peer whose clock
/// is too fast stands out more with time, but so does the drift.
const ANCHOR_TIME: Duration = Duration::from_secs(10);

/// What this endpoint tells its peer: when packets arrived.
#[derive(Debug)]
pub(crate) struct Reporter {
    /// The basis (§6.1). Timestamps are above zero by one unit at least.
    basis: Instant,
    exponent: u8,
    max_per_ack: usize,
    /// Those that no frame had yet, as pairs of time and packet number, so that
    /// they have the order of the frame from the end on. Packets with the same
    /// time are in the order of their numbers, which makes frames short.
    pending: BTreeSet<(u64, u64)>,
}

impl Reporter {
    /// What the `peer` asks for, if it does.
    pub(crate) fn new(peer: &TransportParameters, basis: Instant) -> Option<Self> {
        let max = peer.max_receive_timestamps_per_ack;
        (max > 0).then(|| Self {
            basis,
            exponent: peer.receive_timestamps_exponent,
            max_per_ack: usize::try_from(max).unwrap_or(usize::MAX),
            pending: BTreeSet::new(),
        })
    }

    /// Notes when a packet arrived, unless that cannot be told.
    pub(crate) fn on_received(&mut self, number: u64, at: Instant) {
        if at < self.basis {
            return;
        }
        // All are later than the basis by one unit more than they should.
        let time = ((at - self.basis).as_micros() >> self.exponent) + 1;
        if time > u128::from(MAX_TIMESTAMP >> self.exponent) {
            return;
        }
        self.pending.insert((time as u64, number));
        if self.pending.len() > MAX_PENDING.min(self.max_per_ack) {
            self.pending.pop_first();
        }
    }

    /// Leaves out packets that no ACK frame can acknowledge any more.
    pub(crate) fn forget(&mut self, numbers: &Range<u64>) {
        self.pending.retain(|(_, number)| !numbers.contains(number));
    }

    /// The packet numbers and timestamps for an ACK frame, in its order.
    pub(crate) fn pending(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.pending
            .iter()
            .rev()
            .map(|(time, number)| (*number, *time))
    }

    /// The first `count` of [`Self::pending`] are in a frame.
    pub(crate) fn on_written(&mut self, count: usize) {
        for _ in 0..count {
            self.pending.pop_last();
        }
    }
}

/// An acknowledged packet of this endpoint.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Delivered {
    pub(crate) number: u64,
    pub(crate) size: u16,
    pub(crate) sent: Instant,
}

/// A timestamp that others are compared with.
#[derive(Clone, Copy, Debug)]
struct Anchor {
    received: Duration,
    sent: Instant,
    acked: Instant,
}

/// What this endpoint learns from its peer.
#[derive(Debug, Default)]
pub(crate) struct TimestampReader {
    /// The packets of each path without a timestamp so far, by number, with
    /// the time of their first acknowledgment.
    delivered: BTreeMap<PathId, BTreeMap<u64, (Delivered, Instant)>>,
    anchor: Option<Anchor>,
    /// What the application did not ask for yet.
    ready: VecDeque<ReceiveTimestamp>,
}

impl TimestampReader {
    pub(crate) fn poll(&mut self) -> Option<ReceiveTimestamp> {
        self.ready.pop_front()
    }

    /// Notes packets that were acknowledged for the first time.
    pub(crate) fn on_delivered(&mut self, now: Instant, path: PathId, packets: &[Delivered]) {
        if packets.is_empty() {
            return;
        }
        let delivered = self.delivered.entry(path).or_default();
        for packet in packets {
            delivered.insert(packet.number, (*packet, now));
            if delivered.len() > MAX_STORED {
                delivered.pop_first();
            }
        }
    }

    /// Forgets a path for which there are no more frames.
    pub(crate) fn forget_path(&mut self, path: PathId) {
        self.delivered.remove(&path);
    }

    #[cfg(all(test, feature = "testing"))]
    pub(crate) fn knows_path(&self, path: PathId) -> bool {
        self.delivered.contains_key(&path)
    }

    /// Processes the timestamps of a frame for a path. The packets that it acknowledges
    /// must be known by then.
    pub(crate) fn on_frame(
        &mut self,
        path: PathId,
        timestamps: &Timestamps<'_>,
        config: &ReceiveTimestampsConfig,
    ) -> Result<(), TransportError> {
        let fail = |code, reason| Err(TransportError::new(code, reason));
        if timestamps.count() > config.max_per_ack.into() {
            return fail(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "more receive timestamps than asked for",
            );
        }
        let exponent = config.exponent();
        if (timestamps.deltas()).any(|(_, delta)| delta > MAX_TIMESTAMP >> exponent) {
            return fail(
                TransportErrorCode::FRAME_ENCODING_ERROR,
                "receive timestamp out of range",
            );
        }
        let mut time = None;
        // All must be later than the basis. What is not means nothing.
        let received = timestamps.deltas().map_while(|(number, delta)| {
            let next = time.map_or(Some(delta), |time: u64| time.checked_sub(delta));
            time = next.filter(|time| *time > 0);
            Some((number, Duration::from_micros(time? << exponent)))
        });
        let received: Vec<_> = received.collect();
        for (number, received) in received.into_iter().rev() {
            // Without an entry, the packet had a timestamp before, or it is
            // older than what is stored.
            let delivered = self.delivered.get_mut(&path);
            let delivered = delivered.and_then(|packets| packets.remove(&number));
            let Some((packet, acked)) = delivered else {
                continue;
            };
            if !self.is_plausible(received, packet.sent, acked, exponent) {
                continue;
            }
            if self.ready.len() == MAX_STORED {
                self.ready.pop_front();
            }
            self.ready.push_back(ReceiveTimestamp {
                path,
                packet_number: number,
                size: packet.size,
                sent: packet.sent,
                received,
            });
        }
        Ok(())
    }

    /// Whether a packet can have arrived at that time (§7.3): after it was
    /// sent and before it was acknowledged, compared with another one.
    fn is_plausible(
        &mut self,
        received: Duration,
        sent: Instant,
        acked: Instant,
        exponent: u8,
    ) -> bool {
        let new = Anchor {
            received,
            sent,
            acked,
        };
        let Some(anchor) = self.anchor else {
            self.anchor = Some(new);
            return true;
        };
        let (a, b) = if anchor.received <= received {
            (anchor, new)
        } else {
            (new, anchor)
        };
        let between = b.received - a.received;
        let longest = b.acked.saturating_duration_since(a.sent);
        let shortest = b.sent.saturating_duration_since(a.acked);
        let tolerance = GRANULARITY + Duration::from_micros(1 << exponent);
        let slack = tolerance.saturating_add(longest / DRIFT_DIVISOR);
        let is_plausible =
            between <= longest.saturating_add(slack) && between.saturating_add(slack) >= shortest;
        // If the peer's clock jumped, for example because the peer slept, what
        // follows fits to this one.
        if !is_plausible || new.sent > anchor.sent + ANCHOR_TIME {
            self.anchor = Some(new);
        }
        is_plausible
    }
}

#[cfg(test)]
mod tests;
