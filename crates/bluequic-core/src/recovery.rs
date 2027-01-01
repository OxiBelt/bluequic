//! Loss detection (RFC 9002 §6) and what depends on it.
//!
//! [`Recovery`] tracks sent packets of all packet number spaces; what belongs
//! to a network path ([`Rtt`], [`Congestion`], [`Ecn`]) is in [`PathState`],
//! because it starts anew when the path changes.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::time::Duration;

use crate::config::TransportConfig;
use crate::crypto::EncryptionLevel;
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{Ack, EcnCounts, SentFrame, ty};
use crate::range_set::RangeSet;
use crate::time::Instant;

mod congestion;
mod ecn;
mod received;
mod rtt;

use congestion::Packet;
pub(crate) use congestion::{Congestion, Snapshot};
pub(crate) use ecn::Ecn;
pub(crate) use received::{AckPolicy, Arrival, ReceivedPackets};
pub(crate) use rtt::Rtt;

/// How many later packets must be acknowledged before one counts as lost
/// (RFC 9002 §6.1.1), unless the path turns out to reorder more.
pub(crate) const PACKET_THRESHOLD: u64 = 3;
/// How many probe timeouts of only losses are persistent congestion
/// (RFC 9002 §7.6.1).
pub(crate) const PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;
/// Backoff beyond this is longer than any idle timeout.
const MAX_BACKOFF: u32 = 16;

/// A packet number space (RFC 9000 §12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Space {
    Initial,
    Handshake,
    /// 0-RTT and 1-RTT packets.
    Data,
}

impl Space {
    pub(crate) const ALL: [Self; 3] = [Self::Initial, Self::Handshake, Self::Data];
}

impl From<EncryptionLevel> for Space {
    fn from(level: EncryptionLevel) -> Self {
        match level {
            EncryptionLevel::Initial => Self::Initial,
            EncryptionLevel::Handshake => Self::Handshake,
            EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt => Self::Data,
        }
    }
}

/// What recovery knows of the path in use.
///
/// The calls of [`Recovery`] take the path in use at the time. Packets sent on
/// a path that is not in use any more do not leave its count of bytes in
/// flight, so [`Self::restart`] must be called to use it again.
#[derive(Clone, Debug)]
pub(crate) struct PathState {
    /// Tells this path from earlier ones, whose packets do not count for it
    /// (RFC 9000 §9.4).
    pub(crate) generation: u64,
    pub(crate) rtt: Rtt,
    pub(crate) congestion: Congestion,
    pub(crate) ecn: Ecn,
    /// How many packets the network lost, and their size.
    pub(crate) lost_packets: u64,
    pub(crate) lost_bytes: u64,
    /// How many later packets must be acknowledged before one counts as lost.
    pub(crate) packet_threshold: u64,
}

impl PathState {
    pub(crate) fn new(generation: u64, config: &TransportConfig, max_datagram_size: u16) -> Self {
        Self {
            generation,
            rtt: Rtt::new(config.initial_rtt),
            congestion: Congestion::new(config.congestion_control, max_datagram_size),
            ecn: Ecn::new(config.ecn),
            lost_packets: 0,
            lost_bytes: 0,
            packet_threshold: PACKET_THRESHOLD,
        }
    }

    /// Prepares a path that was in use before for being used again, as
    /// `generation`.
    pub(crate) fn restart(&mut self, generation: u64) {
        self.generation = generation;
        self.congestion.restart();
    }
}

/// A sent packet that is not acknowledged.
#[derive(Clone, Debug)]
pub(crate) struct SentPacket {
    pub(crate) time: Instant,
    /// The bytes that count toward the congestion window.
    pub(crate) size: u16,
    pub(crate) ack_eliciting: bool,
    /// Whether the datagram was marked ECT(0).
    pub(crate) marked: bool,
    /// Whether the packet only finds out if its size gets through. Its loss is
    /// no sign of congestion (RFC 9000 §14.4).
    pub(crate) mtu_probe: bool,
    pub(crate) zero_rtt: bool,
    pub(crate) path: u64,
    /// Protected bytes of the packet, which only who saw it knows.
    pub(crate) fingerprint: Fingerprint,
    /// Set by [`Recovery::on_sent`].
    pub(crate) snapshot: Snapshot,
    pub(crate) frames: Vec<SentFrame>,
}

impl SentPacket {
    fn as_acked_or_lost(&self) -> Packet {
        Packet {
            sent: self.time,
            size: self.size.into(),
            snapshot: self.snapshot,
        }
    }

    #[cfg(feature = "receive-timestamps")]
    fn delivered(&self, number: u64) -> crate::receive_timestamps::Delivered {
        crate::receive_timestamps::Delivered {
            number,
            size: self.size,
            sent: self.time,
        }
    }
}

/// The bytes of a protected packet from its packet number on.
pub(crate) type Fingerprint = [u8; 8];

/// A packet that counts as lost, but may only be late.
#[derive(Debug)]
struct LostPacket {
    /// Since when it counts as lost.
    since: Instant,
    /// The answer of the congestion controller, if the loss was a sign of
    /// congestion on the packet's path.
    event: Option<u64>,
    packet: SentPacket,
}

/// The sent packets of one space.
#[derive(Debug, Default)]
struct SentPackets {
    next_number: u64,
    /// A packet number left out, whose acknowledgment proves that the peer
    /// acknowledges what it did not receive (RFC 9000 §21.4). Only the last
    /// one counts.
    skipped: Option<u64>,
    /// Packets in flight.
    packets: BTreeMap<u64, SentPacket>,
    /// Lost packets, kept for a while in case they were only late.
    lost: BTreeMap<u64, LostPacket>,
    /// What the peer acknowledged after the first of `packets`.
    acked: RangeSet,
    largest_acked: Option<u64>,
    /// When a packet sent before an acknowledged one becomes lost.
    loss_time: Option<Instant>,
    last_ack_eliciting: Option<Instant>,
    /// How many packets in `packets` are ack-eliciting.
    ack_eliciting: usize,
    /// How many packets were marked ECT(0).
    marked: u64,
    ecn_counts: EcnCounts,
}

impl SentPackets {
    fn remove(&mut self, number: u64) -> Option<SentPacket> {
        let packet = self.packets.remove(&number)?;
        self.ack_eliciting -= usize::from(packet.ack_eliciting);
        Some(packet)
    }
}

/// What an ACK frame or a timeout led to.
#[derive(Clone, Debug, Default)]
pub(crate) struct Outcome {
    /// The frames of newly acknowledged packets.
    pub(crate) acked: Vec<SentFrame>,
    /// The frames of lost packets.
    pub(crate) lost: Vec<SentFrame>,
    /// Whether the frame acknowledged a packet for the first time.
    pub(crate) is_new: bool,
    /// The packets that arrived, as far as this is news.
    #[cfg(feature = "receive-timestamps")]
    pub(crate) delivered: Vec<crate::receive_timestamps::Delivered>,
    /// The sizes of MTU probes that arrived and that were lost.
    pub(crate) acked_probe: Option<u16>,
    pub(crate) lost_probe: Option<u16>,
    /// The largest packet that arrived, the largest lost one other than a
    /// probe, and whether the network lost everything for long.
    pub(crate) largest_acked: Option<u16>,
    pub(crate) largest_lost: Option<u16>,
    pub(crate) persistent_congestion: bool,
    #[cfg(feature = "qlog")]
    pub(crate) log: Fates,
}

/// Which packets an [`Outcome`] is about.
#[cfg(feature = "qlog")]
#[derive(Clone, Debug, Default)]
pub(crate) struct Fates {
    /// The numbers of the packets that were acknowledged for the first time.
    pub(crate) acked: Vec<u64>,
    /// When the last one of them was sent.
    pub(crate) last_sent: Option<Instant>,
    pub(crate) lost: Vec<LostForLog>,
}

#[cfg(feature = "qlog")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct LostForLog {
    pub(crate) number: u64,
    /// Whether the time since it was sent is reason enough; otherwise it is
    /// lost because of later packets that arrived.
    pub(crate) is_late: bool,
    pub(crate) mtu_probe: bool,
    pub(crate) zero_rtt: bool,
    /// The [`PathState::generation`] of its path.
    pub(crate) path: u64,
}

/// What the timers depend on besides sent packets.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TimerContext {
    /// Whether the handshake is confirmed (RFC 9001 §4.1.2).
    pub(crate) handshake_confirmed: bool,
    /// Whether this endpoint cannot send, for example because of the
    /// anti-amplification limit.
    pub(crate) is_blocked: bool,
    /// The space in which a client sends to unblock the server; `None` once
    /// the server has validated the client's address, and on a server.
    pub(crate) unblock: Option<Space>,
    /// Which spaces have handshake data to send. Packets that nobody can
    /// acknowledge before that arrives may fill the congestion window, so it
    /// needs a timer as if it were in flight.
    pub(crate) stalled: [bool; 3],
    pub(crate) max_ack_delay: Duration,
    /// How much longer the peer may take to report a 1-RTT packet that came
    /// late, because it was asked to put up with reordering.
    pub(crate) reordering_delay: Duration,
    /// How far late packets may raise the packet threshold.
    pub(crate) max_packet_threshold: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Recovery {
    spaces: [SentPackets; 3],
    pto_count: u32,
    /// When a client without packets in flight last had a reason to restart
    /// the timer that unblocks the server.
    idle_since: Option<Instant>,
    /// How many probe packets each space may send despite the congestion
    /// window.
    probes: [u8; 3],
    /// Another path took over what the 1-RTT packets below this number carry.
    shared_below: u64,
}

impl Recovery {
    /// How often the probe timeout expired in a row, and how many packets are
    /// in flight.
    #[cfg(feature = "qlog")]
    pub(crate) fn for_log(&self) -> (u32, u64) {
        let packets: usize = self.spaces.iter().map(|sent| sent.packets.len()).sum();
        (self.pto_count, packets as u64)
    }

    /// The number of the next packet in a space.
    pub(crate) fn next_number(&self, space: Space) -> u64 {
        self.spaces[space as usize].next_number
    }

    /// Leaves out a packet number, to find peers that acknowledge blindly.
    pub(crate) fn skip_number(&mut self, space: Space) {
        let sent = &mut self.spaces[space as usize];
        sent.skipped = Some(sent.next_number);
        sent.next_number += 1;
    }

    pub(crate) fn largest_acked(&self, space: Space) -> Option<u64> {
        self.spaces[space as usize].largest_acked
    }

    /// The size of a 1-RTT packet that was sent on this path and is in flight.
    pub(crate) fn find_size(&self, fingerprint: &Fingerprint, path: &PathState) -> Option<u16> {
        let packets = self.spaces[Space::Data as usize].packets.values();
        let mut packets = packets.filter(|packet| packet.path == path.generation);
        let packet = packets.find(|packet| packet.fingerprint == *fingerprint)?;
        Some(packet.size)
    }

    /// How many probe packets a space owes.
    pub(crate) fn probes(&self, space: Space) -> u8 {
        self.probes[space as usize]
    }

    /// Has a 1-RTT probe packet sent, unless something is in flight whose
    /// acknowledgment shows that the path works.
    pub(crate) fn test_path(&mut self) {
        let space = Space::Data as usize;
        if self.spaces[space].ack_eliciting == 0 {
            self.probes[space] = self.probes[space].max(1);
        }
    }

    /// Notes a packet with the next number of its space.
    ///
    /// Packets with nothing but ACK or CONNECTION_CLOSE frames are not in
    /// flight and `packet` is `None`: nothing follows from their fate, and the
    /// peer might never acknowledge them.
    pub(crate) fn on_sent(
        &mut self,
        space: Space,
        packet: Option<SentPacket>,
        marked: bool,
        path: &mut PathState,
    ) {
        let sent = &mut self.spaces[space as usize];
        let number = sent.next_number;
        sent.next_number += 1;
        if marked {
            sent.marked += 1;
            path.ecn.on_marked_sent();
        }
        let Some(mut packet) = packet else {
            return;
        };
        debug_assert_eq!((packet.path, packet.marked), (path.generation, marked));
        packet.snapshot = (path.congestion).on_sent(packet.time, packet.size.into());
        if packet.ack_eliciting {
            sent.last_ack_eliciting = Some(packet.time);
            sent.ack_eliciting += 1;
            let probes = &mut self.probes[space as usize];
            *probes = probes.saturating_sub(1);
        }
        self.idle_since = Some(packet.time);
        sent.packets.insert(number, packet);
    }

    /// Processes an ACK frame. `delay` is its decoded ACK Delay, already
    /// limited as RFC 9002 §5.3 wants it.
    pub(crate) fn on_ack(
        &mut self,
        space: Space,
        ack: &Ack<'_>,
        delay: Duration,
        now: Instant,
        path: &mut PathState,
        context: &TimerContext,
    ) -> Result<Outcome, TransportError> {
        let sent = &mut self.spaces[space as usize];
        let is_skipped = |number: u64| ack.ranges().any(|range| range.contains(&number));
        if ack.largest >= sent.next_number || sent.skipped.is_some_and(is_skipped) {
            return Err(TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "acknowledged a packet that was not sent",
            )
            .with_frame_type(ty::ACK));
        }
        let raises_largest = sent.largest_acked.is_none_or(|old| old < ack.largest);
        sent.largest_acked = sent.largest_acked.max(Some(ack.largest));

        let mut outcome = Outcome::default();
        let mut newly_marked = 0;
        let mut newest: Option<(u64, Instant, u64)> = None;
        let mut any_ack_eliciting = false;
        let first = sent.packets.first_key_value();
        let first = first.map_or(sent.next_number, |(number, _)| *number);
        for range in ack.ranges() {
            let numbers: Vec<_> = sent.packets.range(range.clone()).map(|(n, _)| *n).collect();
            for number in numbers {
                let Some(packet) = sent.remove(number) else {
                    continue;
                };
                outcome.is_new = true;
                #[cfg(feature = "receive-timestamps")]
                outcome.delivered.push(packet.delivered(number));
                #[cfg(feature = "qlog")]
                {
                    outcome.log.acked.push(number);
                    outcome.log.last_sent = outcome.log.last_sent.max(Some(packet.time));
                }
                any_ack_eliciting |= packet.ack_eliciting;
                if newest.is_none_or(|(newest, ..)| newest < number) {
                    newest = Some((number, packet.time, packet.path));
                }
                if packet.path == path.generation {
                    newly_marked += u64::from(packet.marked);
                    path.congestion.on_acked(now, packet.as_acked_or_lost());
                    outcome.largest_acked = outcome.largest_acked.max(Some(packet.size));
                }
                if packet.mtu_probe && packet.path == path.generation {
                    outcome.acked_probe = outcome.acked_probe.max(Some(packet.size));
                }
                outcome.acked.extend(packet.frames);
            }
            // Packets that were declared lost, but only came late.
            let late: Vec<_> = sent.lost.range(range.clone()).map(|(n, _)| *n).collect();
            for number in late {
                let Some(LostPacket { packet, event, .. }) = sent.lost.remove(&number) else {
                    continue;
                };
                #[cfg(feature = "qlog")]
                outcome.log.acked.push(number);
                #[cfg(feature = "receive-timestamps")]
                outcome.delivered.push(packet.delivered(number));
                if packet.path == path.generation {
                    // The path reorders this much. A number that was left out
                    // did not overtake anything.
                    let skipped = (sent.skipped).is_some_and(|s| number < s && s < ack.largest);
                    let late_by = ack.largest.saturating_sub(number) - u64::from(skipped);
                    let threshold = (late_by + 1).min(context.max_packet_threshold);
                    path.packet_threshold = path.packet_threshold.max(threshold);
                }
                if let Some(event) = event
                    && packet.path == path.generation
                {
                    path.congestion.on_late(now, packet.size.into(), event);
                }
                outcome.acked.extend(packet.frames);
            }
            sent.acked
                .insert(first.max(*range.start())..range.end() + 1);
        }

        let Some((number, time, generation)) = newest else {
            return Ok(outcome);
        };
        let has_sample =
            number == ack.largest && any_ack_eliciting && generation == path.generation;
        if has_sample {
            let latest = now.saturating_duration_since(time);
            path.rtt.update(now, latest, delay);
        }
        if raises_largest {
            let (last, marked) = (&mut sent.ecn_counts, sent.marked);
            let marks = path.ecn.on_ack(ack.ecn, last, newly_marked, marked);
            if marks > 0 && generation == path.generation {
                path.congestion.on_marks(now, time, marks, &path.rtt);
            }
        }
        self.detect_lost(space, now, path, context, &mut outcome);
        // The window grows only after it is known whether there is congestion.
        path.congestion.finish_ack(now, &path.rtt, has_sample);
        if context.unblock.is_none() {
            self.pto_count = 0;
        }
        self.idle_since = Some(now);
        Ok(outcome)
    }

    /// Declares packets lost by number or time (RFC 9002 §6.1).
    fn detect_lost(
        &mut self,
        space: Space,
        now: Instant,
        path: &mut PathState,
        context: &TimerContext,
        outcome: &mut Outcome,
    ) {
        let sent = &mut self.spaces[space as usize];
        sent.loss_time = None;
        let Some(largest) = sent.largest_acked else {
            return;
        };
        let mut delay = path.rtt.loss_delay();
        if space == Space::Data {
            delay = delay.saturating_add(context.reordering_delay);
        }
        let mut numbers = Vec::new();
        for (number, packet) in sent.packets.range(..=largest) {
            // A number that was left out says nothing about reordering.
            let skipped = sent.skipped.is_some_and(|s| *number < s && s < largest);
            let threshold = path.packet_threshold + u64::from(skipped);
            if largest >= number + threshold || packet.time + delay <= now {
                numbers.push(*number);
            } else {
                // The first one was sent before all others.
                sent.loss_time = Some(packet.time + delay);
                break;
            }
        }

        // A run of losses without an acknowledgment in between (RFC 9002
        // §7.6.2): its first packet and the last number so far.
        let mut run: Option<(Instant, u64)> = None;
        let duration = path
            .rtt
            .pto_base()
            .saturating_add(context.max_ack_delay)
            .saturating_mul(PERSISTENT_CONGESTION_THRESHOLD);
        let (mut signs, mut packets) = (Vec::new(), Vec::new());
        for number in numbers {
            let Some(packet) = sent.remove(number) else {
                continue;
            };
            if packet.path == path.generation {
                path.congestion.remove(packet.size.into());
                if packet.mtu_probe {
                    outcome.lost_probe = Some(packet.size);
                } else {
                    path.lost_packets += 1;
                    path.lost_bytes += u64::from(packet.size);
                    signs.push(number);
                    packets.push(packet.as_acked_or_lost());
                    outcome.largest_lost = outcome.largest_lost.max(Some(packet.size));
                    if packet.marked {
                        path.ecn.on_marked_lost();
                    }
                }
                // The loss of an MTU probe says nothing about congestion.
                let is_sign = packet.ack_eliciting && !packet.mtu_probe;
                let had_sample = path.rtt.first_sample().is_some_and(|at| at < packet.time);
                if is_sign && had_sample {
                    let (start, _) = run
                        .filter(|(_, last)| {
                            let between = last + 1..number;
                            sent.acked.overlapping(between).next().is_none()
                        })
                        .unwrap_or((packet.time, number));
                    run = Some((start, number));
                    outcome.persistent_congestion |= packet.time - start > duration;
                }
            }
            #[cfg(feature = "qlog")]
            outcome.log.lost.push(LostForLog {
                number,
                is_late: packet.time + delay <= now,
                mtu_probe: packet.mtu_probe,
                zero_rtt: packet.zero_rtt,
                path: packet.path,
            });
            outcome.lost.extend(packet.frames.iter().cloned());
            let lost = LostPacket {
                since: now,
                event: None,
                packet,
            };
            sent.lost.insert(number, lost);
        }
        if !signs.is_empty() {
            let event = path.congestion.on_lost(now, &packets, &path.rtt);
            for number in signs {
                if let Some(lost) = sent.lost.get_mut(&number) {
                    lost.event = Some(event);
                }
            }
        }
        if outcome.persistent_congestion {
            path.congestion.on_persistent_congestion(now);
            path.rtt.reset_min();
        }

        // A probe timeout is long enough to wait for a late acknowledgment.
        let keep = path.rtt.pto_base();
        sent.lost.retain(|_, lost| lost.since + keep > now);
        let first = sent.packets.first_key_value();
        let first = first.map_or(sent.next_number, |(number, _)| *number);
        sent.acked.remove(0..first);
    }

    /// The probe timeout with backoff (RFC 9002 §6.2.1).
    fn pto(&self, space: Space, path: &PathState, context: &TimerContext) -> Duration {
        let mut pto = path.rtt.pto_base();
        if space == Space::Data {
            pto = pto.saturating_add(context.max_ack_delay);
        }
        pto.saturating_mul(1 << self.pto_count.min(MAX_BACKOFF))
    }

    fn loss_time(&self) -> Option<(Instant, Space)> {
        let times = Space::ALL.into_iter();
        times
            .filter_map(|space| Some((self.spaces[space as usize].loss_time?, space)))
            .min()
    }

    fn pto_time(&self, path: &PathState, context: &TimerContext) -> Option<(Instant, Space)> {
        if context.is_blocked {
            return None;
        }
        let spaces = Space::ALL.into_iter();
        let times = spaces.filter_map(|space| {
            let sent = &self.spaces[space as usize];
            let since = if sent.ack_eliciting > 0 {
                sent.last_ack_eliciting
            } else {
                self.idle_since.filter(|_| context.stalled[space as usize])
            };
            let is_armed = space != Space::Data || context.handshake_confirmed;
            let since = since.filter(|_| is_armed)?;
            Some((since + self.pto(space, path, context), space))
        });
        let time = times.min();
        // A server that waits for the client to validate its address cannot
        // send, so the client goes first (RFC 9002 §6.2.2.1).
        let unblock = || {
            let space = context.unblock?;
            Some((self.idle_since? + self.pto(space, path, context), space))
        };
        time.or_else(unblock)
    }

    /// When [`Self::on_timeout`] is due.
    pub(crate) fn poll_timeout(&self, path: &PathState, context: &TimerContext) -> Option<Instant> {
        self.loss_time()
            .or_else(|| self.pto_time(path, context))
            .map(|(time, _)| time)
    }

    /// What the timer waits for: whether packets become lost, not a probe, and
    /// the space.
    #[cfg(feature = "qlog")]
    pub(crate) fn timer_for_log(
        &self,
        path: &PathState,
        context: &TimerContext,
    ) -> Option<(Instant, Space, bool)> {
        let loss = self.loss_time().map(|(time, space)| (time, space, true));
        loss.or_else(|| {
            let (time, space) = self.pto_time(path, context)?;
            Some((time, space, false))
        })
    }

    /// Acts on the timer: packets are lost, or probes are due. Returns an
    /// outcome for each space that it concerns.
    ///
    /// On a probe timeout, the outcomes' lost frames are those of the oldest
    /// packets in flight. The packets are not lost, but sending their content
    /// again is the best probe if there is nothing new to send. They may come
    /// again, and may still be acknowledged.
    pub(crate) fn on_timeout(
        &mut self,
        now: Instant,
        path: &mut PathState,
        context: &TimerContext,
    ) -> Vec<(Space, Outcome)> {
        if let Some((time, space)) = self.loss_time() {
            let mut outcome = Outcome::default();
            if time <= now {
                self.detect_lost(space, now, path, context, &mut outcome);
            }
            return alloc::vec![(space, outcome)];
        }
        let Some((_, space)) = self
            .pto_time(path, context)
            .filter(|(time, _)| *time <= now)
        else {
            return Vec::new();
        };
        self.pto_count = self.pto_count.saturating_add(1);
        path.ecn.on_probe_timeout();
        // The next timeout counts from here, even if no probe can be sent.
        self.idle_since = Some(now);
        for sent in &mut self.spaces {
            sent.last_ack_eliciting = sent.last_ack_eliciting.map(|_| now);
        }
        self.probes[space as usize] = 2;
        // The peer may have keys for only some of the levels, and those for
        // 1-RTT packets have no timer before the handshake is confirmed
        // (RFC 9002 §6.2.4).
        for other in Space::ALL {
            let probes = &mut self.probes[other as usize];
            if self.spaces[other as usize].ack_eliciting > 0 || context.stalled[other as usize] {
                *probes = (*probes).max(1);
            }
        }
        let outcomes = Space::ALL.into_iter().map(|space| {
            let count = usize::from(self.probes[space as usize]);
            let packets = self.spaces[space as usize].packets.values();
            let oldest = packets.filter(|packet| packet.ack_eliciting && !packet.mtu_probe);
            let frames = oldest.take(count).flat_map(|packet| &packet.frames);
            // Another token would be a new one, not a copy. The probe brings an
            // acknowledgment, which tells whether the first one is lost.
            let frames = frames.filter(|frame| !matches!(frame, SentFrame::NewToken));
            let outcome = Outcome {
                lost: frames.cloned().collect(),
                ..Outcome::default()
            };
            (space, outcome)
        });
        outcomes.collect()
    }

    /// Notes that there is new handshake data: the timer for sending it does
    /// not count from before.
    pub(crate) fn on_handshake_data(&mut self, now: Instant) {
        self.idle_since = Some(now);
    }

    /// Forgets the packets of a space whose keys are gone (RFC 9002 §6.4).
    pub(crate) fn discard(&mut self, space: Space, now: Instant, path: &mut PathState) {
        let sent = &mut self.spaces[space as usize];
        for packet in sent.packets.values() {
            if packet.path == path.generation {
                path.congestion.remove(packet.size.into());
            }
        }
        *sent = SentPackets {
            next_number: sent.next_number,
            ..SentPackets::default()
        };
        self.probes[space as usize] = 0;
        self.pto_count = 0;
        self.idle_since = Some(now);
    }

    /// Forgets 0-RTT packets, which the server refused or answered with a
    /// Retry. Returns what they carried.
    pub(crate) fn discard_zero_rtt(&mut self, path: &mut PathState) -> Vec<SentFrame> {
        let mut frames = Vec::new();
        let sent = &mut self.spaces[Space::Data as usize];
        let packets = sent.packets.iter();
        let numbers: Vec<_> = packets
            .filter(|(_, p)| p.zero_rtt)
            .map(|(n, _)| *n)
            .collect();
        for number in numbers {
            let Some(packet) = sent.remove(number) else {
                continue;
            };
            if packet.path == path.generation {
                path.congestion.remove(packet.size.into());
            }
            frames.extend(packet.frames);
        }
        sent.lost.clear();
        frames
    }

    /// How many probe timeouts passed since the last acknowledgment.
    pub(crate) fn pto_count(&self) -> u32 {
        self.pto_count
    }

    /// Whether [`Self::share`] would return anything.
    pub(crate) fn can_share(&self) -> bool {
        self.frames_from(self.shared_below).next().is_some()
    }

    /// What the packets in flight carry, to send it on another path (RFC 10069
    /// §5.7), except for those that an earlier call returned. The packets are
    /// not lost yet, so that late acknowledgments still count.
    pub(crate) fn share(&mut self) -> Vec<SentFrame> {
        let frames = self.frames_from(self.shared_below).cloned().collect();
        self.shared_below = self.next_number(Space::Data);
        frames
    }

    /// What the 1-RTT packets in flight carry, from this number on.
    pub(crate) fn frames_from(&self, number: u64) -> impl Iterator<Item = &SentFrame> {
        let packets = self.spaces[Space::Data as usize].packets.range(number..);
        packets.flat_map(|(_, packet)| &packet.frames)
    }

    /// Declares all 1-RTT packets lost, because nothing is sent on the path any
    /// more, and returns what they carried.
    pub(crate) fn give_up(&mut self, now: Instant) -> Vec<SentFrame> {
        let sent = &mut self.spaces[Space::Data as usize];
        let mut frames = Vec::new();
        for (number, packet) in core::mem::take(&mut sent.packets) {
            frames.extend(packet.frames.iter().cloned());
            let lost = LostPacket {
                since: now,
                event: None,
                packet,
            };
            sent.lost.insert(number, lost);
        }
        sent.ack_eliciting = 0;
        sent.loss_time = None;
        frames
    }

    /// Lets the timers start anew for a new path (RFC 9000 §9.4).
    pub(crate) fn reset_backoff(&mut self) {
        self.pto_count = 0;
    }
}

#[cfg(test)]
mod tests;
