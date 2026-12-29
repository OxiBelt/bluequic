//! Samples of the rate at which data arrives (draft-ietf-ccwg-bbr-07 §4.1).

use core::time::Duration;

use super::super::Packet;
use super::super::pacer::rate_of;
use crate::time::Instant;

/// What the sampler knew when a packet left.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Snapshot {
    delivered: u64,
    delivered_time: Instant,
    first_send_time: Instant,
    lost: u64,
    /// The bytes in flight, with this packet.
    pub(super) in_flight: u64,
    pub(super) app_limited: bool,
}

/// What an ACK frame says about the rate.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Sample {
    /// In bytes per second, or zero if the frame shows none.
    pub(super) rate: u64,
    /// The bytes that arrived from when the newest packet left until it was
    /// acknowledged, and those lost in that time.
    pub(super) delivered: u64,
    pub(super) lost: u64,
    /// The bytes that had arrived before it left, and those in flight then.
    pub(super) prior_delivered: u64,
    pub(super) in_flight: u64,
    pub(super) newly_acked: u64,
    /// Whether the application had too little data, so that the network may be
    /// faster.
    pub(super) app_limited: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Sampler {
    /// The bytes that arrived, and that were lost or marked.
    pub(super) delivered: u64,
    pub(super) lost: u64,
    delivered_time: Instant,
    /// When the newest acknowledged packet left.
    first_send_time: Instant,
    /// Samples count as limited by the application until more than this has
    /// arrived; zero for none.
    app_limited: u64,
    /// The newest packet and all bytes of the ACK frame in process.
    newest: Option<Packet>,
    newly_acked: u64,
}

impl Sampler {
    pub(super) const fn is_app_limited(&self) -> bool {
        self.app_limited != 0
    }

    /// Notes that there was too little data to send, with this much in flight.
    pub(super) fn set_app_limited(&mut self, in_flight: u64) {
        self.app_limited = (self.delivered + in_flight).max(1);
    }

    /// `in_flight` includes the packet that leaves.
    pub(super) fn on_sent(&mut self, now: Instant, size: u64, in_flight: u64) -> Snapshot {
        if in_flight <= size {
            self.first_send_time = now;
            self.delivered_time = now;
        }
        Snapshot {
            delivered: self.delivered,
            delivered_time: self.delivered_time,
            first_send_time: self.first_send_time,
            lost: self.lost,
            in_flight,
            app_limited: self.is_app_limited(),
        }
    }

    /// Counts a packet of the ACK frame in process.
    pub(super) fn on_acked(&mut self, now: Instant, packet: &Packet) {
        self.delivered += packet.size;
        self.newly_acked += packet.size;
        self.delivered_time = now;
        let key = |packet: &Packet| (packet.sent, packet.snapshot.in_flight);
        if self.newest.is_none_or(|newest| key(&newest) < key(packet)) {
            self.newest = Some(*packet);
        }
    }

    /// Counts a packet that counted as lost, but arrived.
    pub(super) fn on_late(&mut self, now: Instant, size: u64) {
        self.delivered += size;
        self.delivered_time = now;
    }

    /// The bytes lost since a packet left, and those in flight then.
    pub(super) fn since(&self, packet: &Packet) -> Sample {
        let snapshot = &packet.snapshot;
        Sample {
            rate: 0,
            delivered: self.delivered - snapshot.delivered,
            lost: self.lost - snapshot.lost,
            prior_delivered: snapshot.delivered,
            in_flight: snapshot.in_flight,
            newly_acked: self.newly_acked,
            app_limited: snapshot.app_limited,
        }
    }

    /// The newest packet that the ACK frame in process acknowledges.
    pub(super) const fn newest(&self) -> Option<&Packet> {
        self.newest.as_ref()
    }

    /// Completes the sample of an ACK frame. Returns also when its newest
    /// packet left, or `None` if there is none.
    pub(super) fn finish(&mut self, min_rtt: Option<Duration>) -> Option<(Sample, Instant)> {
        if self.delivered > self.app_limited {
            self.app_limited = 0;
        }
        let newest = self.newest.take()?;
        let mut sample = self.since(&newest);
        self.newly_acked = 0;
        self.first_send_time = newest.sent;
        let snapshot = &newest.snapshot;
        let interval = (newest.sent)
            .saturating_duration_since(snapshot.first_send_time)
            .max((self.delivered_time).saturating_duration_since(snapshot.delivered_time));
        // Shorter than a round trip, it says nothing.
        if !interval.is_zero() && min_rtt.is_none_or(|min| interval >= min) {
            sample.rate = rate_of(sample.delivered, interval);
        }
        Some((sample, newest.sent))
    }
}
