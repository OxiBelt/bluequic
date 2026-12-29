//! The ACK Frequency extension (draft-ietf-quic-ack-frequency-14).

use alloc::vec::Vec;
use core::time::Duration;

use crate::config::TransportConfig;
use crate::frame::AckFrequency;
use crate::recovery::AckPolicy;
use crate::time::Instant;

/// The smallest invalid Requested Max Ack Delay (§4), in microseconds.
const MAX_ACK_DELAY_LIMIT: u64 = (1 << 14) * 1000;
/// How many requests without an acknowledgment are told apart. There are more
/// than two only if packets with them keep getting lost.
const MAX_IN_FLIGHT: usize = 8;

/// What to ask of the acknowledgments of a peer that supports the ACK
/// Frequency extension, see
/// [`TransportConfig::ack_frequency`](crate::TransportConfig::ack_frequency).
///
/// Both values are limits. The connection asks for more acknowledgments while
/// the congestion window or the round-trip time needs them (§8.1 of the draft),
/// and asks again when that changes. How much reordering the peer should put
/// up with is not configured: it is what loss detection puts up with (§9).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AckFrequencyConfig {
    /// How many packets the peer may receive at most without acknowledging
    /// them at once. With 0 it acknowledges each packet; without the extension
    /// it would be 1. The default is 10.
    ///
    /// The connection asks for no more than half a congestion window.
    pub ack_eliciting_threshold: u32,
    /// How long the peer may delay an acknowledgment at most. `None`, the
    /// default, leaves it at what the peer declared in the handshake, usually
    /// 25 ms.
    ///
    /// The connection asks for no more than the smoothed round-trip time, and
    /// for no less than the peer's `min_ack_delay`.
    pub max_ack_delay: Option<Duration>,
}

impl Default for AckFrequencyConfig {
    fn default() -> Self {
        Self {
            ack_eliciting_threshold: 10,
            max_ack_delay: None,
        }
    }
}

/// The `min_ack_delay` that an endpoint declares, in microseconds. It is at most
/// its `max_ack_delay`, for which it has the default.
pub(crate) fn min_ack_delay(config: &TransportConfig) -> Option<u64> {
    let min = config.min_ack_delay?.min(AckPolicy::default().max_delay);
    // Rounded up, or the peer could ask for less than was configured.
    Some(min.as_nanos().div_ceil(1000) as u64)
}

/// What an endpoint can ask of its peer's acknowledgments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AckRequest {
    pub(crate) threshold: u64,
    /// In whole microseconds.
    pub(crate) max_ack_delay: Duration,
    pub(crate) reordering: u64,
}

/// What an endpoint knows of the peer and the path when it decides what to ask.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Conditions {
    /// What the peer declared in the handshake.
    pub(crate) min_ack_delay: Duration,
    pub(crate) max_ack_delay: Duration,
    pub(crate) smoothed_rtt: Duration,
    /// The congestion window in datagrams.
    pub(crate) window: u64,
    /// How much reordering loss detection puts up with.
    pub(crate) packet_threshold: u64,
}

impl AckRequest {
    /// What a peer does that was not asked for anything.
    pub(crate) const fn default_of(max_ack_delay: Duration) -> Self {
        Self {
            threshold: 1,
            max_ack_delay,
            reordering: 1,
        }
    }

    /// What to ask for (§8, §9).
    pub(crate) fn new(config: &AckFrequencyConfig, on: &Conditions) -> Self {
        // Two acknowledgments for each window, which is about a round trip.
        let half_window = (on.window / 2).max(1);
        let wanted = config.max_ack_delay.unwrap_or(on.max_ack_delay);
        let delay = wanted.min(on.smoothed_rtt).max(on.min_ack_delay);
        let micros = u64::try_from(delay.as_micros()).unwrap_or(u64::MAX);
        Self {
            threshold: u64::from(config.ack_eliciting_threshold).min(half_window),
            max_ack_delay: Duration::from_micros(micros.min(MAX_ACK_DELAY_LIMIT - 1)),
            // If the peer's timer takes longer than a round trip, reordering
            // must not have to wait for it (§8.1).
            reordering: if on.min_ack_delay > on.smoothed_rtt {
                1
            } else {
                on.packet_threshold
            },
        }
    }

    /// Whether the difference to an `old` request is worth a frame (§8.1).
    fn differs_much(&self, old: &Self) -> bool {
        let is_double = |a: u64, b: u64| a.max(b) >= 2 * a.min(b).max(1);
        let delay = self.max_ack_delay.abs_diff(old.max_ack_delay);
        self.reordering != old.reordering
            || (self.threshold != old.threshold && is_double(self.threshold, old.threshold))
            || delay > old.max_ack_delay / 4
    }
}

/// What loss detection must know of a request.
#[derive(Clone, Copy, Debug)]
struct Effect {
    max_ack_delay: Duration,
    /// Whether the peer does not report all reordering at once.
    hides_reordering: bool,
}

/// The state of the extension in a connection, for both directions.
#[derive(Debug, Default)]
pub(crate) struct AckFrequencyState {
    /// What the peer asked for last, and the number of that frame.
    pub(crate) policy: Option<AckPolicy>,
    largest_sequence: Option<u64>,

    next_sequence: u64,
    /// The last request and when it was sent.
    last: Option<(AckRequest, Instant)>,
    /// Whether the peer may not know the last request, or something changed
    /// that makes another one worth it in any case.
    is_outdated: bool,
    /// The numbers and effects of requests that the peer may or may not have.
    /// Those of lost packets stay until a later one is acknowledged, because
    /// the peer may have got them. Beyond [`MAX_IN_FLIGHT`], the oldest are
    /// merged.
    in_flight: Vec<(u64, Effect)>,
    /// What the last request did that the peer is known to have.
    granted: Option<Effect>,
    /// Whether to send an IMMEDIATE_ACK frame.
    pub(crate) wants_immediate: bool,
}

/// The peer asked for a delay that it must not ask for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InvalidDelay;

impl AckFrequencyState {
    /// Processes an ACK_FREQUENCY frame. `min_ack_delay` is what this endpoint
    /// declared.
    pub(crate) fn on_frame(
        &mut self,
        frame: &AckFrequency,
        min_ack_delay: u64,
    ) -> Result<(), InvalidDelay> {
        if !(min_ack_delay..MAX_ACK_DELAY_LIMIT).contains(&frame.max_ack_delay) {
            return Err(InvalidDelay);
        }
        if self.largest_sequence >= Some(frame.sequence) {
            return Ok(());
        }
        self.largest_sequence = Some(frame.sequence);
        self.policy = Some(AckPolicy {
            threshold: frame.threshold,
            max_delay: Duration::from_micros(frame.max_ack_delay),
            reordering: frame.reordering,
            quiet: None,
        });
        Ok(())
    }

    /// Whether the peer was asked for anything.
    pub(crate) const fn has_asked(&self) -> bool {
        self.last.is_some()
    }

    #[cfg(all(test, feature = "testing"))]
    pub(crate) const fn request_count(&self) -> u64 {
        self.next_sequence
    }

    /// Has the next request sent even if nothing changed.
    pub(crate) const fn set_outdated(&mut self) {
        self.is_outdated = true;
    }

    /// The frame to send if `wanted` should be asked for now.
    /// [`Self::on_sent`] must follow if it is sent.
    pub(crate) fn next_frame(
        &self,
        now: Instant,
        wanted: &AckRequest,
        smoothed_rtt: Duration,
    ) -> Option<AckFrequency> {
        if let Some((last, at)) = &self.last
            && !self.is_outdated
        {
            // One request for a round trip is enough.
            let is_soon = now < *at + smoothed_rtt || !self.in_flight.is_empty();
            if is_soon || !wanted.differs_much(last) {
                return None;
            }
        }
        Some(AckFrequency {
            sequence: self.next_sequence,
            threshold: wanted.threshold,
            max_ack_delay: wanted.max_ack_delay.as_micros() as u64,
            reordering: wanted.reordering,
        })
    }

    pub(crate) fn on_sent(&mut self, now: Instant, wanted: AckRequest) {
        let effect = Effect {
            max_ack_delay: wanted.max_ack_delay,
            hides_reordering: wanted.reordering != 1,
        };
        self.in_flight.push((self.next_sequence, effect));
        if self.in_flight.len() > MAX_IN_FLIGHT {
            // The longer wait is the safe one, whichever the peer has.
            let (_, oldest) = self.in_flight.remove(0);
            let (_, next) = &mut self.in_flight[0];
            next.max_ack_delay = next.max_ack_delay.max(oldest.max_ack_delay);
            next.hides_reordering |= oldest.hides_reordering;
        }
        self.next_sequence += 1;
        self.last = Some((wanted, now));
        self.is_outdated = false;
    }

    /// The peer has a request.
    pub(crate) fn on_ack(&mut self, sequence: u64) {
        // Without an entry, a later request was acknowledged before, or this
        // one was merged into a later one.
        let index = self.in_flight.iter().position(|(s, _)| *s == sequence);
        if let Some(index) = index {
            self.granted = Some(self.in_flight[index].1);
            // Earlier ones have no effect any more.
            self.in_flight.drain(..=index);
        }
    }

    /// A request is lost; a new one replaces it unless there is one already.
    pub(crate) fn on_loss(&mut self, sequence: u64) {
        let is_last = sequence + 1 == self.next_sequence;
        self.is_outdated |= is_last && !self.in_flight.is_empty();
    }

    /// The longest time by which the peer delays acknowledgments now (§7), if
    /// it `declared` this in the handshake.
    pub(crate) fn max_ack_delay(&self, declared: Duration) -> Duration {
        let granted = self.granted.map_or(declared, |effect| effect.max_ack_delay);
        let delays = (self.in_flight.iter()).map(|(_, effect)| effect.max_ack_delay);
        delays.fold(granted, Duration::max)
    }

    /// Whether the peer may keep reordering to itself until its next delayed
    /// acknowledgment (§6.2).
    pub(crate) fn may_hide_reordering(&self) -> bool {
        let in_flight = self.in_flight.iter().map(|(_, effect)| effect);
        (self.granted.iter().chain(in_flight)).any(|effect| effect.hides_reordering)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn at(at: u64) -> Instant {
        Instant::from_origin(ms(at))
    }

    fn conditions() -> Conditions {
        Conditions {
            min_ack_delay: ms(1),
            max_ack_delay: ms(25),
            smoothed_rtt: ms(100),
            window: 100,
            packet_threshold: 3,
        }
    }

    fn frame(sequence: u64, max_ack_delay: u64) -> AckFrequency {
        AckFrequency {
            sequence,
            threshold: sequence,
            max_ack_delay,
            reordering: 0,
        }
    }

    #[test]
    fn requests_stay_within_the_window_and_the_round_trip() {
        let config = AckFrequencyConfig::default();
        let request = AckRequest::new(&config, &conditions());
        let expected = AckRequest {
            threshold: 10,
            max_ack_delay: ms(25),
            reordering: 3,
        };
        assert_eq!(request, expected);

        let small = Conditions {
            smoothed_rtt: Duration::from_nanos(10_000_999),
            window: 6,
            ..conditions()
        };
        let request = AckRequest::new(&config, &small);
        assert_eq!((request.threshold, request.max_ack_delay), (3, ms(10)));
        let tiny = Conditions { window: 1, ..small };
        assert_eq!(AckRequest::new(&config, &tiny).threshold, 1);

        // The peer's timers are slower than the path.
        let fast = Conditions {
            smoothed_rtt: Duration::from_micros(200),
            ..conditions()
        };
        let request = AckRequest::new(&config, &fast);
        assert_eq!((request.max_ack_delay, request.reordering), (ms(1), 1));

        // No value is one that the peer must refuse.
        let slow = Conditions {
            smoothed_rtt: Duration::MAX,
            ..conditions()
        };
        let long = AckFrequencyConfig {
            max_ack_delay: Some(Duration::MAX),
            ..config
        };
        let request = AckRequest::new(&long, &slow);
        assert_eq!(request.max_ack_delay, Duration::from_micros(16_383_999));
    }

    #[test]
    fn the_declared_minimum_is_valid() {
        let mut config = TransportConfig::default();
        assert_eq!(min_ack_delay(&config), Some(1000));
        config.min_ack_delay = Some(Duration::from_nanos(1001));
        assert_eq!(min_ack_delay(&config), Some(2));
        config.min_ack_delay = Some(Duration::MAX);
        assert_eq!(min_ack_delay(&config), Some(25_000));
        config.min_ack_delay = None;
        assert_eq!(min_ack_delay(&config), None);
    }

    #[test]
    fn only_newer_requests_of_the_peer_count() {
        let mut state = AckFrequencyState::default();
        let threshold = |state: &AckFrequencyState| state.policy.map(|policy| policy.threshold);
        assert_eq!(state.on_frame(&frame(0, 1000), 1000), Ok(()));
        assert_eq!(threshold(&state), Some(0));
        assert_eq!(state.on_frame(&frame(5, 1000), 1000), Ok(()));
        assert_eq!(state.on_frame(&frame(4, 2000), 1000), Ok(()));
        assert_eq!(state.on_frame(&frame(5, 2000), 1000), Ok(()));
        assert_eq!(threshold(&state), Some(5));
        // Delays below the declared one or of 2^14 ms and more are invalid.
        assert_eq!(state.on_frame(&frame(6, 999), 1000), Err(InvalidDelay));
        assert_eq!(state.on_frame(&frame(6, 16_384_000), 0), Err(InvalidDelay));
        assert_eq!(state.on_frame(&frame(6, 16_383_999), 0), Ok(()));
    }

    #[test]
    fn requests_are_rare() {
        let rtt = ms(100);
        let mut state = AckFrequencyState::default();
        let mut wanted = AckRequest::default_of(ms(20));
        assert_eq!(state.next_frame(at(0), &wanted, rtt).unwrap().sequence, 0);
        state.on_sent(at(0), wanted);
        wanted.threshold = 10;
        // Not while one is in flight, nor within a round trip.
        assert_eq!(state.next_frame(at(500), &wanted, rtt), None);
        state.on_ack(0);
        assert_eq!(state.next_frame(at(99), &wanted, rtt), None);
        assert_eq!(state.next_frame(at(100), &wanted, rtt).unwrap().sequence, 1);
        state.on_sent(at(100), wanted);
        state.on_ack(1);
        // Small changes do not matter, larger ones do.
        let frame = |threshold, delay, reordering| {
            let wanted = AckRequest {
                threshold,
                max_ack_delay: ms(delay),
                reordering,
            };
            state.next_frame(at(500), &wanted, rtt)
        };
        assert_eq!(frame(10, 20, 1), None);
        assert_eq!(frame(6, 25, 1), None);
        assert_eq!(frame(19, 15, 1), None);
        assert!(frame(20, 20, 1).is_some() && frame(5, 20, 1).is_some());
        assert!(frame(10, 26, 1).is_some() && frame(10, 14, 1).is_some());
        assert!(frame(10, 20, 2).is_some());
        assert!(frame(0, 20, 1).is_some());
    }

    #[test]
    fn a_lost_request_is_replaced_once() {
        let rtt = ms(100);
        let wanted = AckRequest::default_of(ms(20));
        let mut state = AckFrequencyState::default();
        state.on_sent(at(0), wanted);
        state.on_loss(0);
        assert_eq!(state.next_frame(at(1), &wanted, rtt).unwrap().sequence, 1);
        state.on_sent(at(1), wanted);
        // The first one is lost again, for example to a probe timeout.
        state.on_loss(0);
        assert_eq!(state.next_frame(at(2), &wanted, rtt), None);
        state.on_ack(1);
        state.on_loss(1);
        assert_eq!(state.next_frame(at(2), &wanted, rtt), None);
    }

    /// A peer that acknowledges everything but the requests makes them come
    /// again and again.
    #[test]
    fn requests_that_keep_getting_lost_take_no_more_memory() {
        let mut state = AckFrequencyState::default();
        for sequence in 0..1000 {
            let delay = if sequence == 3 { 90 } else { 10 };
            state.on_sent(at(0), AckRequest::default_of(ms(delay)));
            state.on_loss(sequence);
            assert!(state.is_outdated && state.in_flight.len() <= MAX_IN_FLIGHT);
        }
        // The peer may still have got the one with the longest delay.
        state.on_ack(3);
        assert_eq!(state.max_ack_delay(ms(25)), ms(90));
        state.on_ack(999);
        assert_eq!(state.max_ack_delay(ms(25)), ms(10));
    }

    /// §7: until the peer has a request, it may do either.
    #[test]
    fn the_longest_possible_delay_counts() {
        let request = |delay| AckRequest::default_of(ms(delay));
        let mut state = AckFrequencyState::default();
        assert_eq!(state.max_ack_delay(ms(25)), ms(25));
        state.on_sent(at(0), request(5));
        assert_eq!(state.max_ack_delay(ms(25)), ms(25));
        state.on_ack(0);
        assert_eq!(state.max_ack_delay(ms(25)), ms(5));
        state.on_sent(at(0), request(50));
        state.on_sent(at(0), request(10));
        assert_eq!(state.max_ack_delay(ms(25)), ms(50));
        // A lost one may have arrived.
        state.on_loss(1);
        assert_eq!(state.max_ack_delay(ms(25)), ms(50));
        state.on_ack(2);
        assert_eq!(state.max_ack_delay(ms(25)), ms(10));
        state.on_ack(1);
        assert_eq!(state.max_ack_delay(ms(25)), ms(10));
    }
}
