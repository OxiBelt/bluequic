//! The ACK Frequency extension in a connection
//! (draft-ietf-quic-ack-frequency-14).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;

use super::Connection;
use super::path::Path;
use crate::ack_frequency::{AckFrequencyConfig, AckRequest, Conditions, min_ack_delay};
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{AckFrequency, Frame, SentFrame, ty};
use crate::recovery::{PACKET_THRESHOLD, Space};
use crate::time::Instant;

/// How much reordering loss detection may get used to. Beyond that, the time
/// threshold (RFC 9002 §6.1.2) has to do.
const MAX_PACKET_THRESHOLD: u64 = 32;

impl Connection {
    /// Changes [`ack_frequency`](crate::TransportConfig::ack_frequency) for this
    /// connection. With `None`, the peer goes back to what it did in the
    /// beginning.
    ///
    /// The peer learns of it with the next data that this endpoint sends.
    pub fn set_ack_frequency(&mut self, config: Option<AckFrequencyConfig>) {
        if self.config.ack_frequency != config {
            if config.is_none() {
                // The peer reports reordering at once again.
                for path in self.all_paths_mut() {
                    path.state.packet_threshold = PACKET_THRESHOLD;
                }
            }
            Arc::make_mut(&mut self.config).ack_frequency = config;
            self.ack_frequency.set_outdated();
        }
    }

    /// Has the peer acknowledge something without delay, to measure the
    /// round-trip time or to find out soon whether the peer is there.
    ///
    /// Returns `false` and does nothing if the peer did not offer the ACK
    /// Frequency extension or the handshake is not complete.
    /// [`Self::ping`] always works, but the peer may take its time.
    pub fn request_immediate_ack(&mut self) -> bool {
        let can_ask = self.can_ask_for_acks() && !self.is_closed();
        self.ack_frequency.wants_immediate |= can_ask;
        can_ask
    }

    /// Whether the peer understands the frames of the extension.
    pub(super) fn can_ask_for_acks(&self) -> bool {
        self.is_complete && self.peer.min_ack_delay.is_some()
    }

    /// Whether an IMMEDIATE_ACK frame should be sent even on its own.
    pub(super) const fn is_immediate_ack_pending(&self) -> bool {
        self.ack_frequency.wants_immediate
    }

    /// Without the offer of this endpoint, the frames are as good as unknown.
    pub(super) fn check_ack_frequency_offered(&self, ty: u64) -> Result<(), TransportError> {
        if self.config.min_ack_delay.is_some() {
            return Ok(());
        }
        let code = TransportErrorCode::FRAME_ENCODING_ERROR;
        Err(TransportError::new(code, "frame of an extension not offered").with_frame_type(ty))
    }

    pub(super) fn on_ack_frequency(&mut self, frame: &AckFrequency) -> Result<(), TransportError> {
        self.check_ack_frequency_offered(ty::ACK_FREQUENCY)?;
        let min = min_ack_delay(&self.config).unwrap_or_default();
        self.ack_frequency.on_frame(frame, min).map_err(|_| {
            let code = TransportErrorCode::PROTOCOL_VIOLATION;
            TransportError::new(code, "invalid Requested Max Ack Delay")
                .with_frame_type(ty::ACK_FREQUENCY)
        })
    }

    /// Lets loss detection get used to the reordering on the path (§9), if the
    /// peer hears of it. Otherwise it would report reordering that does not
    /// matter, and packets would be sent again for nothing.
    pub(super) fn max_packet_threshold(&self) -> u64 {
        if self.can_ask_for_acks() && self.config.ack_frequency.is_some() {
            MAX_PACKET_THRESHOLD
        } else {
            PACKET_THRESHOLD
        }
    }

    /// How much longer the peer may take to report a packet that came late. If
    /// it puts up with any reordering, that is until its next delayed
    /// acknowledgment.
    pub(super) fn reordering_delay(&self) -> Duration {
        if self.ack_frequency.may_hide_reordering() {
            self.peer_max_ack_delay()
        } else {
            Duration::ZERO
        }
    }

    /// What to ask the peer for, if there is a reason to ask it for anything.
    pub(super) fn wanted_acks(&self) -> Option<AckRequest> {
        let max_ack_delay = Duration::from_millis(self.peer.max_ack_delay);
        let Some(config) = &self.config.ack_frequency else {
            let has_asked = self.ack_frequency.has_asked();
            return has_asked.then(|| AckRequest::default_of(max_ack_delay));
        };
        let on = |path: &Path| Conditions {
            min_ack_delay: Duration::from_micros(self.peer.min_ack_delay.unwrap_or(0)),
            max_ack_delay,
            smoothed_rtt: path.state.rtt.smoothed(),
            window: path.state.congestion.window() / u64::from(path.mtu.current()),
            packet_threshold: path.state.packet_threshold,
        };
        // One request is for all paths: what suits the most demanding one.
        let paths = self.open_views().filter(|view| view.control.is_open);
        let all = paths.map(|view| on(view.path));
        let conditions = all.fold(on(&self.path), |a, b| Conditions {
            smoothed_rtt: a.smoothed_rtt.min(b.smoothed_rtt),
            window: a.window.min(b.window),
            packet_threshold: a.packet_threshold.min(b.packet_threshold),
            ..a
        });
        Some(AckRequest::new(config, &conditions))
    }

    /// Writes an IMMEDIATE_ACK frame if the packet is a probe of its path, or if
    /// one is wanted and this path is for what belongs to none.
    pub(super) fn write_immediate_ack(&mut self, out: &mut Vec<u8>, limit: usize) {
        let is_probe = self.recovery.probes(Space::Data) > 0;
        let is_wanted = self.carries_data && self.ack_frequency.wants_immediate;
        if self.can_ask_for_acks()
            && (is_probe || is_wanted)
            && Frame::ImmediateAck.write_within(out, limit)
        {
            self.ack_frequency.wants_immediate &= !self.carries_data;
        }
    }

    /// Writes the frames of the extension that should go along with 1-RTT data.
    pub(super) fn write_ack_frequency(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        limit: usize,
        frames: &mut Vec<SentFrame>,
    ) {
        if !self.can_ask_for_acks() {
            return;
        }
        // After a change of the path, a client wants to know soon that it works,
        // and the peer should learn what fits the new one (§8.4).
        let generation = self.path.state.generation;
        if self.acks_generation != generation {
            self.acks_generation = generation;
            self.ack_frequency.set_outdated();
            self.ack_frequency.wants_immediate |= self.side.is_client();
        }
        self.write_immediate_ack(out, limit);
        let rtt = self.path.state.rtt.smoothed();
        if let Some(wanted) = self.wanted_acks()
            && let Some(frame) = self.ack_frequency.next_frame(now, &wanted, rtt)
            && Frame::AckFrequency(frame).write_within(out, limit)
        {
            let sequence = frame.sequence;
            frames.push(SentFrame::AckFrequency { sequence });
            self.ack_frequency.on_sent(now, wanted);
        }
    }
}
