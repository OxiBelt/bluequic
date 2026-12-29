//! What a connection does when time passes.

use alloc::vec::Vec;
use core::time::Duration;

use super::close::State;
use super::{Connection, ConnectionError, LaneView};
use crate::crypto::EncryptionLevel;
use crate::frame::SentFrame;
use crate::recovery::Space;
use crate::time::Instant;

impl Connection {
    /// When to call [`Self::handle_timeout`], if nothing happens before.
    ///
    /// The time stays in the past while there is something to send that
    /// [`Self::poll_transmit`] was not asked for. Whoever cannot send must not
    /// wait for this alone.
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            // In the past, so at once.
            State::Active if self.is_waiting_to_start() => return Some(self.active_at),
            State::Active => {}
            State::Closing { until, .. } | State::Draining { until } => return Some(until),
            State::Drained => return None,
        }
        let acks = [Space::Initial, Space::Handshake]
            .into_iter()
            .filter_map(|space| self.ack_deadline(space));
        let others = [
            self.idle_deadline(),
            self.keep_alive_deadline(),
            self.protection.poll_timeout(),
            #[cfg(feature = "extended-key-update")]
            self.exchange_deadline(),
            self.closing_deadline(),
        ];
        let paths = self
            .open_views()
            .filter_map(|view| self.path_deadline(&view));
        let others = others.into_iter().flatten();
        others.chain(acks).chain(paths).min()
    }

    /// When a path has something to do.
    fn path_deadline(&self, view: &LaneView<'_>) -> Option<Instant> {
        let recovery = view
            .recovery
            .poll_timeout(&view.path.state, &self.timer_context(view));
        let can_send =
            self.protection.can_seal(EncryptionLevel::OneRtt) && !self.is_view_blocked(view);
        // Any path that can send takes the acknowledgments of abandoned ones.
        let acks = [view.received.deadline(), self.closing_ack_deadline()];
        let acks = acks.into_iter().flatten().filter(|_| can_send);
        let others = [
            recovery,
            view.path.deadline(),
            view.other.and_then(|other| other.deadline()),
            view.paced_until,
        ];
        others.into_iter().flatten().chain(acks).min()
    }

    /// Does what is due. Afterwards there may be something to send.
    pub fn handle_timeout(&mut self, now: Instant) {
        match self.state {
            State::Active if self.is_waiting_to_start() => {
                self.start_handshake(now);
                self.update_reset_tokens();
                return;
            }
            State::Active => {}
            State::Closing { until, .. } | State::Draining { until } => {
                if until <= now {
                    self.drain();
                }
                return;
            }
            State::Drained => return,
        }
        let is_due = |deadline: Option<Instant>| deadline.is_some_and(|at| at <= now);
        if is_due(self.idle_deadline()) {
            // The peer has forgotten the connection too (RFC 9000 §10.1).
            self.abandon(ConnectionError::TimedOut);
            return;
        }
        if is_due(self.keep_alive_deadline()) {
            self.ping_pending = true;
        }
        self.protection.handle_timeout(now);
        self.on_keys_discarded(now);
        #[cfg(feature = "extended-key-update")]
        if self.handle_exchange_timeout(now).is_err() {
            self.update_reset_tokens();
            return;
        }

        let paths: Vec<_> = self.open_views().map(|view| view.control.id).collect();
        for id in paths {
            if !self.is_closed() && self.select(id) {
                self.handle_timeout_of_path(now);
            }
        }
        self.select_first();
        self.end_paths(now);
        self.check_wanted_path();
        self.update_reset_tokens();
    }

    fn handle_timeout_of_path(&mut self, now: Instant) {
        if self.paced_until.is_some_and(|at| at <= now) {
            self.paced_until = None;
        }
        let context = self.timer_context(&self.view());
        let deadline = self.recovery.poll_timeout(&self.path.state, &context);
        if deadline.is_some_and(|at| at <= now) {
            let timeouts = self.recovery.pto_count();
            let path = &mut self.path.state;
            for (space, outcome) in self.recovery.on_timeout(now, path, &context) {
                self.on_outcome(now, space, &outcome);
            }
            // The path may be broken: another one takes over at once (RFC 10069
            // §5.7).
            if timeouts == 0 && self.recovery.pto_count() > 0 && self.has_better_path() {
                let mut frames = self.recovery.frames_in_flight();
                // A second token would be a new one, not a copy.
                frames.retain(|frame| !matches!(frame, SentFrame::NewToken));
                self.on_lost_frames(Space::Data, &frames);
            }
        }
        if let Err(error) = self.handle_path_timeouts(now) {
            self.fail(now, error);
        }
    }

    /// When an ACK frame should be sent on its own, if it can be.
    fn ack_deadline(&self, space: Space) -> Option<Instant> {
        let level = match space {
            Space::Initial => EncryptionLevel::Initial,
            Space::Handshake => EncryptionLevel::Handshake,
            Space::Data => EncryptionLevel::OneRtt,
        };
        let deadline = self.spaces[space as usize].received.deadline()?;
        let can_send = self.protection.can_seal(level) && !self.is_blocked();
        can_send.then_some(deadline)
    }

    /// When the connection is lost for want of an answer (RFC 9000 §10.1).
    fn idle_deadline(&self) -> Option<Instant> {
        let own = self.config.max_idle_timeout.filter(|own| !own.is_zero());
        let timeout = match (own, self.peer.idle_timeout()) {
            (Some(own), Some(peer)) => own.min(peer),
            (own, peer) => own.or(peer)?,
        };
        Some(self.active_at + timeout.max(self.largest_pto().saturating_mul(3)))
    }

    fn keep_alive_deadline(&self) -> Option<Instant> {
        let interval = self.config.keep_alive_interval?;
        let is_quiet = self.is_complete && !self.ping_pending && !self.sent_since_active;
        is_quiet.then(|| self.active_at + interval.max(Duration::from_millis(1)))
    }
}
