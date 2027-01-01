//! Which path sends next (RFC 10069 §5.5).

use alloc::vec::Vec;
use core::time::Duration;

use super::super::{Connection, LaneView, PathStatus};
use crate::datagram::{SocketId, Transmit};
use crate::frame::SentFrame;
use crate::recovery::Space;
use crate::time::Instant;

impl Connection {
    /// Lets the paths send in turn.
    pub(in crate::connection) fn poll_paths(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        limit: &mut dyn FnMut(SocketId) -> usize,
    ) -> Option<Transmit> {
        if self.multipath.is_none() {
            return self.poll_active(now, out, limit);
        }
        for (id, carries_data) in self.schedule() {
            self.select(id);
            self.carries_data = carries_data;
            let transmit = self.poll_active(now, out, limit);
            self.carries_data = true;
            if transmit.is_some() || self.is_closed() {
                return transmit;
            }
        }
        None
    }

    /// In which order the open paths get their turn to send, and whether each
    /// may carry what does not belong to a path.
    ///
    /// The fastest paths come first. Backup paths carry data only while no
    /// other path seems to work.
    pub(in crate::connection) fn schedule(&self) -> Vec<(u32, bool)> {
        let mut turns: Vec<_> = self
            .open_views()
            .map(|view| {
                let rtt = view.path.state.rtt.smoothed();
                (self.reluctance(&view), rtt, view.control.id)
            })
            .collect();
        let least = turns.iter().map(|(reluctance, ..)| *reluctance).min();
        // What belongs to a path is little, and goes first.
        turns.sort_unstable_by_key(|&(reluctance, rtt, id)| (Some(reluctance) == least, rtt, id));
        let turns = turns.into_iter();
        turns
            .map(|(reluctance, _, id)| (id, Some(reluctance) == least))
            .collect()
    }

    /// How bad a choice a path is for data.
    fn reluctance(&self, view: &LaneView<'_>) -> u8 {
        let is_backup =
            [view.control.status, view.control.peer_status].contains(&PathStatus::Backup);
        if !view.control.is_open {
            6
        } else if self.is_view_blocked(view) {
            4 + u8::from(is_backup)
        } else if view.recovery.pto_count() > 0 {
            // Nobody answered lately.
            2 + u8::from(is_backup)
        } else {
            u8::from(is_backup)
        }
    }

    /// Sends what is in flight on paths that seem broken on another one too, as
    /// soon as one works (RFC 10069 §5.7). Each packet counts once.
    pub(in crate::connection) fn hand_over(&mut self) {
        if self.multipath.is_none() || self.is_closed() {
            return;
        }
        // A path that cannot send has no probe timeout either.
        let is_silent = |view: &LaneView<'_>| {
            (view.recovery.pto_count() > 0 || self.is_view_blocked(view))
                && view.recovery.can_share()
        };
        let silent = self.open_views().filter(is_silent);
        let silent: Vec<_> = silent.map(|view| view.control.id).collect();
        for id in silent {
            self.with_path(id, |path| {
                if path.has_better_path() {
                    let mut frames = path.recovery.share();
                    // As for a probe, no second token.
                    frames.retain(|frame| !matches!(frame, SentFrame::NewToken));
                    path.on_lost_frames(Space::Data, &frames);
                }
            });
        }
    }

    /// Whether another path than the current one can take over its data.
    fn has_better_path(&self) -> bool {
        let id = self.control.id;
        let mut others = self.open_views().filter(|view| view.control.id != id);
        others.any(|view| self.reluctance(&view) < 2)
    }

    /// The probe timeout of the slowest path, without backoff.
    pub(in crate::connection) fn largest_pto(&self) -> Duration {
        let ptos = self.open_views().map(|view| view.path.state.rtt.pto_base());
        let largest = ptos.max().unwrap_or_default();
        largest.saturating_add(self.peer_max_ack_delay())
    }
}
