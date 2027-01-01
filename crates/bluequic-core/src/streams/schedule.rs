//! Which stream sends next.

use alloc::collections::BTreeSet;
use core::cmp::Reverse;

use super::send::Send;
use crate::types::StreamId;

/// The streams with data to send.
///
/// The highest priority goes first. Streams of the same priority take turns.
/// Those that are not incremental hand their turn to the first of them by ID,
/// so they go one after another, and the incremental ones still get their
/// share.
#[derive(Debug, Default)]
pub(super) struct Schedule {
    /// By priority, then the stream that waits longest.
    turns: BTreeSet<(Reverse<i32>, u64, StreamId)>,
    /// Those that are not incremental.
    in_order: BTreeSet<(Reverse<i32>, StreamId)>,
    next_turn: u64,
}

impl Schedule {
    pub(super) fn is_empty(&self) -> bool {
        self.turns.is_empty()
    }

    /// Puts a stream at the end of its priority if it has data to send and is
    /// not in the schedule.
    pub(super) fn insert(&mut self, id: StreamId, send: &mut Send) {
        if send.turn.is_some() || !send.has_pending_data() {
            return;
        }
        let priority = Reverse(send.priority);
        let turn = self.next_turn;
        self.next_turn += 1;
        send.turn = Some(turn);
        self.turns.insert((priority, turn, id));
        if !send.incremental {
            self.in_order.insert((priority, id));
        }
    }

    pub(super) fn remove(&mut self, id: StreamId, send: &mut Send) {
        if let Some(turn) = send.turn.take() {
            let priority = Reverse(send.priority);
            self.turns.remove(&(priority, turn, id));
            if !send.incremental {
                self.in_order.remove(&(priority, id));
            }
        }
    }

    /// The highest priority, the stream whose turn it is, and the one that
    /// sends in it.
    pub(super) fn next(&self) -> Option<(i32, StreamId, StreamId)> {
        let &(priority, _, id) = self.turns.first()?;
        if !self.in_order.contains(&(priority, id)) {
            return Some((priority.0, id, id));
        }
        let first = self.in_order.range((priority, StreamId::FIRST)..).next();
        Some((priority.0, id, first.map_or(id, |(_, first)| *first)))
    }
}
