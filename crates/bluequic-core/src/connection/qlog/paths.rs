//! What becomes of network paths (§4.4, §4.7, §5.20, §5.21).

use alloc::vec::Vec;

use super::tuples::tuple_id;
use super::{Addresses, Connection, LaneView, Log};
use crate::qlog::{Importance, Trace};
use crate::time::Instant;

/// What the last events told of the path with one path ID.
#[derive(Debug, Default)]
pub(super) struct PathLog {
    spin: Option<bool>,
    mtu: Option<(u16, bool)>,
    /// The tuples whose validation is under way.
    validating: Vec<u64>,
    /// The path in use: its tuple, and its number among all paths.
    current: Option<(u64, u64)>,
    /// The tuple that the connection used before a migration that is not over.
    migrates_from: Option<u64>,
}

impl Connection {
    /// Logs that the peer answered a challenge on the current path.
    pub(in crate::connection) fn log_validated(&mut self, path: Addresses) {
        if let Some(log) = &mut self.qlog {
            log.validation_ends(self.control.id, &path, "succeeded");
        }
    }

    /// Logs that the peer did not answer in time. The connection is about to
    /// give up the validations.
    pub(super) fn log_failed_validations(&mut self, now: Instant) {
        // It is put back below.
        let Some(mut log) = self.qlog.take() else {
            return;
        };
        for view in self.open_views() {
            let paths = core::iter::once(view.path).chain(view.other);
            for path in paths.filter(|path| path.is_validation_over(now)) {
                log.validation_ends(view.control.id, &path.addresses, "failed");
            }
        }
        self.qlog = Some(log);
    }

    /// Logs what changed about the paths.
    pub(super) fn log_paths(&mut self) {
        // It is put back below.
        let Some(mut log) = self.qlog.take() else {
            return;
        };
        let known = core::mem::take(&mut log.paths);
        for (id, mut state) in known {
            if self.open_views().any(|view| view.control.id == id) {
                log.paths.insert(id, state);
            } else {
                // The path is abandoned.
                state.end(&mut log.trace);
            }
        }
        for view in self.open_views() {
            log.path_changes(&view);
        }
        self.qlog = Some(log);
    }
}

impl Log {
    fn validation_ends(&mut self, id: u32, path: &Addresses, state: &str) {
        let tuple = self.tuple_number(id, path);
        let Some(known) = self.paths.get_mut(&id) else {
            return;
        };
        let mut validating = known.validating.iter();
        if let Some(index) = validating.position(|other| *other == tuple) {
            known.validating.remove(index);
            log_validation(&mut self.trace, Some("started"), state, tuple);
        }
    }

    fn path_changes(&mut self, view: &LaneView<'_>) {
        let (id, path) = (view.control.id, view.path);
        let mut challenged = Vec::new();
        let paths = core::iter::once(path).chain(view.other);
        for path in paths.filter(|path| path.is_challenged()) {
            challenged.push(self.tuple_number(id, &path.addresses));
        }
        let tuple = self.tuple_number(id, &path.addresses);
        let (trace, state) = (&mut self.trace, self.paths.entry(id).or_default());

        for tuple in &challenged {
            if !state.validating.contains(tuple) {
                state.validating.push(*tuple);
                log_validation(trace, None, "started", *tuple);
            }
        }
        state.keep_validations(trace, &challenged);

        let is_over = path.is_validated && path.challenge.is_none();
        state.log_migration(trace, (tuple, path.state.generation), is_over);

        let about = tuple_id(tuple);
        // Its use is disabled, so it changes with the connection ID only.
        let spin = path.spin;
        if state.spin.replace(spin).is_some_and(|old| old != spin) {
            trace.event("quic:spin_bit_updated", Importance::Base, |data| {
                data.field("state", spin);
                data.field("tuple", about.as_deref());
            });
        }
        let new @ (mtu, is_done) = (path.mtu.current(), path.mtu.is_done());
        let old = state.mtu.replace(new);
        if old != Some(new) {
            trace.event("quic:mtu_updated", Importance::Extra, |data| {
                data.field("old", old.map(|(mtu, _)| mtu)).field("new", mtu);
                data.field("done", is_done);
                data.field("tuple", about.as_deref());
            });
        }
    }
}

impl PathLog {
    /// Logs the end of the validations of other tuples than `tuples`.
    fn keep_validations(&mut self, trace: &mut Trace, tuples: &[u64]) {
        self.validating.retain(|tuple| {
            let goes_on = tuples.contains(tuple);
            if !goes_on {
                log_validation(trace, Some("started"), "abandoned", *tuple);
            }
            goes_on
        });
    }

    /// Logs the end of what is under way.
    fn end(&mut self, trace: &mut Trace) {
        self.keep_validations(trace, &[]);
        if self.migrates_from.take().is_some()
            && let Some((tuple, _)) = self.current
        {
            let started = Some("migration_started");
            log_migration(trace, started, "migration_abandoned", tuple);
        }
    }

    /// Logs whether the path moved to another tuple, and whether that is over.
    fn log_migration(&mut self, trace: &mut Trace, current: (u64, u64), is_over: bool) {
        let started = Some("migration_started");
        // A path that just opened did not move.
        let old = self.current.replace(current).unwrap_or(current);
        if current != old {
            let (from, to) = (old.0, current.0);
            if self.migrates_from == Some(to) && from != to {
                self.migrates_from = None;
                log_migration(trace, started, "migration_abandoned", from);
            } else {
                // One that did not come to its end is no more.
                self.migrates_from = Some(from);
                log_migration(trace, None, "migration_started", to);
            }
        }
        if is_over && self.migrates_from.take().is_some() {
            log_migration(trace, started, "migration_complete", current.0);
        }
    }
}

fn log_validation(trace: &mut Trace, old: Option<&str>, new: &str, tuple: u64) {
    let name = "quic:tuple_validation_updated";
    trace.event(name, Importance::Extra, |data| {
        data.field("old", old).field("new", new);
        data.field("tuple", tuple_id(tuple).as_deref());
    });
}

fn log_migration(trace: &mut Trace, old: Option<&str>, new: &str, tuple: u64) {
    let name = "quic:migration_state_updated";
    trace.event(name, Importance::Extra, |data| {
        data.field("old", old).field("new", new);
        data.field("tuple", tuple_id(tuple).as_deref());
    });
}
