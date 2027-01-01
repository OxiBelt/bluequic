//! Timers (§5.22). Pacing, delayed acknowledgments and the discard of keys have
//! timers too, for which qlog has no type.

use alloc::vec::Vec;

use super::recovery::space_name;
use super::tuples::tuple_id;
use super::{Connection, Log};
use crate::qlog::{Importance, Trace};
use crate::recovery::Space;
use crate::time::Instant;

/// The timers that are set, each with the tuple of the path that it is about.
#[derive(Debug, Default)]
pub(super) struct Timers(Vec<(Timer, u64, Instant)>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Timer {
    /// Packets before an acknowledged one become lost.
    Loss(Space),
    Probe(Space),
    /// Concerns the connection, and so has the tuple of the handshake.
    Idle,
    /// The validation of a path fails.
    Path,
}

impl Connection {
    /// Logs which timers expire, before the connection acts on them.
    pub(in crate::connection) fn log_timeouts(&mut self, now: Instant) {
        self.log_failed_validations(now);
        if let Some(log) = &mut self.qlog {
            let trace = &mut log.trace;
            log.timers.0.retain(|(timer, tuple, at)| {
                let is_set = *at > now;
                if !is_set {
                    log_timer(trace, *timer, *tuple, "expired", None);
                }
                is_set
            });
        }
    }

    /// Logs which timers were set, changed and cancelled.
    pub(super) fn log_timers(&mut self) {
        let logs = |log: &Log| log.trace.logs(Importance::Extra);
        if !self.qlog.as_deref().is_some_and(logs) {
            return;
        }
        // It is put back below.
        let Some(mut log) = self.qlog.take() else {
            return;
        };
        let new = self.timers(&mut log);
        let old = core::mem::take(&mut log.timers.0);
        for (timer, tuple, _) in &old {
            let is_it = |(other, of, _): &(Timer, u64, Instant)| (other, of) == (timer, tuple);
            if !new.iter().any(is_it) {
                log_timer(&mut log.trace, *timer, *tuple, "cancelled", None);
            }
        }
        for timer @ (name, tuple, at) in &new {
            if !old.contains(timer) {
                log_timer(&mut log.trace, *name, *tuple, "set", Some(*at));
            }
        }
        log.timers.0 = new;
        self.qlog = Some(log);
    }

    fn timers(&self, log: &mut Log) -> Vec<(Timer, u64, Instant)> {
        if self.is_closed() {
            return Vec::new();
        }
        let idle = self.idle_deadline().map(|at| (Timer::Idle, 0, at));
        let mut timers: Vec<_> = idle.into_iter().collect();
        for view in self.open_views() {
            let id = view.control.id;
            let context = self.timer_context(&view);
            let recovery = view.recovery.timer_for_log(&view.path.state, &context);
            if let Some((at, space, is_loss)) = recovery {
                let timer = if is_loss {
                    Timer::Loss(space)
                } else {
                    Timer::Probe(space)
                };
                let tuple = log.tuple_number(id, &view.path.addresses);
                timers.push((timer, tuple, at));
            }
            for path in core::iter::once(view.path).chain(view.other) {
                if let Some(challenge) = &path.challenge {
                    let tuple = log.tuple_number(id, &path.addresses);
                    timers.push((Timer::Path, tuple, challenge.expires));
                }
            }
        }
        timers
    }
}

fn log_timer(trace: &mut Trace, timer: Timer, tuple: u64, event: &str, at: Option<Instant>) {
    let now = trace.time();
    trace.event("quic:timer_updated", Importance::Extra, |data| {
        let (name, space) = match timer {
            Timer::Loss(space) => ("ack", Some(space)),
            Timer::Probe(space) => ("pto", Some(space)),
            Timer::Idle => ("idle_timeout", None),
            Timer::Path => ("path_validation", None),
        };
        data.field("timer_type", name);
        // Each path has these.
        let has_id = timer == Timer::Path || tuple > 0;
        data.field("timer_id", has_id.then_some(tuple));
        data.field("packet_number_space", space.map(space_name));
        data.field("event_type", event);
        data.field("delta", at.map(|at| at.saturating_duration_since(now)));
        data.field("tuple", tuple_id(tuple).as_deref());
    });
}
