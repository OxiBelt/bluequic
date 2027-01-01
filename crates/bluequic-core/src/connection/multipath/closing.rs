//! The end of paths (RFC 10069 §3.4).

use alloc::vec::Vec;
use core::time::Duration;

use super::super::{Connection, ConnectionError, Event, PathEvent, PathId, ToEndpoint};
use crate::error::{TransportError, TransportErrorCode};
use crate::recovery::Space;
use crate::time::Instant;

/// The end of a path.
#[derive(Debug)]
pub(super) struct Closing {
    /// What this endpoint's PATH_ABANDON frame says.
    pub(super) error_code: TransportErrorCode,
    /// Whether to send the frame, and whether the peer has it.
    pub(super) is_pending: bool,
    pub(super) is_acked: bool,
    /// When to send the content of packets again that were not acknowledged.
    resend_at: Option<Instant>,
    /// When to forget the path; unset until the peer abandoned it too.
    until: Option<Instant>,
}

impl Connection {
    /// Notes that the current path works in both directions.
    pub(in crate::connection) fn on_path_works(&mut self) {
        if !core::mem::replace(&mut self.control.is_open, true) {
            let id = PathId(self.control.id);
            self.events.push_back(Event::Path(PathEvent::Opened { id }));
        }
    }

    /// The peer does not answer on the current path at all.
    pub(in crate::connection) fn on_path_failed(&mut self, now: Instant) {
        let id = self.control.id;
        if self.has_open_path_besides(id) {
            let code = if self.remote_ids.get(self.path.remote_id).is_some() {
                TransportErrorCode::PATH_UNSTABLE_OR_POOR
            } else {
                // The peer sent none to answer to.
                TransportErrorCode::NO_CID_AVAILABLE_FOR_PATH
            };
            self.close_path(now, id, code, false);
        } else if self.control.is_open {
            self.abandon(ConnectionError::TimedOut);
        } else {
            // The other paths ended meanwhile. Bad luck with the challenges is
            // no reason to give up the connection before its idle timeout.
            match self.random_u64() {
                Ok(data) => {
                    let pto = self.pto();
                    self.path.start_validation(now, data.to_ne_bytes(), pto);
                }
                Err(error) => self.fail(now, error),
            }
        }
    }

    pub(in crate::connection) fn has_open_path_besides(&self, id: u32) -> bool {
        self.open_views().any(|view| view.control.id != id)
    }

    /// Whether the connection could go on without an open path: another one is
    /// left, and one that works if this one does.
    pub(in crate::connection) fn can_do_without(&self, id: u32) -> bool {
        let works = |id| {
            self.open_views()
                .any(|view| view.control.id == id && view.control.is_open)
        };
        let must_work = works(id);
        let mut others = self.open_views().filter(|view| view.control.id != id);
        others.any(|view| view.control.is_open || !must_work)
    }

    /// The three probe timeouts of the slowest path that late packets get.
    fn linger(&self) -> Duration {
        self.largest_pto().saturating_mul(3)
    }

    /// Abandons a path or an unused path ID, or notes that the peer did too
    /// (RFC 10069 §3.4). There must be another open path; if it was the current
    /// one, another one is afterwards.
    pub(in crate::connection) fn close_path(
        &mut self,
        now: Instant,
        id: u32,
        error_code: TransportErrorCode,
        by_peer: bool,
    ) {
        let until = by_peer.then(|| now + self.linger());
        if self.control.id == id {
            let others = self.open_views().map(|view| view.control.id);
            let Some(next) = others.filter(|other| *other != id).min() else {
                return;
            };
            self.select(next);
        }
        let max_ack_delay = self.peer_max_ack_delay();
        let Some(multipath) = &mut self.multipath else {
            return;
        };
        let mut lane = multipath.lanes.get_mut(&id);
        let control = match &mut lane {
            Some(lane) => &mut lane.ids.control,
            None => match multipath.unused.get_mut(&id) {
                Some(ids) => &mut ids.control,
                None => return,
            },
        };
        if let Some(closing) = &mut control.closing {
            closing.until = closing.until.or(until);
            return;
        }
        let is_open = control.is_open;
        control.closing = Some(Closing {
            // The answer to the peer has nothing to add.
            error_code: if by_peer {
                TransportErrorCode::NO_ERROR
            } else {
                error_code
            },
            is_pending: true,
            is_acked: false,
            resend_at: None,
            until,
        });
        let Some(lane) = lane else {
            return;
        };
        // What is on its way may be acknowledged yet, unless the path seems to
        // be broken anyway.
        let is_broken = !is_open || lane.recovery.pto_count() > 0;
        let pto = lane.path.state.rtt.pto_base() + max_ack_delay;
        if let Some(closing) = &mut lane.ids.control.closing {
            closing.resend_at = Some(if is_broken { now } else { now + pto });
        }
        lane.path.challenge = None;
        lane.other = None;
        lane.owes_probe = false;
        lane.responses.clear();
        lane.paced_until = None;
        let id = PathId(id);
        self.events
            .push_back(Event::Path(PathEvent::Closed { id, error_code }));
    }

    /// Processes the PATH_ABANDON frames that arrived.
    pub(in crate::connection) fn on_abandoned(&mut self, now: Instant) {
        let Some(multipath) = &mut self.multipath else {
            return;
        };
        for (id, code) in core::mem::take(&mut multipath.abandoned) {
            let is_open = self.open_views().any(|view| view.control.id == id);
            if is_open && !self.has_open_path_besides(id) {
                // RFC 10069 §3.4: nothing is left to go on with.
                let code = TransportErrorCode::NO_VIABLE_PATH;
                let error = TransportError::new(code, "the peer abandoned the last path");
                self.fail(now, error);
                return;
            }
            self.close_path(now, id, code, true);
        }
    }

    /// When [`Self::end_paths`] has something to do.
    pub(in crate::connection) fn closing_deadline(&self) -> Option<Instant> {
        let multipath = self.multipath.as_ref()?;
        let lanes = multipath.lanes.values().map(|lane| &lane.ids.control);
        let controls = lanes.chain(multipath.unused.values().map(|ids| &ids.control));
        let closing = controls.filter_map(|control| control.closing.as_ref());
        let deadlines = closing.flat_map(|c| [c.resend_at, c.until.filter(|_| c.is_acked)]);
        deadlines.flatten().min()
    }

    /// Goes on with the end of abandoned paths.
    pub(in crate::connection) fn end_paths(&mut self, now: Instant) {
        if self.closing_deadline().is_none_or(|at| at > now) {
            return;
        }
        let Some(multipath) = &mut self.multipath else {
            return;
        };
        let mut lost = Vec::new();
        let mut ended = Vec::new();
        for lane in multipath.lanes.values_mut() {
            if let Some(closing) = &mut lane.ids.control.closing
                && closing.resend_at.take_if(|at| *at <= now).is_some()
            {
                lost.extend(lane.recovery.give_up(now));
            }
        }
        let lanes = multipath.lanes.values().map(|lane| &lane.ids);
        for ids in lanes.chain(multipath.unused.values()) {
            if let Some(closing) = &ids.control.closing
                && closing.is_acked
                && closing.until.is_some_and(|until| until <= now)
            {
                ended.push(ids.control.id);
            }
        }
        for id in &ended {
            let ids = match multipath.lanes.remove(id) {
                Some(mut lane) => {
                    // RFC 10069 §3.4.3: what is not acknowledged by now is lost.
                    lost.extend(lane.recovery.give_up(now));
                    self.protection.forget_path(*id);
                    #[cfg(feature = "receive-timestamps")]
                    self.receive_timestamps.forget_path(PathId(*id));
                    Some(lane.ids)
                }
                None => multipath.unused.remove(id),
            };
            if let Some(ids) = ids {
                let retired = ids.local.all().map(ToEndpoint::Retired);
                self.endpoint_events.extend(retired);
            }
            let id = u64::from(*id);
            multipath.closed.insert(id..id + 1);
            if let Some(max) = multipath.local_max.checked_add(1) {
                multipath.local_max = max;
                multipath.is_max_pending = true;
            }
        }
        self.on_lost_frames(Space::Data, &lost);
        if !ended.is_empty() {
            self.prepare_unused();
        }
    }
}
