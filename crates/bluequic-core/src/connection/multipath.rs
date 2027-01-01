//! Several paths at a time (RFC 10069).
//!
//! The rest of the connection works on one path, the current one, whose state
//! is in the fields of [`Connection`]. [`Lane`] is where the same fields wait
//! for other paths. [`Connection::select`] exchanges the two, so the code for
//! one path serves all of them. Whoever selects a path selects the first one
//! again at the end: between two calls from outside, that is the current one.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use super::path::{Addresses, Path, Spin};
use super::{ACTIVE_ID_LIMIT, Connection, Event, Role, ToEndpoint};
use super::{PathEvent, PathStatus};
use crate::cid::ConnectionId;
use crate::cid_state::{LocalIds, RemoteIds};
use crate::error::{TransportError, TransportErrorCode};
use crate::packet::InvariantHeader;
use crate::range_set::RangeSet;
use crate::recovery::{ReceivedPackets, Recovery, Space};
use crate::time::Instant;

mod closing;
mod frames;
mod schedule;

use closing::Closing;

/// More paths than this are of no use, and there are loops over all of them.
pub(crate) const MAX_PATHS: u32 = 64;

/// How many connection IDs a peer gets for a path that it may open: with the
/// first packet from there it gets more.
const UNUSED_ID_LIMIT: u64 = 1;

/// The sequence number of no connection ID: the path waits for one.
const NO_REMOTE_ID: u64 = u64::MAX;

/// What is known of a path ID besides connection IDs.
#[derive(Debug)]
pub(super) struct PathControl {
    pub(super) id: u32,
    /// Whether the path is known to work in both directions.
    pub(super) is_open: bool,
    pub(super) status: PathStatus,
    /// The sequence number of the last frame about `status`, zero if there was
    /// none, and whether to send it.
    status_sequence: u64,
    is_status_pending: bool,
    pub(super) peer_status: PathStatus,
    peer_sequence: Option<u64>,
    closing: Option<Closing>,
}

impl PathControl {
    pub(super) fn new(id: u32) -> Self {
        Self {
            id,
            is_open: false,
            status: PathStatus::Available,
            status_sequence: 0,
            is_status_pending: false,
            peer_status: PathStatus::Available,
            peer_sequence: None,
            closing: None,
        }
    }

    pub(super) fn is_closing(&self) -> bool {
        self.closing.is_some()
    }

    /// Changes what this endpoint prefers, and has the peer told.
    pub(super) fn set_status(&mut self, status: PathStatus) {
        self.status = status;
        self.status_sequence += 1;
        self.is_status_pending = true;
    }
}

/// What goes with a path ID, whether a path uses it or not.
#[derive(Debug)]
struct PathIds {
    control: PathControl,
    local: LocalIds,
    /// How many connection IDs the endpoint was asked for.
    requested: usize,
    remote: RemoteIds,
}

impl PathIds {
    fn new(id: u32) -> Self {
        Self {
            control: PathControl::new(id),
            local: LocalIds::unused(UNUSED_ID_LIMIT),
            requested: 0,
            remote: RemoteIds::unused(ACTIVE_ID_LIMIT),
        }
    }

    fn as_mut(&mut self) -> IdsMut<'_> {
        IdsMut {
            control: &mut self.control,
            local: &mut self.local,
            requested: &mut self.requested,
            remote: &mut self.remote,
        }
    }
}

/// [`PathIds`] wherever they are.
struct IdsMut<'a> {
    control: &'a mut PathControl,
    local: &'a mut LocalIds,
    requested: &'a mut usize,
    remote: &'a mut RemoteIds,
}

/// A path that is not the current one. The fields mean the same as in
/// [`Connection`].
#[derive(Debug)]
pub(super) struct Lane {
    ids: PathIds,
    path: Path,
    other: Option<Path>,
    responses: VecDeque<(Addresses, [u8; 8])>,
    used_local_id: ConnectionId,
    unseen_ids: usize,
    owes_probe: bool,
    received: ReceivedPackets,
    recovery: Recovery,
    skip_at: u64,
    ack_only: u32,
    paced_until: Option<Instant>,
    #[cfg(feature = "ack-frequency")]
    acks_generation: u64,
}

/// What timers and the choice of a path need to know of a path, be it the
/// current one or not.
#[derive(Clone, Copy)]
pub(super) struct LaneView<'a> {
    pub(super) control: &'a PathControl,
    pub(super) path: &'a Path,
    pub(super) other: Option<&'a Path>,
    pub(super) remote_ids: &'a RemoteIds,
    pub(super) received: &'a ReceivedPackets,
    pub(super) recovery: &'a Recovery,
    pub(super) paced_until: Option<Instant>,
}

impl Lane {
    fn view(&self) -> LaneView<'_> {
        LaneView {
            control: &self.ids.control,
            path: &self.path,
            other: self.other.as_ref(),
            remote_ids: &self.ids.remote,
            received: &self.received,
            recovery: &self.recovery,
            paced_until: self.paced_until,
        }
    }
}

/// What a connection with multiple paths has besides the current path.
#[derive(Debug)]
pub(super) struct Multipath {
    /// The other paths, also those that are abandoned but not forgotten.
    lanes: BTreeMap<u32, Box<Lane>>,
    /// Path IDs that no path uses yet.
    unused: BTreeMap<u32, PathIds>,
    /// Path IDs that are used up.
    closed: RangeSet,
    /// The highest path ID that this endpoint permits, and whether to tell.
    local_max: u32,
    is_max_pending: bool,
    /// The highest one that the peer permits.
    peer_max: u32,
    /// What kept this endpoint from opening a path, if the peer should know.
    blocked: Option<Blocked>,
    /// The PATH_ABANDON frames of the datagram that is being processed.
    abandoned: Vec<(u32, TransportErrorCode)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Blocked {
    /// By `peer_max`.
    PathId,
    /// By the lack of connection IDs for this path ID.
    ConnectionIds(u32),
}

/// What a path ID that is not used up stands for.
enum Known {
    /// A path, which may be abandoned.
    Path,
    Unused,
}

impl Connection {
    /// Prepares for further paths if both sides support them. The handshake is
    /// complete.
    pub(super) fn start_multipath(&mut self) {
        let (Some(local_max), Some(peer_max)) =
            (self.local_max_path_id, self.peer.initial_max_path_id)
        else {
            return;
        };
        self.multipath = Some(Box::new(Multipath {
            lanes: BTreeMap::new(),
            unused: BTreeMap::new(),
            closed: RangeSet::new(),
            local_max,
            is_max_pending: false,
            peer_max,
            blocked: None,
            abandoned: Vec::new(),
        }));
        self.prepare_unused();
    }

    /// The current path.
    pub(super) fn view(&self) -> LaneView<'_> {
        LaneView {
            control: &self.control,
            path: &self.path,
            other: self.other.as_ref(),
            remote_ids: &self.remote_ids,
            received: &self.spaces[Space::Data as usize].received,
            recovery: &self.recovery,
            paced_until: self.paced_until,
        }
    }

    /// All paths, also those that are abandoned. The current one comes first,
    /// the others by ascending ID.
    pub(super) fn views(&self) -> impl Iterator<Item = LaneView<'_>> + '_ {
        let lanes = self.multipath.iter().flat_map(|m| m.lanes.values());
        core::iter::once(self.view()).chain(lanes.map(|lane| lane.view()))
    }

    /// The addresses in use, with those that are only probed.
    pub(super) fn all_paths_mut(&mut self) -> impl Iterator<Item = &mut Path> {
        let lanes = self.multipath.iter_mut().flat_map(|m| m.lanes.values_mut());
        let lanes = lanes.flat_map(|lane| core::iter::once(&mut lane.path).chain(&mut lane.other));
        let current = core::iter::once(&mut self.path).chain(&mut self.other);
        current.chain(lanes)
    }

    /// The paths that are not abandoned.
    pub(super) fn open_views(&self) -> impl Iterator<Item = LaneView<'_>> + '_ {
        self.views().filter(|view| !view.control.is_closing())
    }

    /// Makes another path the current one. Returns false if there is none with
    /// this ID.
    pub(super) fn select(&mut self, id: u32) -> bool {
        if self.control.id == id {
            return true;
        }
        let Some(multipath) = &mut self.multipath else {
            return false;
        };
        let Some(mut lane) = multipath.lanes.remove(&id) else {
            return false;
        };
        let old = self.control.id;
        let Lane {
            ids:
                PathIds {
                    control,
                    local,
                    requested,
                    remote,
                },
            path,
            other,
            responses,
            used_local_id,
            unseen_ids,
            owes_probe,
            received,
            recovery,
            skip_at,
            ack_only,
            paced_until,
            #[cfg(feature = "ack-frequency")]
            acks_generation,
        } = &mut *lane;
        core::mem::swap(&mut self.control, control);
        core::mem::swap(&mut self.local_ids, local);
        core::mem::swap(&mut self.requested_ids, requested);
        core::mem::swap(&mut self.remote_ids, remote);
        core::mem::swap(&mut self.path, path);
        core::mem::swap(&mut self.other, other);
        core::mem::swap(&mut self.responses, responses);
        core::mem::swap(&mut self.used_local_id, used_local_id);
        core::mem::swap(&mut self.unseen_ids, unseen_ids);
        core::mem::swap(&mut self.owes_probe, owes_probe);
        let space = &mut self.spaces[Space::Data as usize];
        core::mem::swap(&mut space.received, received);
        core::mem::swap(&mut self.recovery, recovery);
        core::mem::swap(&mut self.skip_at, skip_at);
        core::mem::swap(&mut self.ack_only, ack_only);
        core::mem::swap(&mut self.paced_until, paced_until);
        #[cfg(feature = "ack-frequency")]
        core::mem::swap(&mut self.acks_generation, acks_generation);
        multipath.lanes.insert(old, lane);
        true
    }

    /// Makes the open path with the lowest ID the current one.
    pub(super) fn select_first(&mut self) {
        if self.multipath.is_none() {
            return;
        }
        if let Some(id) = self.open_views().map(|view| view.control.id).min() {
            self.select(id);
        }
    }

    /// Does something with another path as the current one, if there is such a
    /// path. `f` must not abandon any.
    pub(super) fn with_path<R>(&mut self, id: u32, f: impl FnOnce(&mut Self) -> R) -> Option<R> {
        let current = self.control.id;
        if !self.select(id) {
            return None;
        }
        let result = f(self);
        self.select(current);
        Some(result)
    }

    /// Finds out what a Path Identifier in a frame of the peer stands for;
    /// `None` if it is used up. A frame that is about a path ID creates the
    /// state for it.
    fn know_path(&mut self, id: u64) -> Result<Option<(u32, Known)>, TransportError> {
        let current = self.control.id;
        let Some(multipath) = &mut self.multipath else {
            return Ok(None);
        };
        let id = match u32::try_from(id) {
            Ok(id) if id <= multipath.local_max => id,
            _ => {
                return Err(TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "path ID above the limit",
                ));
            }
        };
        Ok(if multipath.closed.contains(id.into()) {
            None
        } else if id == current || multipath.lanes.contains_key(&id) {
            Some((id, Known::Path))
        } else {
            multipath
                .unused
                .entry(id)
                .or_insert_with(|| PathIds::new(id));
            Some((id, Known::Unused))
        })
    }

    /// The connection IDs of a path ID.
    fn ids_mut(&mut self, id: u32) -> Option<IdsMut<'_>> {
        if id == self.control.id {
            return Some(self.current_ids());
        }
        let multipath = self.multipath.as_mut()?;
        let lane = multipath.lanes.get_mut(&id).map(|lane| &mut lane.ids);
        let ids = lane.or_else(|| multipath.unused.get_mut(&id));
        ids.map(PathIds::as_mut)
    }

    fn current_ids(&mut self) -> IdsMut<'_> {
        IdsMut {
            control: &mut self.control,
            local: &mut self.local_ids,
            requested: &mut self.requested_ids,
            remote: &mut self.remote_ids,
        }
    }

    /// The connection IDs of all path IDs that are not used up.
    fn all_ids(&mut self) -> impl Iterator<Item = IdsMut<'_>> {
        let current = IdsMut {
            control: &mut self.control,
            local: &mut self.local_ids,
            requested: &mut self.requested_ids,
            remote: &mut self.remote_ids,
        };
        let others = self.multipath.iter_mut().flat_map(|multipath| {
            let lanes = multipath.lanes.values_mut().map(|lane| &mut lane.ids);
            lanes.chain(multipath.unused.values_mut())
        });
        core::iter::once(current).chain(others.map(PathIds::as_mut))
    }

    /// Creates the state for all path IDs that a path may use now. The peer
    /// needs connection IDs for each of them (RFC 10069 §3.2.1).
    fn prepare_unused(&mut self) {
        let current = self.control.id;
        let Some(multipath) = &mut self.multipath else {
            return;
        };
        // At most `MAX_PATHS` are not used up.
        let max = multipath.local_max.min(multipath.peer_max);
        let mut next = Some(0);
        while let Some(id) = next.filter(|id| *id <= max) {
            let used_up = u64::from(id)..u64::from(id) + 1;
            if let Some(range) = multipath.closed.overlapping(used_up).next() {
                next = u32::try_from(range.end).ok();
                continue;
            }
            if id != current && !multipath.lanes.contains_key(&id) {
                multipath
                    .unused
                    .entry(id)
                    .or_insert_with(|| PathIds::new(id));
            }
            next = id.checked_add(1);
        }
        self.request_ids();
    }

    /// Asks the endpoint for the connection IDs that the peer has room for.
    pub(super) fn request_ids(&mut self) {
        let max = self.multipath.as_ref().map(|m| m.local_max.min(m.peer_max));
        let mut events = Vec::new();
        for ids in self.all_ids() {
            let path = ids.control.id;
            // Path 0 is there without any limit.
            if ids.control.is_closing() || path > max.unwrap_or(0) {
                continue;
            }
            let wanted = ids.local.wanted().saturating_sub(*ids.requested);
            if wanted == 0 {
                continue;
            }
            *ids.requested += wanted;
            events.push(ToEndpoint::NeedIds {
                path,
                count: wanted,
                // For a path that is not in use, none is urgent.
                has_any: ids.local.has_current() || !ids.control.is_open,
            });
        }
        self.endpoint_events.extend(events);
    }

    /// Takes connection IDs from the endpoint for the peer.
    pub(super) fn on_new_ids(
        &mut self,
        path: u32,
        requested: usize,
        new: &[(ConnectionId, crate::cid::ResetToken)],
    ) {
        match self.ids_mut(path) {
            Some(ids) if !ids.control.is_closing() => {
                *ids.requested = ids.requested.saturating_sub(requested);
                ids.local.issue(new);
            }
            // The path is gone, and so nobody will use them.
            _ => {
                let retired = new.iter().map(|(id, _)| ToEndpoint::Retired(*id));
                self.endpoint_events.extend(retired);
            }
        }
    }

    /// Has the peer replace the connection IDs of all paths.
    pub(super) fn renew_ids(&mut self) {
        for ids in self.all_ids() {
            ids.local.renew();
        }
        self.request_ids();
    }

    /// The path IDs that no path uses yet, for tests.
    #[cfg(all(test, feature = "testing"))]
    pub(super) fn unused_path_ids(&self) -> Vec<u32> {
        let unused = self.multipath.iter().flat_map(|m| m.unused.keys());
        unused.copied().collect()
    }

    /// Selects the path that a datagram is for. If it belongs to a path ID that
    /// no path uses yet, this creates the path, and returns true in `Ok`.
    ///
    /// Returns an error for a datagram that belongs to no path.
    pub(super) fn select_for(
        &mut self,
        datagram: &[u8],
        addresses: Addresses,
    ) -> Result<bool, NoPath> {
        let Some(multipath) = &self.multipath else {
            return Ok(false);
        };
        let id_len = self.endpoint.connection_id_len;
        let dst_id = match InvariantHeader::parse(datagram) {
            Ok(InvariantHeader::Short { rest }) => rest.get(..id_len).ok_or(NoPath)?,
            // Only the handshake has long headers.
            Ok(InvariantHeader::Long { .. }) => {
                return if self.select(0) {
                    Ok(false)
                } else {
                    Err(NoPath)
                };
            }
            Err(_) => return Err(NoPath),
        };
        if self.local_ids.contains(dst_id) {
            return Ok(false);
        }
        let mut lanes = multipath.lanes.iter();
        if let Some((id, _)) = lanes.find(|(_, lane)| lane.ids.local.contains(dst_id)) {
            let id = *id;
            self.select(id);
            return Ok(false);
        }
        let mut unused = multipath.unused.iter();
        let is_it = |ids: &PathIds| !ids.control.is_closing() && ids.local.contains(dst_id);
        let id = unused.find(|(_, ids)| is_it(ids)).map(|(id, _)| *id);
        // Only clients open paths, and only where they may move to.
        let id = id.filter(|_| self.side.is_server() && !self.is_closed());
        let id = id.filter(|_| self.accepts_from(&addresses)).ok_or(NoPath)?;
        let path = self.new_path(addresses, NO_REMOTE_ID, false);
        self.add_lane(id, path).map_err(|_| NoPath)?;
        self.select(id);
        Ok(true)
    }

    /// Turns an unused path ID into a path.
    fn add_lane(&mut self, id: u32, path: Path) -> Result<(), TransportError> {
        let random = self.random_u64()?;
        if let Some(multipath) = &mut self.multipath
            && let Some(ids) = multipath.unused.remove(&id)
        {
            let lane = Lane {
                ids,
                // The validation asked for an acknowledgment already.
                #[cfg(feature = "ack-frequency")]
                acks_generation: path.state.generation,
                path,
                other: None,
                responses: VecDeque::new(),
                used_local_id: ConnectionId::EMPTY,
                unseen_ids: 0,
                owes_probe: false,
                received: ReceivedPackets::default(),
                recovery: Recovery::default(),
                skip_at: 1 + random % 64,
                ack_only: 0,
                paced_until: None,
            };
            multipath.lanes.insert(id, Box::new(lane));
        }
        #[cfg(feature = "receive-timestamps")]
        {
            let reporter = self.new_reporter();
            if let Some(received) = self.received_mut(id) {
                received.reporter = reporter;
            }
        }
        Ok(())
    }

    /// Takes back [`Self::select_for`]: nothing in the datagram was genuine.
    pub(super) fn undo_path(&mut self) {
        let id = self.control.id;
        let next = self.open_views().map(|view| view.control.id);
        let Some(next) = next.filter(|next| *next != id).min() else {
            return;
        };
        self.select(next);
        if let Some(multipath) = &mut self.multipath
            && let Some(lane) = multipath.lanes.remove(&id)
        {
            multipath.unused.insert(id, lane.ids);
        }
    }

    /// The client opened the current path: use it too, once it is validated
    /// (RFC 10069 §3.1).
    pub(super) fn join_path(&mut self, now: Instant) -> Result<(), TransportError> {
        let limit = self.peer.active_connection_id_limit;
        self.local_ids.set_limit(limit);
        self.request_ids();
        // Without a connection ID the answer waits for one.
        self.replace_ids()?;
        let data = self.random_u64()?.to_ne_bytes();
        self.path.start_validation(now, data, self.pto());
        Ok(())
    }

    /// The path ID for the next path that this client opens. If there is none
    /// now, says whether that is for want of connection IDs.
    pub(super) fn next_path_id(&self) -> Result<u32, bool> {
        let Some(multipath) = &self.multipath else {
            return Err(false);
        };
        let max = multipath.local_max.min(multipath.peer_max);
        let mut usable = multipath.unused.range(..=max);
        let mut is_any = false;
        usable
            .find(|(_, ids)| {
                is_any |= !ids.control.is_closing();
                !ids.control.is_closing() && ids.local.has_sent() && ids.remote.has_unused()
            })
            .map(|(id, _)| *id)
            .ok_or(is_any)
    }

    /// Notes that the application wants a path that is not possible now, and
    /// tells the peer if that is up to it.
    pub(super) fn want_path(&mut self) {
        self.wants_path = true;
        let Some(multipath) = &mut self.multipath else {
            return;
        };
        let max = multipath.local_max.min(multipath.peer_max);
        let mut unused = multipath.unused.range(..=max);
        let first = unused.find(|(_, ids)| !ids.control.is_closing());
        multipath.blocked = match first {
            Some((id, ids)) if !ids.remote.has_unused() => Some(Blocked::ConnectionIds(*id)),
            Some(_) => None,
            None => (multipath.peer_max < multipath.local_max).then_some(Blocked::PathId),
        };
    }

    /// Tells the application when it can try again to open a path.
    pub(super) fn check_wanted_path(&mut self) {
        let is_possible = self.wants_path
            && self.is_confirmed
            && (self.multipath.is_none() || self.next_path_id().is_ok());
        if is_possible && !self.is_closed() {
            self.wants_path = false;
            self.events.push_back(Event::Path(PathEvent::Available));
        }
    }

    /// Starts a path of this client. `id` is from [`Self::next_path_id`].
    pub(super) fn start_path(
        &mut self,
        now: Instant,
        id: u32,
        addresses: Addresses,
    ) -> Result<(), TransportError> {
        let (random, data) = (self.random_u64()?, self.random_u64()?);
        let path = self.new_path(addresses, NO_REMOTE_ID, true);
        self.add_lane(id, path)?;
        let limit = self.peer.active_connection_id_limit;
        self.with_path(id, |connection| {
            if let Some(remote) = connection.remote_ids.take() {
                connection.path.remote_id = remote.sequence;
            }
            connection.path.spin = Spin::new(&connection.config, random);
            connection.local_ids.set_limit(limit);
            let pto = connection.pto();
            connection
                .path
                .start_validation(now, data.to_ne_bytes(), pto);
        });
        self.request_ids();
        Ok(())
    }

    /// Whether a client may open a path to this address (RFC 10069 §2.2).
    pub(super) fn may_open_to(&self, remote: core::net::SocketAddr) -> bool {
        match &self.role {
            Role::Client { first_remote, .. } => {
                !(self.peer.disable_active_migration && remote == *first_remote)
            }
            Role::Server { .. } => false,
        }
    }
}

/// A datagram belongs to no path.
#[derive(Debug)]
pub(super) struct NoPath;
