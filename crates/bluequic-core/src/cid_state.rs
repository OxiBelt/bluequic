//! The connection IDs of a connection (RFC 9000 §5.1).
//!
//! Each side issues connection IDs for the other to put into packets.
//! [`LocalIds`] are those this endpoint issued, [`RemoteIds`] those the peer
//! did.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::cid::{ConnectionId, ResetToken};
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{Frame, NewConnectionId, PathFrame, SentFrame, ty};
use crate::range_set::RangeSet;

fn violation(reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::PROTOCOL_VIOLATION, reason)
}

/// A connection ID this endpoint issued.
#[derive(Clone, Copy, Debug)]
struct LocalId {
    id: ConnectionId,
    token: ResetToken,
    /// What its NEW_CONNECTION_ID frame has the peer retire.
    retire_prior_to: u64,
}

/// The connection IDs this endpoint issued and the peer did not retire.
#[derive(Debug)]
pub(crate) struct LocalIds {
    active: BTreeMap<u64, LocalId>,
    next_sequence: u64,
    /// Those below this sequence number are to be replaced.
    outdated: u64,
    /// Whether to replace all once more when the peer retired those.
    renew_again: bool,
    /// The peer cannot know of this sequence number and those above.
    first_unsent: u64,
    /// How many the peer stores.
    limit: usize,
    /// The sequence numbers to put into NEW_CONNECTION_ID frames.
    pending: BTreeSet<u64>,
    /// Those that the peer acknowledged and did not use yet, as far as this
    /// endpoint heard, without those that it was told to retire.
    spare: BTreeSet<u64>,
    /// The highest sequence number that the peer used.
    last_used: u64,
    /// The peer was told to retire those below this sequence number.
    withdrawn: u64,
}

impl LocalIds {
    /// More connection IDs than this are of no use to a peer.
    const MAX_ACTIVE: u64 = 8;

    /// Starts with the connection ID of the handshake. The token matters only
    /// if the endpoint puts it into its transport parameters.
    pub(crate) fn new(handshake_id: ConnectionId, token: ResetToken) -> Self {
        Self {
            active: BTreeMap::from([(
                0,
                LocalId {
                    id: handshake_id,
                    token,
                    retire_prior_to: 0,
                },
            )]),
            next_sequence: 1,
            outdated: 0,
            renew_again: false,
            first_unsent: 1,
            limit: 1,
            pending: BTreeSet::new(),
            spare: BTreeSet::new(),
            last_used: 0,
            withdrawn: 0,
        }
    }

    /// Starts without any, for a path ID that no path uses yet.
    pub(crate) fn unused(limit: u64) -> Self {
        let mut ids = Self {
            active: BTreeMap::new(),
            next_sequence: 0,
            outdated: 0,
            renew_again: false,
            first_unsent: 0,
            limit: 0,
            pending: BTreeSet::new(),
            spare: BTreeSet::new(),
            // The first one is for the path itself.
            last_used: 0,
            withdrawn: 0,
        };
        ids.set_limit(limit);
        ids
    }

    /// Whether the peer may send packets to this connection ID.
    pub(crate) fn contains(&self, id: &[u8]) -> bool {
        self.active.values().any(|local| local.id.as_slice() == id)
    }

    /// All that the peer did not retire.
    pub(crate) fn all(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.active.values().map(|local| local.id)
    }

    /// The sequence number of the next one.
    pub(crate) fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Whether the peer may know of one that it can use.
    pub(crate) fn has_sent(&self) -> bool {
        self.active.range(..self.first_unsent).next().is_some()
    }

    /// Whether the endpoint uses zero-length connection IDs, of which there is
    /// only one.
    fn is_zero_length(&self) -> bool {
        self.active.values().any(|local| local.id.is_empty())
    }

    /// Applies the peer's `active_connection_id_limit`.
    pub(crate) fn set_limit(&mut self, limit: u64) {
        self.limit = limit.min(Self::MAX_ACTIVE) as usize;
    }

    /// How many connection IDs to issue now.
    pub(crate) fn wanted(&self) -> usize {
        if self.is_zero_length() {
            return 0;
        }
        self.limit.saturating_sub(self.current().count())
    }

    /// The sequence numbers of those that are not to be replaced.
    fn current(&self) -> impl Iterator<Item = u64> + '_ {
        self.active.range(self.outdated..).map(|(seq, _)| *seq)
    }

    /// Whether the peer has a connection ID that it can keep.
    pub(crate) fn has_current(&self) -> bool {
        self.current().next().is_some()
    }

    /// Has the peer replace all connection IDs, once there are new ones.
    pub(crate) fn renew(&mut self) {
        if self.is_zero_length() {
            return;
        }
        // One exchange at a time, or a peer that retires nothing would make
        // this endpoint keep ever more (RFC 9000 §5.1.2).
        self.renew_again = self.active.range(..self.outdated).next().is_some();
        if !self.renew_again {
            self.outdated = self.next_sequence;
        }
    }

    /// Adds connection IDs and has them sent to the peer.
    pub(crate) fn issue(&mut self, ids: &[(ConnectionId, ResetToken)]) {
        let is_replacement = !self.has_current();
        for (index, (id, token)) in ids.iter().enumerate() {
            // One old connection ID for each new one: a peer may give up paths
            // that lose theirs and find no other at once (QUIC-LB §6.2).
            let mut outdated = self.active.range(..self.outdated).map(|(seq, _)| *seq);
            let retire_prior_to = match outdated.nth(index) {
                Some(sequence) if is_replacement && index + 1 < ids.len() => sequence + 1,
                _ => self.outdated,
            };
            self.pending.insert(self.next_sequence);
            self.withdrawn = retire_prior_to;
            self.spare = self.spare.split_off(&self.withdrawn);
            self.add(*id, *token, retire_prior_to);
        }
    }

    /// Adds the connection ID that the transport parameter
    /// `preferred_address` carries.
    pub(crate) fn issue_preferred(&mut self, id: ConnectionId, token: ResetToken) {
        debug_assert_eq!(self.next_sequence, 1);
        self.add(id, token, 0);
        self.first_unsent = self.next_sequence;
    }

    fn add(&mut self, id: ConnectionId, token: ResetToken, retire_prior_to: u64) {
        let local = LocalId {
            id,
            token,
            retire_prior_to,
        };
        self.active.insert(self.next_sequence, local);
        self.next_sequence += 1;
    }

    /// Processes RETIRE_CONNECTION_ID in a packet sent to `packet_id`, and
    /// returns the connection ID to forget.
    pub(crate) fn on_retire(
        &mut self,
        sequence: u64,
        packet_id: &ConnectionId,
    ) -> Result<Option<ConnectionId>, TransportError> {
        let error = |reason| Err(violation(reason).with_frame_type(ty::RETIRE_CONNECTION_ID));
        if self.is_zero_length() {
            return error("retired a zero-length connection ID");
        }
        if sequence >= self.first_unsent {
            return error("retired a connection ID that was not issued");
        }
        match self.active.get(&sequence) {
            Some(local) if local.id == *packet_id => {
                error("retired the connection ID of the packet itself")
            }
            _ => {
                self.pending.remove(&sequence);
                self.spare.remove(&sequence);
                let retired = self.active.remove(&sequence).map(|local| local.id);
                if self.renew_again {
                    self.renew();
                }
                Ok(retired)
            }
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Writes the frames that are pending. With a `path`, they are those of
    /// multiple paths and name it (RFC 10069 §3.2).
    pub(crate) fn write_frames(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        path: Option<u32>,
        sent: &mut Vec<SentFrame>,
    ) {
        while let Some(sequence) = self.pending.first().copied() {
            if let Some(local) = self.active.get(&sequence) {
                let new = NewConnectionId {
                    sequence,
                    retire_prior_to: local.retire_prior_to,
                    id: local.id,
                    reset_token: local.token,
                };
                let frame = match path.map(u64::from) {
                    Some(path) => Frame::Multipath(PathFrame::NewConnectionId { path, new }),
                    None => Frame::NewConnectionId(new),
                };
                if !frame.write_within(out, limit) {
                    return;
                }
                let path = path.unwrap_or(0);
                sent.push(SentFrame::NewConnectionId { path, sequence });
                self.first_unsent = self.first_unsent.max(sequence + 1);
            }
            self.pending.pop_first();
        }
    }

    /// Notes that the peer knows a connection ID.
    pub(crate) fn on_ack(&mut self, sequence: u64) {
        self.pending.remove(&sequence);
        // Peers should use them in order. One that does not makes this too low,
        // and the client waits longer before it moves.
        if sequence > self.last_used
            && sequence >= self.withdrawn
            && self.active.contains_key(&sequence)
        {
            self.spare.insert(sequence);
        }
    }

    /// Notes that the peer sent a packet to this connection ID. Returns
    /// whether that is newer than those it used before.
    pub(crate) fn on_used(&mut self, id: &ConnectionId) -> bool {
        let mut newer = self.active.range(self.last_used + 1..);
        let Some((&sequence, _)) = newer.find(|(_, local)| local.id == *id) else {
            return false;
        };
        self.last_used = sequence;
        self.spare = self.spare.split_off(&(sequence + 1));
        true
    }

    /// Whether the peer can take more than this many connection IDs for new
    /// paths. With a zero-length one, every path uses that.
    pub(crate) fn has_spare(&self, more_than: usize) -> bool {
        // If it has to give up the one it uses, the next one replaces that.
        let is_replacing = self.last_used < self.withdrawn;
        self.is_zero_length() || self.spare.len() > more_than + usize::from(is_replacing)
    }

    /// Has a lost NEW_CONNECTION_ID frame sent again.
    pub(crate) fn on_loss(&mut self, sequence: u64) {
        if self.active.contains_key(&sequence) {
            self.pending.insert(sequence);
        }
    }
}

/// A connection ID from the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RemoteId {
    pub(crate) sequence: u64,
    pub(crate) id: ConnectionId,
    /// Absent for the first one until the server's transport parameters
    /// arrive, and on a server.
    pub(crate) token: Option<ResetToken>,
}

/// The connection IDs the peer issued and this endpoint did not retire.
#[derive(Debug)]
pub(crate) struct RemoteIds {
    /// Those no path uses.
    unused: BTreeMap<u64, (ConnectionId, ResetToken)>,
    /// Those that paths use.
    used: BTreeMap<u64, RemoteId>,
    /// This endpoint's `active_connection_id_limit`.
    limit: usize,
    retire_prior_to: u64,
    /// What this endpoint retired from `retire_prior_to` on.
    retired: RangeSet,
    /// The sequence numbers to put into RETIRE_CONNECTION_ID frames, and those
    /// in frames that are not acknowledged.
    pending: BTreeSet<u64>,
    unacknowledged: BTreeSet<u64>,
}

impl RemoteIds {
    /// Starts with the peer's connection ID of the handshake, in use.
    pub(crate) fn new(handshake_id: ConnectionId, limit: usize) -> Self {
        let first = RemoteId {
            sequence: 0,
            id: handshake_id,
            token: None,
        };
        Self {
            unused: BTreeMap::new(),
            used: BTreeMap::from([(0, first)]),
            limit,
            retire_prior_to: 0,
            retired: RangeSet::new(),
            pending: BTreeSet::new(),
            unacknowledged: BTreeSet::new(),
        }
    }

    /// Starts without any, for a path ID that no path uses yet.
    pub(crate) fn unused(limit: usize) -> Self {
        Self {
            unused: BTreeMap::new(),
            used: BTreeMap::new(),
            limit,
            retire_prior_to: 0,
            retired: RangeSet::new(),
            pending: BTreeSet::new(),
            unacknowledged: BTreeSet::new(),
        }
    }

    /// How many were never used.
    pub(crate) fn unused_count(&self) -> usize {
        self.unused.len()
    }

    /// Whether [`Self::take`] has one to give.
    pub(crate) fn has_unused(&self) -> bool {
        !self.unused.is_empty() || self.is_zero_length()
    }

    /// The sequence number after the highest one that arrived.
    pub(crate) fn next_sequence(&self) -> u64 {
        let known = self.known().map(|(sequence, ..)| sequence + 1).max();
        known.unwrap_or(0).max(self.retire_prior_to)
    }

    /// The connection ID with this sequence number, if a path uses it.
    pub(crate) fn get(&self, sequence: u64) -> Option<&RemoteId> {
        self.used.get(&sequence)
    }

    /// Whether the peer takes packets without a connection ID.
    pub(crate) fn is_zero_length(&self) -> bool {
        self.used.values().any(|remote| remote.id.is_empty())
    }

    /// Replaces the first connection ID by the one the peer chose, which the
    /// handshake reveals.
    pub(crate) fn set_handshake_id(&mut self, id: ConnectionId) {
        if let Some(first) = self.used.get_mut(&0) {
            first.id = id;
        }
    }

    /// Sets the token of the first connection ID from the server's transport
    /// parameters.
    pub(crate) fn set_handshake_token(&mut self, token: ResetToken) {
        if let Some(first) = self.used.get_mut(&0) {
            first.token = Some(token);
        }
    }

    /// Adds the connection ID of the transport parameter `preferred_address`.
    pub(crate) fn add_preferred(&mut self, id: ConnectionId, token: ResetToken) {
        self.unused.insert(1, (id, token));
    }

    /// Takes a connection ID for a path. With a zero-length one, every path
    /// uses that.
    pub(crate) fn take(&mut self) -> Option<RemoteId> {
        if let Some(zero) = self.used.values().find(|remote| remote.id.is_empty()) {
            return Some(*zero);
        }
        let (sequence, (id, token)) = self.unused.pop_first()?;
        let remote = RemoteId {
            sequence,
            id,
            token: Some(token),
        };
        self.used.insert(sequence, remote);
        Some(remote)
    }

    /// Retires a connection ID that a path used.
    pub(crate) fn retire(&mut self, sequence: u64) {
        if self.is_zero_length() || self.used.remove(&sequence).is_none() {
            return;
        }
        self.pending.insert(sequence);
        if sequence >= self.retire_prior_to {
            self.retired.insert(sequence..sequence + 1);
        }
    }

    /// Processes NEW_CONNECTION_ID. Paths may need another connection ID then:
    /// [`Self::get`] does not find those that the peer withdrew.
    pub(crate) fn on_new(&mut self, frame: &NewConnectionId) -> Result<(), TransportError> {
        self.process_new(frame)
            .map_err(|error| error.with_frame_type(ty::NEW_CONNECTION_ID))
    }

    fn process_new(&mut self, frame: &NewConnectionId) -> Result<(), TransportError> {
        if self.is_zero_length() {
            return Err(violation("new connection ID in place of a zero-length one"));
        }
        let new = (frame.sequence, frame.id, frame.reset_token);
        for (sequence, id, token) in self.known() {
            // A token is not known for the connection ID of a client.
            let is_same = sequence == new.0 && id == new.1 && token.is_none_or(|t| t == new.2);
            if !is_same && (sequence == new.0 || id == new.1 || token == Some(new.2)) {
                return Err(violation("connection ID issued twice with differences"));
            }
        }

        if frame.retire_prior_to > self.retire_prior_to {
            self.retire_prior_to = frame.retire_prior_to;
            self.retired.remove(0..self.retire_prior_to);
            let kept = self.unused.split_off(&self.retire_prior_to);
            let unused = core::mem::replace(&mut self.unused, kept);
            self.pending.extend(unused.into_keys());
            let kept = self.used.split_off(&self.retire_prior_to);
            let used = core::mem::replace(&mut self.used, kept);
            self.pending.extend(used.into_keys());
        }

        if frame.sequence < self.retire_prior_to {
            // Retired before it arrived. The peer may repeat the frame, and so
            // does the answer then.
            if !self.unacknowledged.contains(&frame.sequence) {
                self.pending.insert(frame.sequence);
            }
        } else if !self.retired.contains(frame.sequence) && !self.used.contains_key(&frame.sequence)
        {
            self.unused
                .insert(frame.sequence, (frame.id, frame.reset_token));
        }

        let limit_error = |reason| {
            let code = TransportErrorCode::CONNECTION_ID_LIMIT_ERROR;
            Err(TransportError::new(code, reason))
        };
        if self.unused.len() + self.used.len() > self.limit {
            return limit_error("more connection IDs than the limit");
        }
        // Twice the limit is the least to allow (RFC 9000 §5.1.2).
        if self.pending.len() + self.unacknowledged.len() > 4 * self.limit {
            return limit_error("too many connection IDs to retire");
        }
        // Sequence numbers have no gaps, and what is missing between retired
        // ones counts toward the limit until it arrives.
        if self.retired.range_count() > 2 * self.limit {
            return limit_error("too many sequence numbers left out");
        }
        Ok(())
    }

    pub(crate) fn known(
        &self,
    ) -> impl Iterator<Item = (u64, ConnectionId, Option<ResetToken>)> + '_ {
        let unused = self.unused.iter();
        let unused = unused.map(|(sequence, (id, token))| (*sequence, *id, Some(*token)));
        let used = self.used.values();
        unused.chain(used.map(|remote| (remote.sequence, remote.id, remote.token)))
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Writes the frames that are pending, as [`LocalIds::write_frames`] does.
    pub(crate) fn write_frames(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        path: Option<u32>,
        sent: &mut Vec<SentFrame>,
    ) {
        while let Some(sequence) = self.pending.first().copied() {
            let frame = match path.map(u64::from) {
                Some(path) => Frame::Multipath(PathFrame::RetireConnectionId { path, sequence }),
                None => Frame::RetireConnectionId { sequence },
            };
            if !frame.write_within(out, limit) {
                return;
            }
            let path = path.unwrap_or(0);
            sent.push(SentFrame::RetireConnectionId { path, sequence });
            self.pending.pop_first();
            self.unacknowledged.insert(sequence);
        }
    }

    /// Notes that the peer knows of a retirement.
    pub(crate) fn on_ack(&mut self, sequence: u64) {
        self.unacknowledged.remove(&sequence);
        self.pending.remove(&sequence);
    }

    /// Has a lost RETIRE_CONNECTION_ID frame sent again.
    pub(crate) fn on_loss(&mut self, sequence: u64) {
        if self.unacknowledged.remove(&sequence) {
            self.pending.insert(sequence);
        }
    }
}

#[cfg(test)]
mod tests;
