//! Changing the network path (RFC 9000 §9).

use alloc::vec::Vec;
use core::net::SocketAddr;

use super::path::{Addresses, Path};
use super::{Connection, ConnectionError, Role, ToEndpoint};
use crate::cid::ConnectionId;
use crate::error::TransportError;
use crate::recovery::Space;
use crate::time::Instant;
use crate::transport_parameters::PreferredAddress;

impl Connection {
    /// Tells a client that its local address changed, for example because it
    /// now uses another socket. It goes on with another connection ID and
    /// learns the properties of the new path (RFC 9000 §9.2).
    ///
    /// Returns whether it does. It cannot before the handshake is confirmed,
    /// on a server, if the server forbids it or if the server left no
    /// connection ID to use; the connection then goes on as if nothing had
    /// changed, and the server may find out by itself.
    pub fn change_local_address(&mut self, now: Instant) -> bool {
        if self.side.is_server()
            || !self.is_confirmed
            || self.is_closed()
            || self.peer.disable_active_migration
        {
            return false;
        }
        let (Some(remote), Ok(data), Ok(spin)) =
            (self.remote_ids.take(), self.random_u64(), self.random_u64())
        else {
            return false;
        };
        let addresses = Addresses {
            remote: self.path.addresses.remote,
            local: None,
        };
        let mut path = self.new_path(addresses, remote.sequence, true);
        path.spin = spin & 1 == 1;
        path.start_validation(now, data.to_ne_bytes(), self.pto());
        let old = core::mem::replace(&mut self.path, path);
        self.retire(old.remote_id);
        self.recovery.reset_backoff();
        self.update_reset_tokens();
        true
    }

    fn new_path(&mut self, addresses: Addresses, remote_id: u64, is_validated: bool) -> Path {
        let generation = self.next_generation;
        self.next_generation += 1;
        let mut path = Path::new(&self.config, addresses, remote_id, generation, is_validated);
        path.mtu.set_peer_max(self.peer.max_udp_payload_size);
        path
    }

    /// Whether packets from these addresses are acceptable at all.
    pub(super) fn accepts_from(&self, addresses: &Addresses) -> bool {
        let is_known = |path: &Path| path.addresses.matches(addresses);
        if is_known(&self.path) || self.other.as_ref().is_some_and(is_known) {
            return true;
        }
        match &self.role {
            // The address of a server does not change (RFC 9000 §9), but the
            // one of a client can without it noticing.
            Role::Client { first_remote, .. } => {
                [self.path.addresses.remote, *first_remote].contains(&addresses.remote)
            }
            Role::Server(config) => {
                let has_preferred = config.preferred_address != (None, None);
                let is_same_client = addresses.remote == self.path.addresses.remote;
                self.is_complete && (config.migration || (has_preferred && is_same_client))
            }
        }
    }

    /// A peer probes a path that is not in use, or the path has a chance to be
    /// used next: validate it too (RFC 9000 §9.6.3).
    pub(super) fn on_probe(
        &mut self,
        now: Instant,
        addresses: Addresses,
        datagram_len: usize,
    ) -> Result<(), TransportError> {
        if self.side.is_client() || self.is_known_path(&addresses) {
            return Ok(());
        }
        // The path to fall back to is worth more than a new one.
        let is_free = self.path.is_validated
            && (self.other.as_ref()).is_none_or(|other| other.challenge.is_none());
        if !is_free {
            return Ok(());
        }
        let data = self.random_u64()?;
        let Some(remote) = self.remote_ids.take() else {
            return Ok(());
        };
        let mut path = self.new_path(addresses, remote.sequence, false);
        path.spin = data & 1 == 1;
        path.on_received(datagram_len);
        path.start_validation(now, self.random_u64()?.to_ne_bytes(), self.pto());
        self.replace_other(Some(path));
        Ok(())
    }

    fn is_known_path(&self, addresses: &Addresses) -> bool {
        let is_known = |path: &Path| path.addresses.matches(addresses);
        is_known(&self.path) || self.other.as_ref().is_some_and(is_known)
    }

    /// The newest packet of the client came from another address and is no
    /// probe: the client moved there (RFC 9000 §9.3).
    pub(super) fn on_peer_moved(
        &mut self,
        now: Instant,
        addresses: Addresses,
        local_id: ConnectionId,
        datagram_len: usize,
    ) -> Result<(), TransportError> {
        let data = self.random_u64()?.to_ne_bytes();
        let is_other = |other: &Path| other.addresses.matches(&addresses);
        if let Some(mut path) = self.other.take_if(|other| is_other(other)) {
            path.restart(self.next_generation);
            self.next_generation += 1;
            if !path.is_validated && path.challenge.is_none() {
                path.start_validation(now, data, self.pto());
            }
            self.used_local_id = local_id;
            self.use_path(now, path)?;
            return Ok(());
        }

        // Without a new connection ID, the client did not move on purpose: a
        // NAT changed its address, and it does not even know. Answers may use
        // the old connection ID then too (§9.5).
        let remote_id = if local_id == self.used_local_id {
            self.path.remote_id
        } else {
            match self.remote_ids.take() {
                Some(remote) => remote.sequence,
                // Nothing can be sent there until the client gives one.
                None => return Ok(()),
            }
        };
        let is_rebound = addresses.remote.ip() == self.path.addresses.remote.ip()
            && addresses.local == self.path.addresses.local;
        let mut path = self.new_path(addresses, remote_id, false);
        path.spin = self.path.spin ^ (local_id != self.used_local_id && data[0] & 1 == 1);
        if is_rebound {
            // Only the port changed: it is the same path otherwise (§9.4).
            path.state = self.path.state.clone();
            path.mtu = self.path.mtu.clone();
        }
        path.on_received(datagram_len);
        path.start_validation(now, data, self.pto());
        self.used_local_id = local_id;
        self.use_path(now, path)
    }

    /// Changes to another path. The current one stays as a fallback if it was
    /// validated.
    fn use_path(&mut self, now: Instant, path: Path) -> Result<(), TransportError> {
        let mut old = core::mem::replace(&mut self.path, path);
        if old.is_validated {
            // Whoever is still there answers from there, and a client whose
            // packets someone else diverted comes back (§9.3.3).
            let data = self.random_u64()?.to_ne_bytes();
            old.start_validation(now, data, self.pto());
            self.replace_other(Some(old));
        } else {
            self.retire(old.remote_id);
        }
        self.recovery.reset_backoff();
        Ok(())
    }

    /// Replaces the path that is not in use.
    pub(super) fn replace_other(&mut self, path: Option<Path>) {
        if let Some(old) = core::mem::replace(&mut self.other, path) {
            self.retire(old.remote_id);
        }
    }

    /// Retires a connection ID of the peer unless a path uses it.
    fn retire(&mut self, remote_id: u64) {
        let other = self.other.as_ref().map(|other| other.remote_id);
        if self.path.remote_id != remote_id && other != Some(remote_id) {
            self.remote_ids.retire(remote_id);
        }
    }

    /// Gives paths another connection ID if the peer withdrew theirs. If there
    /// is none, the path in use waits for one.
    pub(super) fn replace_ids(&mut self) -> Result<(), TransportError> {
        if let Some(other) = &mut self.other
            && self.remote_ids.get(other.remote_id).is_none()
        {
            match self.remote_ids.take() {
                Some(remote) => other.remote_id = remote.sequence,
                None => self.other = None,
            }
        }
        if self.remote_ids.get(self.path.remote_id).is_none() {
            let unused = self.remote_ids.take().map(|remote| remote.sequence);
            let id = unused.or_else(|| self.other.take().map(|other| other.remote_id));
            if let Some(id) = id {
                self.path.remote_id = id;
                self.path.spin = self.random_u64()? & 1 == 1;
            }
        }
        Ok(())
    }

    /// Processes a PATH_RESPONSE frame, which may come on any path (RFC 9000
    /// §8.2.3).
    pub(super) fn on_path_response(
        &mut self,
        now: Instant,
        data: [u8; 8],
    ) -> Result<(), TransportError> {
        let answers = |path: &Path| path.challenge.is_some_and(|c| c.data == data);
        if answers(&self.path) {
            let was_validated = core::mem::replace(&mut self.path.is_validated, true);
            if !was_validated {
                self.issue_tokens();
            }
            self.expand_validation(now, true)?;
        } else if self.other.as_ref().is_some_and(answers) {
            if let Some(other) = &mut self.other {
                other.is_validated = true;
            }
            let is_done = self.expand_validation(now, false)?;
            if is_done && self.side.is_client() {
                self.use_preferred_address();
            }
        }
        Ok(())
    }

    /// Ends the validation of a path, unless the datagram with the challenge
    /// was too small to show that the path carries datagrams of 1200 bytes
    /// (RFC 9000 §8.2.1). Returns whether it is over.
    fn expand_validation(
        &mut self,
        now: Instant,
        is_current: bool,
    ) -> Result<bool, TransportError> {
        let (data, pto) = (self.random_u64()?.to_ne_bytes(), self.pto());
        let path = if is_current {
            Some(&mut self.path)
        } else {
            self.other.as_mut()
        };
        let Some(path) = path else {
            return Ok(true);
        };
        let is_expanded = path.challenge.take().is_none_or(|c| c.is_expanded);
        if !is_expanded {
            path.start_validation(now, data, pto);
        }
        Ok(is_expanded)
    }

    /// Repeats challenges and gives up on paths that do not answer.
    pub(super) fn handle_path_timeouts(&mut self, now: Instant) -> Result<(), TransportError> {
        if let Some(other) = self.other.as_mut()
            && other.is_validation_over(now)
        {
            if other.is_validated && !self.path.is_validated {
                // It may be bad now, but there is no better one to go back to.
                other.challenge = None;
            } else {
                self.replace_other(None);
            }
        }
        if (self.other.as_ref()).is_some_and(|other| other.needs_challenge(now)) {
            let data = self.random_u64()?.to_ne_bytes();
            if let Some(other) = &mut self.other {
                other.renew_challenge(data);
            }
        }
        if self.path.is_validation_over(now) {
            self.path.challenge = None;
            if !self.path.is_validated {
                self.return_to_earlier_path();
            }
        } else if self.path.needs_challenge(now) {
            self.path.renew_challenge(self.random_u64()?.to_ne_bytes());
        }
        Ok(())
    }

    /// The peer does not answer at its new address: go on with the last one
    /// that was validated (RFC 9000 §9.3.2).
    fn return_to_earlier_path(&mut self) {
        let Some(mut path) = self.other.take_if(|other| other.is_validated) else {
            self.abandon(ConnectionError::TimedOut);
            return;
        };
        path.restart(self.next_generation);
        self.next_generation += 1;
        let failed = core::mem::replace(&mut self.path, path);
        self.retire(failed.remote_id);
        self.recovery.reset_backoff();
    }

    /// Lets a client find out whether it reaches the preferred address of the
    /// server (RFC 9000 §9.6.1).
    pub(super) fn probe_preferred_address(&mut self, now: Instant) -> Result<(), TransportError> {
        let Some(PreferredAddress { ipv4, ipv6, .. }) = self.peer.preferred_address else {
            return Ok(());
        };
        let is_usable =
            |address: &SocketAddr| address.port() != 0 && !address.ip().is_unspecified();
        let address = match self.path.addresses.remote {
            SocketAddr::V4(_) => ipv4.map(SocketAddr::V4),
            SocketAddr::V6(_) => ipv6.map(SocketAddr::V6),
        };
        let Some(remote) = address.filter(is_usable) else {
            return Ok(());
        };
        let Some(id) = self.remote_ids.take() else {
            return Ok(());
        };
        let addresses = Addresses {
            remote,
            local: None,
        };
        // The address could be that of a victim, so it gets nothing but a few
        // challenges until the server answers there (§21.5.3).
        let mut path = self.new_path(addresses, id.sequence, true);
        let random = self.random_u64()?;
        path.spin = random & 1 == 1;
        path.start_validation(now, self.random_u64()?.to_ne_bytes(), self.pto());
        self.replace_other(Some(path));
        Ok(())
    }

    /// The preferred address answered: use it from now on.
    fn use_preferred_address(&mut self) {
        if let Some(mut path) = self.other.take() {
            path.restart(self.next_generation);
            self.next_generation += 1;
            let old = core::mem::replace(&mut self.path, path);
            self.retire(old.remote_id);
            self.recovery.reset_backoff();
        }
    }

    /// Tells the endpoint which reset tokens count (RFC 9000 §10.3.1).
    pub(super) fn update_reset_tokens(&mut self) {
        let paths = core::iter::once(&self.path).chain(&self.other);
        let tokens: Vec<_> = paths
            .filter_map(|path| {
                let token = self.remote_ids.get(path.remote_id)?.token?;
                Some((path.addresses.remote, token))
            })
            .collect();
        if tokens != self.reset_tokens {
            self.reset_tokens.clone_from(&tokens);
            self.endpoint_events
                .push_back(ToEndpoint::ResetTokens(tokens));
        }
    }

    /// Whether the packet with this number is newer than all others.
    pub(super) fn is_newest(&self, number: u64) -> bool {
        let largest = self.spaces[Space::Data as usize].received.largest();
        largest.is_none_or(|largest| largest < number)
    }
}
