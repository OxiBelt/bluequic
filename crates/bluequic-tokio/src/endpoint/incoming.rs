//! A connection attempt that the application decides on.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use bluequic_core::{Incoming as TransportIncoming, Version};

use super::{Handle, Shared};
use crate::connection::Connecting;
use crate::error::ConnectionError;

/// A client that wants to connect.
///
/// The handshake starts when it is [accepted](Self::accept). Dropping it
/// refuses the client.
#[must_use = "dropping this refuses the client"]
pub struct Incoming {
    endpoint: Handle,
    /// `None` once decided.
    attempt: Option<TransportIncoming>,
    version: Version,
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
    validated: bool,
    may_retry: bool,
}

impl Incoming {
    pub(super) fn new(endpoint: Handle, attempt: TransportIncoming) -> Self {
        Self {
            endpoint,
            version: attempt.version(),
            remote: attempt.remote_address(),
            local_ip: attempt.local_ip(),
            validated: attempt.is_address_validated(),
            may_retry: attempt.may_retry(),
            attempt: Some(attempt),
        }
    }

    /// The version of QUIC that the client starts in. If the client has another
    /// one that the server prefers, the connection can end up with that
    /// (RFC 9368 §2.3).
    pub fn version(&self) -> Version {
        self.version
    }

    /// Where the attempt claims to come from. Anyone can forge this until
    /// the address is [validated](Self::remote_address_validated).
    pub fn remote_address(&self) -> SocketAddr {
        self.remote
    }

    /// The local address the attempt arrived at, where the system reports it.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.local_ip
    }

    /// Whether the client proved that it receives what is sent to its
    /// address.
    pub fn remote_address_validated(&self) -> bool {
        self.validated
    }

    /// Starts the handshake, which runs in the connection's task. TLS has read
    /// nothing yet when this returns.
    ///
    /// Fails if the client's first packet is not genuine.
    pub fn accept(mut self) -> Result<Connecting, ConnectionError> {
        match self.attempt.take() {
            Some(attempt) => super::accept(&self.endpoint.0, attempt),
            None => Err(ConnectionError::EndpointStopped),
        }
    }

    /// Tells the client that it may not connect.
    pub fn refuse(self) {}

    /// Whether [`retry`](Self::retry) is possible: a client proves its address
    /// that way only once.
    pub fn may_retry(&self) -> bool {
        self.may_retry
    }

    /// Has the client prove its address first, which costs a round trip
    /// (RFC 9000 §8.1.2). It comes back as a new attempt whose address is
    /// validated.
    ///
    /// Refuses the client if [`may_retry`](Self::may_retry) is false.
    pub fn retry(mut self) {
        if let Some(attempt) = self.attempt.take() {
            let mut buf = Vec::new();
            let now = self.endpoint.0.clock.now();
            let state = &mut *self.endpoint.0.lock();
            let transmit = state.transport.retry(attempt, now, &mut buf);
            Shared::respond(state, transmit, &buf);
            state.check_sockets();
        }
    }

    /// Drops the attempt without an answer. The client tries again until it
    /// gives up.
    pub fn ignore(mut self) {
        if let Some(attempt) = self.attempt.take() {
            let state = &mut *self.endpoint.0.lock();
            state.transport.ignore(attempt);
            state.check_sockets();
        }
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if let Some(attempt) = self.attempt.take() {
            Shared::refuse(&mut self.endpoint.0.lock(), attempt);
        }
    }
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("version", &self.version)
            .field("remote_address", &self.remote)
            .field("remote_address_validated", &self.validated)
            .finish_non_exhaustive()
    }
}
