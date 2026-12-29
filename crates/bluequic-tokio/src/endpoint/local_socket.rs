//! A handle to a socket of an endpoint.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use bluequic_core::SocketId;

use super::{Shared, SocketLink};

/// A socket that was [added](crate::Endpoint::add_socket) to an endpoint.
///
/// This is a handle and does not keep the socket open: dropping it changes
/// nothing, and it can outlive the socket and the endpoint.
#[derive(Clone)]
pub struct LocalSocket {
    endpoint: Weak<Shared>,
    link: SocketLink,
}

impl LocalSocket {
    pub(super) fn new(endpoint: &Arc<Shared>, link: SocketLink) -> Self {
        Self {
            endpoint: Arc::downgrade(endpoint),
            link,
        }
    }

    pub(super) fn is_of(&self, endpoint: &Arc<Shared>) -> bool {
        std::ptr::eq(self.endpoint.as_ptr(), Arc::as_ptr(endpoint))
    }

    /// The number by which the transport knows the socket. No other socket of
    /// the endpoint ever has the same.
    pub fn id(&self) -> SocketId {
        self.link.id
    }

    /// The address the socket is bound to. Fails if it was closed.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.link.socket.upgrade() {
            Some(socket) => socket.local_addr(),
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    /// Whether the socket is still open. A [retired](Self::retire) one can be.
    pub fn is_open(&self) -> bool {
        self.link.socket.strong_count() > 0
    }

    /// Has the endpoint give up the socket: no connection starts or arrives
    /// there any more, and it closes when none uses it.
    ///
    /// Does nothing if that happened before.
    pub fn retire(&self) {
        if let Some(endpoint) = self.endpoint.upgrade() {
            let state = &mut *endpoint.lock();
            state.sockets.retire(self.link.id);
            state.check_sockets();
        }
    }
}

impl fmt::Debug for LocalSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSocket")
            .field("id", &self.link.id)
            .field("local_addr", &self.local_addr().ok())
            .finish_non_exhaustive()
    }
}
