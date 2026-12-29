//! A handle to a socket of an endpoint.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use bluequic_core::SocketId;

use super::{Shared, SocketLink, State};

/// Tells endpoints apart without keeping them.
#[derive(Clone)]
pub(crate) struct EndpointRef(Weak<Shared>);

impl EndpointRef {
    pub(super) fn new(endpoint: &Arc<Shared>) -> Self {
        Self(Arc::downgrade(endpoint))
    }
}

/// A socket of an endpoint: the [main one](crate::Endpoint::main_socket), or one
/// that was [added](crate::Endpoint::add_socket).
///
/// This is a handle and does not keep the socket open: dropping it changes
/// nothing, and it can outlive the socket and the endpoint.
#[derive(Clone)]
pub struct LocalSocket {
    endpoint: EndpointRef,
    link: SocketLink,
}

impl LocalSocket {
    pub(super) fn new(endpoint: &Arc<Shared>, link: SocketLink) -> Self {
        Self {
            endpoint: EndpointRef::new(endpoint),
            link,
        }
    }

    /// Whether this is a socket of the endpoint with this state, and not
    /// retired.
    pub(super) fn is_available_in(&self, endpoint: &Arc<Shared>, state: &State) -> bool {
        std::ptr::eq(self.endpoint.0.as_ptr(), Arc::as_ptr(endpoint))
            && state.sockets.is_available(self.link.id)
    }

    /// Whether something new can start here for a connection of this endpoint.
    /// Takes the endpoint's lock.
    pub(crate) fn is_available_to(&self, endpoint: &EndpointRef) -> bool {
        (endpoint.0.upgrade())
            .is_some_and(|endpoint| self.is_available_in(&endpoint, &endpoint.lock()))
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

    /// Has the endpoint give up the socket: no connection starts or arrives there
    /// any more, this side opens no path from it, and it closes when nothing uses
    /// it. Until then, a peer whose connection has a path there can open more.
    ///
    /// Does nothing if that happened before, or if this is the main socket,
    /// which only [another one](crate::Endpoint::rebind) can replace.
    pub fn retire(&self) {
        if let Some(endpoint) = self.endpoint.0.upgrade() {
            let state = &mut *endpoint.lock();
            if state.sockets.main() != self.link.id {
                state.sockets.retire(self.link.id);
                state.check_sockets();
            }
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
