//! Several paths for one connection (RFC 10069).

use std::collections::hash_map::Entry;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use bluequic_core::{
    LocalAddress, PathError, PathEvent, PathId, PathInfo, PathStatus, TransportErrorCode,
};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use super::{Connection, Shared, State};
use crate::endpoint::LocalSocket;
use crate::error::{ConnectionError, OpenPathError};

/// How many events wait for each [`PathEvents`]. The peer can cause any number.
const EVENT_QUEUE: usize = 64;

/// What the handles of a path wait for.
#[derive(Debug, Default)]
pub(crate) struct Watched {
    handles: usize,
    is_open: bool,
    /// The path was abandoned with this code.
    closed: Option<TransportErrorCode>,
}

impl State {
    /// A handle to a path that exists.
    fn watch_path(&mut self, shared: &Arc<Shared>, id: PathId, is_open: bool) -> Path {
        let watched = self.watched_paths.entry(id).or_default();
        watched.handles += 1;
        watched.is_open |= is_open;
        Path {
            shared: shared.clone(),
            id,
        }
    }

    pub(super) fn on_path_event(&mut self, event: PathEvent) {
        match event {
            PathEvent::Opened { id } => {
                if let Some(watched) = self.watched_paths.get_mut(&id) {
                    watched.is_open = true;
                }
            }
            PathEvent::Closed { id, error_code } => {
                if let Some(watched) = self.watched_paths.get_mut(&id) {
                    watched.closed.get_or_insert(error_code);
                }
            }
            // Only `open_path` waits for this.
            PathEvent::Available => return,
            _ => {}
        }
        if let Some(events) = &self.path_events {
            // Fails if nobody listens any more.
            let _ = events.send(event);
        }
    }
}

/// Several paths at a time, for example over each network that a device is
/// connected to (RFC 10069).
///
/// Both sides turn this on with
/// [`TransportConfig::max_paths`](bluequic_core::TransportConfig::max_paths).
/// The client opens paths; the server uses those it opened. The connection
/// chooses the path for each packet by itself, and goes on as long as one of
/// them works.
impl Connection {
    /// Whether the connection can have several paths, which is known once
    /// the handshake is complete.
    pub fn is_multipath(&self) -> bool {
        self.0.0.lock().transport.is_multipath()
    }

    /// Opens a path from another socket of the endpoint
    /// ([`Endpoint::add_socket`]) to an address of the server, which can be the
    /// one in use. Only clients can do this.
    ///
    /// Resolves when the path works. Until then, this waits for the handshake to
    /// be confirmed, for the peer to permit another path, and, if the connection
    /// has as many as it may have, for one of them to close. If the peer never
    /// permits one, this waits as long as the connection exists.
    ///
    /// If this is dropped before it resolves, the path is given up.
    ///
    /// [`Endpoint::add_socket`]: crate::Endpoint::add_socket
    pub async fn open_path(
        &self,
        socket: &LocalSocket,
        remote: SocketAddr,
    ) -> Result<Path, OpenPathError> {
        let shared = &self.0.0;
        let local = LocalAddress {
            socket: socket.id(),
            ip: None,
        };
        let attempt = |state: &mut State| {
            if state.error.is_some() {
                return None;
            }
            // The lock of the endpoint must not be taken here. If the socket was
            // closed since the check, the connection's task gives up the path.
            let opened = state.transport.open_path(shared.clock.now(), local, remote);
            shared.process_events(state);
            // The peer may have to be told what holds up the path.
            state.wake_driver();
            match opened {
                Ok(id) => Some(Ok(Opening(Some(state.watch_path(shared, id, false))))),
                Err(error) if error.is_temporary() => None,
                Err(error) => Some(Err(OpenPathError::Refused(error))),
            }
        };
        let mut opening = loop {
            let notified = shared.paths.notified();
            tokio::pin!(notified);
            // Before the attempt, so that no notification is missed.
            notified.as_mut().enable();
            if !socket.is_available_to(&shared.endpoint) {
                return Err(OpenPathError::SocketRetired);
            }
            {
                let state = &mut *shared.lock();
                if let Some(opening) = attempt(state) {
                    break opening?;
                }
                if let Some(error) = &state.error {
                    return Err(error.clone().into());
                }
            }
            notified.await;
        };
        let Some(path) = &opening.0 else {
            return Err(OpenPathError::Abandoned(TransportErrorCode::NO_ERROR));
        };
        let result = shared.wait(&shared.paths, |state| {
            let watched = state.watched_paths.get(&path.id)?;
            match watched.closed {
                _ if watched.is_open => Some(Ok(())),
                Some(code) => Some(Err(OpenPathError::Abandoned(code))),
                None => None,
            }
        });
        result.await??;
        opening.0.take().ok_or(OpenPathError::SocketRetired)
    }

    /// The paths of the connection, by ascending ID. Without several, this is
    /// the only one.
    ///
    /// A path that was closed can stay for a short time, because packets may
    /// still arrive there ([`PathInfo::is_closing`]).
    pub fn paths(&self) -> Vec<PathInfo> {
        self.0.0.lock().transport.paths().collect()
    }

    /// A handle to an open path, for example one that the peer opened.
    pub fn path(&self, id: PathId) -> Option<Path> {
        let shared = &self.0.0;
        let state = &mut *shared.lock();
        let mut paths = state.transport.paths();
        let info = paths.find(|path| path.id == id && !path.is_closing)?;
        drop(paths);
        Some(state.watch_path(shared, id, info.is_validated))
    }

    /// What happens to the paths from now on.
    pub fn path_events(&self) -> PathEvents {
        let shared = &self.0.0;
        let state = &mut *shared.lock();
        let receiver = if state.error.is_some() {
            // Ends at once.
            broadcast::channel(1).1
        } else {
            let events = &mut state.path_events;
            let events = events.get_or_insert_with(|| broadcast::channel(EVENT_QUEUE).0);
            events.subscribe()
        };
        PathEvents {
            receiver,
            shared: shared.clone(),
        }
    }
}

/// Gives up the path when the future that opens it is dropped.
struct Opening(Option<Path>);

impl Drop for Opening {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            // Fails if the path is closed already.
            let _ = path.close(TransportErrorCode::APPLICATION_ABANDON_PATH);
        }
    }
}

/// One path of a connection, from [`Connection::open_path`] or
/// [`Connection::path`].
///
/// This is a handle: dropping it closes neither the path nor the connection, and
/// it does not keep the connection open.
pub struct Path {
    shared: Arc<Shared>,
    id: PathId,
}

impl Path {
    /// Which path of the connection this is.
    pub fn id(&self) -> PathId {
        self.id
    }

    /// The addresses, preferences and measurements of the path. `None` when the
    /// connection has forgotten it, some time after it closed.
    pub fn info(&self) -> Option<PathInfo> {
        let state = self.shared.lock();
        let mut paths = state.transport.paths();
        paths.find(|path| path.id == self.id)
    }

    /// Says how willing this side is to have the path used. The connection
    /// sends accordingly, and the peer is told and may do the same. With
    /// [`PathStatus::Backup`], data goes there only while no other path is
    /// available.
    pub fn set_status(&self, status: PathStatus) -> Result<(), PathError> {
        self.change(|state| state.transport.set_path_status(self.id, status))
    }

    /// Closes the path. What was lost there is sent again on others.
    ///
    /// The peer is told `error_code`:
    /// [`APPLICATION_ABANDON_PATH`](TransportErrorCode::APPLICATION_ABANDON_PATH),
    /// or [`PATH_UNSTABLE_OR_POOR`](TransportErrorCode::PATH_UNSTABLE_OR_POOR)
    /// if the network is why. Fails if the connection has no other path that
    /// works.
    pub fn close(&self, error_code: TransportErrorCode) -> Result<(), PathError> {
        let now = self.shared.clock.now();
        self.change(|state| state.transport.abandon_path(now, self.id, error_code))
    }

    fn change(
        &self,
        change: impl FnOnce(&mut State) -> Result<(), PathError>,
    ) -> Result<(), PathError> {
        let state = &mut *self.shared.lock();
        let result = change(state);
        self.shared.process_events(state);
        state.wake_driver();
        result
    }

    /// Waits until either side closed the path, and returns the code it gave
    /// for that. Fails if the connection ended first.
    pub async fn closed(&self) -> Result<TransportErrorCode, ConnectionError> {
        let closed = |state: &mut State| state.watched_paths.get(&self.id)?.closed;
        self.shared.wait(&self.shared.paths, closed).await
    }
}

impl Clone for Path {
    fn clone(&self) -> Self {
        let state = &mut *self.shared.lock();
        state.watch_path(&self.shared, self.id, false)
    }
}

impl Drop for Path {
    fn drop(&mut self) {
        let state = &mut *self.shared.lock();
        if let Entry::Occupied(mut watched) = state.watched_paths.entry(self.id) {
            watched.get_mut().handles -= 1;
            if watched.get().handles == 0 {
                watched.remove();
            }
        }
    }
}

impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Path")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What happens to the paths of a connection, from
/// [`Connection::path_events`]. It does not keep the connection open.
pub struct PathEvents {
    receiver: broadcast::Receiver<PathEvent>,
    shared: Arc<Shared>,
}

impl PathEvents {
    /// Waits for the next event. Fails when the connection ended and no event is
    /// left. Cancel safe.
    ///
    /// The newest 64 events are kept; who falls behind further misses the
    /// oldest. [`Connection::paths`] always tells the present state.
    pub async fn next(&mut self) -> Result<PathEvent, ConnectionError> {
        loop {
            match self.receiver.recv().await {
                Ok(event) => return Ok(event),
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => {
                    let error = self.shared.lock().error.clone();
                    return Err(error.unwrap_or(ConnectionError::EndpointStopped));
                }
            }
        }
    }
}

impl fmt::Debug for PathEvents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathEvents").finish_non_exhaustive()
    }
}
