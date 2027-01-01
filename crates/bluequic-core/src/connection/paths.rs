//! The paths of a connection as the application sees them (RFC 10069).

use alloc::vec::Vec;
use core::fmt;
use core::net::SocketAddr;
use core::time::Duration;

use super::Connection;
use super::path::{Addresses, Path};
use crate::datagram::{LocalAddress, SocketId};
use crate::error::TransportErrorCode;
use crate::time::Instant;

/// Tells the paths of a connection apart (RFC 10069 §3).
///
/// Without multiple paths there is only [`PathId::INITIAL`]. A path keeps its
/// ID when it moves to other addresses, and an ID is never used again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathId(pub(crate) u32);

impl PathId {
    /// The path that the connection starts with.
    pub const INITIAL: Self = Self(0);

    /// The Path Identifier on the wire.
    pub const fn into_u32(self) -> u32 {
        self.0
    }
}

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// How willing an endpoint is to have a path used (RFC 10069 §3.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PathStatus {
    /// Data may use the path.
    #[default]
    Available,
    /// Data should use the path only while no other is available.
    Backup,
}

/// Something that happened to the paths of a connection with
/// [multiple paths](Connection::is_multipath).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathEvent {
    /// A path that either side opened works in both directions.
    Opened {
        /// The path.
        id: PathId,
    },
    /// A path was abandoned, also one that never worked. The peer may still
    /// send on it for a while: [`Connection::paths`] has it until then.
    Closed {
        /// The path.
        id: PathId,
        /// Why, from the side that abandoned it first.
        error_code: TransportErrorCode,
    },
    /// The peer changed its preference for a path. Of several changes that the
    /// application did not see yet, only the last is reported.
    StatusChanged {
        /// The path.
        id: PathId,
        /// What the peer prefers now.
        status: PathStatus,
    },
    /// A client can try [`Connection::open_path`] again after an
    /// [`is_temporary`](OpenPathError::is_temporary) error.
    Available,
}

/// Why a path could not be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenPathError {
    /// Both sides have to support multiple paths and be
    /// [configured](crate::TransportConfig::max_paths) for them.
    NotNegotiated,
    /// Only clients open paths.
    ServerSide,
    /// The server does not want new paths to this address (RFC 9000 §18.2).
    Forbidden,
    /// Nothing can be sent to this address.
    InvalidAddress,
    /// There is a path with these addresses already.
    InUse,
    /// The connection is closed or lost.
    Closed,
    /// The handshake is not confirmed yet.
    NotConfirmed,
    /// The connection has as many paths as either side permits. Another one
    /// is possible when one of them is gone.
    TooMany,
    /// The peer has not issued connection IDs for another path yet.
    NoConnectionIds,
}

impl OpenPathError {
    /// Whether the same call can succeed later. [`PathEvent::Available`] says
    /// when to try again.
    pub const fn is_temporary(&self) -> bool {
        matches!(
            self,
            Self::NotConfirmed | Self::TooMany | Self::NoConnectionIds
        )
    }
}

impl fmt::Display for OpenPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotNegotiated => "the connection does not support multiple paths",
            Self::ServerSide => "only clients open paths",
            Self::Forbidden => "the server forbids new paths to this address",
            Self::InvalidAddress => "the address cannot be sent to",
            Self::InUse => "there is a path with these addresses",
            Self::Closed => "the connection is closed",
            Self::NotConfirmed => "the handshake is not confirmed",
            Self::TooMany => "the connection has the most paths it may have",
            Self::NoConnectionIds => "the peer has no connection IDs for another path",
        })
    }
}

impl core::error::Error for OpenPathError {}

/// Why a path could not be changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// There is no such path, or it is abandoned.
    Unknown,
    /// Without its last path that works a connection cannot go on. To end it,
    /// there is [`Connection::close`].
    Last,
    /// The connection does not support multiple paths.
    NotNegotiated,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "there is no such path",
            Self::Last => "the connection has no other path that works",
            Self::NotNegotiated => "the connection does not support multiple paths",
        })
    }
}

impl core::error::Error for PathError {}

/// A path of a connection, from [`Connection::paths`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathInfo {
    /// Which path it is.
    pub id: PathId,
    /// Where the path sends to.
    pub remote: SocketAddr,
    /// Where it sends from.
    pub local: LocalAddress,
    /// Whether the peer is known to receive at its address.
    pub is_validated: bool,
    /// Whether the path is abandoned. It sends nothing any more, but packets
    /// of the peer may still arrive.
    pub is_closing: bool,
    /// What this endpoint prefers.
    pub status: PathStatus,
    /// What the peer prefers.
    pub peer_status: PathStatus,
    /// The smoothed round-trip time, or the assumed one before the first
    /// measurement.
    pub rtt: Duration,
    /// The largest datagram that the path currently sends.
    pub max_datagram_size: u16,
}

/// Multiple paths at a time (RFC 10069).
///
/// Methods of the whole connection that are about a path, such as
/// [`Self::remote_address`] and [`Self::rtt`], tell about the open path with
/// the lowest ID.
impl Connection {
    /// Whether the connection can have several paths at a time: both sides
    /// support that, which is known once the handshake is complete.
    pub fn is_multipath(&self) -> bool {
        self.multipath.is_some()
    }

    /// Opens another path from a socket to the server, whose address may be
    /// the one in use. [`PathEvent::Opened`] follows if it works, and
    /// [`PathEvent::Closed`] if it does not. Until then it carries no data,
    /// unless there is no other path.
    ///
    /// The path may be one that differs in the local address only. The local IP
    /// address is for telling paths apart; the system chooses the one that
    /// packets have, as for all packets of a client.
    pub fn open_path(
        &mut self,
        now: Instant,
        local: LocalAddress,
        remote: SocketAddr,
    ) -> Result<PathId, OpenPathError> {
        self.log_start(now);
        let result = self.try_open_path(now, local, remote);
        self.log_changes();
        result
    }

    fn try_open_path(
        &mut self,
        now: Instant,
        local: LocalAddress,
        remote: SocketAddr,
    ) -> Result<PathId, OpenPathError> {
        if self.is_closed() {
            return Err(OpenPathError::Closed);
        }
        if self.side.is_server() {
            return Err(OpenPathError::ServerSide);
        }
        if !self.is_confirmed && self.local_max_path_id.is_some() {
            self.want_path();
            return Err(OpenPathError::NotConfirmed);
        }
        if !self.is_multipath() {
            return Err(OpenPathError::NotNegotiated);
        }
        if remote.port() == 0 || remote.ip().is_unspecified() || remote.ip().is_multicast() {
            return Err(OpenPathError::InvalidAddress);
        }
        if !self.may_open_to(remote) {
            return Err(OpenPathError::Forbidden);
        }
        let addresses = Addresses { remote, local };
        let is_same = |path: &Path| path.addresses.matches(&addresses);
        let mut open = self.open_views();
        if open.any(|view| is_same(view.path) || view.other.is_some_and(is_same)) {
            return Err(OpenPathError::InUse);
        }
        drop(open);
        let id = match self.next_path_id() {
            Ok(id) => id,
            Err(lacks_ids) => {
                self.want_path();
                return Err(if lacks_ids {
                    OpenPathError::NoConnectionIds
                } else {
                    OpenPathError::TooMany
                });
            }
        };
        self.wants_path = false;
        if let Err(error) = self.start_path(now, id, addresses) {
            self.fail(now, error);
            return Err(OpenPathError::Closed);
        }
        self.update_reset_tokens();
        Ok(PathId(id))
    }

    /// Stops using a path and tells the peer why. What was lost there goes to
    /// the other paths.
    ///
    /// The codes for this are [`TransportErrorCode::NO_ERROR`],
    /// [`TransportErrorCode::APPLICATION_ABANDON_PATH`] and those after it.
    pub fn abandon_path(
        &mut self,
        now: Instant,
        id: PathId,
        error_code: TransportErrorCode,
    ) -> Result<(), PathError> {
        self.check_open(id)?;
        if !self.is_multipath() {
            return Err(PathError::NotNegotiated);
        }
        if !self.can_do_without(id.0) {
            return Err(PathError::Last);
        }
        self.log_start(now);
        self.close_path(now, id.0, error_code, false);
        self.select_first();
        self.end_paths(now);
        self.update_reset_tokens();
        self.log_changes();
        Ok(())
    }

    /// Tells the peer how willing this endpoint is to have a path used, and
    /// chooses the paths for its own data accordingly.
    ///
    /// If either side prefers not to have a path used, it carries data only
    /// while no other path works.
    pub fn set_path_status(&mut self, id: PathId, status: PathStatus) -> Result<(), PathError> {
        self.check_open(id)?;
        if !self.is_multipath() {
            return Err(PathError::NotNegotiated);
        }
        self.with_path(id.0, |path| path.control.set_status(status));
        Ok(())
    }

    /// Whether there is a path with this ID that is not abandoned.
    fn check_open(&self, id: PathId) -> Result<(), PathError> {
        let is_open = self.open_views().any(|view| view.control.id == id.0);
        if is_open && !self.is_closed() {
            Ok(())
        } else {
            Err(PathError::Unknown)
        }
    }

    /// The paths of the connection, by ascending ID. A socket is in use while
    /// any of them has it as [`PathInfo::local`].
    pub fn paths(&self) -> impl Iterator<Item = PathInfo> + '_ {
        let mut paths: Vec<_> = self
            .views()
            .map(|view| PathInfo {
                id: PathId(view.control.id),
                remote: view.path.addresses.remote,
                local: view.path.addresses.local,
                is_validated: view.path.is_validated && view.control.is_open,
                is_closing: view.control.is_closing(),
                status: view.control.status,
                peer_status: view.control.peer_status,
                rtt: view.path.state.rtt.smoothed(),
                max_datagram_size: view.path.mtu.current(),
            })
            .collect();
        paths.sort_unstable_by_key(|path| path.id);
        paths.into_iter()
    }

    /// Has a client go on with a path from another local address, as
    /// [`Self::change_local_address`] does for the path with the lowest ID.
    pub fn move_path(&mut self, now: Instant, id: PathId, socket: SocketId) -> bool {
        if self.check_open(id).is_err() {
            return false;
        }
        self.log_start(now);
        let has_moved = self.with_path(id.0, |path| path.change_local_address(now, socket));
        self.hand_over();
        self.update_reset_tokens();
        self.log_changes();
        has_moved.unwrap_or(false)
    }
}
