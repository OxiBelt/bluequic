//! The paths of a connection as the application sees them (RFC 10069).

use core::fmt;
use core::net::SocketAddr;
use core::time::Duration;

use super::Connection;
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
    /// The peer changed its preference for a path.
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
    /// Without its last path a connection cannot go on. To end it, there is
    /// [`Connection::close`].
    Last,
    /// The connection does not support multiple paths.
    NotNegotiated,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "there is no such path",
            Self::Last => "the connection has no other path",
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
        false
    }

    /// Opens another path from a socket to the server, whose address may be
    /// the one in use. [`PathEvent::Opened`] follows if it works, and
    /// [`PathEvent::Closed`] if it does not.
    ///
    /// The path may be one that differs in the local address only. The peer
    /// must see it at another address, or it takes the path for the other one.
    pub fn open_path(
        &mut self,
        _now: Instant,
        _local: LocalAddress,
        _remote: SocketAddr,
    ) -> Result<PathId, OpenPathError> {
        if self.is_closed() {
            Err(OpenPathError::Closed)
        } else if self.side.is_server() {
            Err(OpenPathError::ServerSide)
        } else if !self.is_confirmed && self.config.max_paths.is_some() {
            Err(OpenPathError::NotConfirmed)
        } else {
            Err(OpenPathError::NotNegotiated)
        }
    }

    /// Stops using a path and tells the peer why. What was lost there goes to
    /// the other paths.
    ///
    /// The codes for this are [`TransportErrorCode::NO_ERROR`],
    /// [`TransportErrorCode::APPLICATION_ABANDON_PATH`] and those after it.
    pub fn abandon_path(
        &mut self,
        _now: Instant,
        id: PathId,
        _error_code: TransportErrorCode,
    ) -> Result<(), PathError> {
        Err(if id == PathId::INITIAL {
            PathError::Last
        } else {
            PathError::Unknown
        })
    }

    /// Tells the peer how willing this endpoint is to have a path used, and
    /// chooses the paths for its own data accordingly.
    pub fn set_path_status(&mut self, id: PathId, _status: PathStatus) -> Result<(), PathError> {
        Err(if id == PathId::INITIAL {
            PathError::NotNegotiated
        } else {
            PathError::Unknown
        })
    }

    /// The paths of the connection, by ascending ID. A socket is in use while
    /// any of them has it as [`PathInfo::local`].
    pub fn paths(&self) -> impl Iterator<Item = PathInfo> + '_ {
        core::iter::once(PathInfo {
            id: PathId::INITIAL,
            remote: self.path.addresses.remote,
            local: self.path.addresses.local,
            is_validated: self.path.is_validated,
            is_closing: false,
            status: PathStatus::Available,
            peer_status: PathStatus::Available,
            rtt: self.path.state.rtt.smoothed(),
            max_datagram_size: self.path.mtu.current(),
        })
    }

    /// Has a client go on with a path from another local address, as
    /// [`Self::change_local_address`] does for the path with the lowest ID.
    pub fn move_path(&mut self, now: Instant, id: PathId, socket: SocketId) -> bool {
        id == PathId::INITIAL && self.change_local_address(now, socket)
    }
}
