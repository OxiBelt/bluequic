//! Why connections end or do not start.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::codec::VarInt;
use crate::crypto::CryptoError;
use crate::error::TransportError;
use crate::transport_parameters::InvalidTransportParameters;
use crate::types::Version;

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionError {
    /// This endpoint closed the connection because of an error, mostly a
    /// violation of the protocol by the peer.
    Transport(TransportError),
    /// The peer closed the connection because of an error in the protocol, or
    /// with [`NO_ERROR`]. The reason is what the peer sent.
    ///
    /// [`NO_ERROR`]: crate::TransportErrorCode::NO_ERROR
    ClosedByPeer(TransportError),
    /// The application of the peer closed the connection.
    ClosedByApplication {
        /// The application's error code.
        code: VarInt,
        /// What the application sent, usually text.
        reason: Vec<u8>,
    },
    /// This endpoint's application closed the connection.
    ClosedLocally,
    /// The peer did not answer for the idle timeout.
    TimedOut,
    /// The peer lost its state of the connection (RFC 9000 §10.3).
    Reset,
    /// The server supports none of this endpoint's versions of QUIC. This
    /// comes from an unauthenticated packet.
    VersionMismatch {
        /// The versions the server says it supports.
        supported: Vec<Version>,
    },
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => error.fmt(f),
            Self::ClosedByPeer(error) => write!(f, "closed by the peer: {error}"),
            Self::ClosedByApplication { code, reason } => {
                write!(f, "closed by the application of the peer: code {code}")?;
                if !reason.is_empty() {
                    write!(f, ": {}", String::from_utf8_lossy(reason).escape_debug())?;
                }
                Ok(())
            }
            Self::ClosedLocally => f.write_str("closed by this endpoint"),
            Self::TimedOut => f.write_str("timed out"),
            Self::Reset => f.write_str("reset by the peer"),
            Self::VersionMismatch { .. } => {
                f.write_str("the server supports no common version of QUIC")
            }
        }
    }
}

impl core::error::Error for ConnectionError {}

impl From<TransportError> for ConnectionError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

/// Why a connection could not be started.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectError {
    /// Nothing can be sent to this address.
    InvalidAddress,
    /// The endpoint uses no connection IDs and has a connection to this
    /// address already.
    AddressInUse,
    /// The configuration cannot be put into transport parameters.
    InvalidConfiguration(InvalidTransportParameters),
    /// The TLS configuration or the random source failed.
    Crypto(CryptoError),
    /// The connection failed before its first packet.
    Transport(TransportError),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => f.write_str("the address cannot be sent to"),
            Self::AddressInUse => {
                f.write_str("there is a connection to this address and no connection IDs")
            }
            Self::InvalidConfiguration(error) => error.fmt(f),
            Self::Crypto(error) => error.fmt(f),
            Self::Transport(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for ConnectError {}

impl From<CryptoError> for ConnectError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}
