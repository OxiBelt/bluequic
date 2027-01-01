//! Why connections and streams stop working.

use std::fmt;
use std::io;
#[cfg(feature = "tls")]
use std::{any::Any, sync::Arc};

use bluequic_core::crypto::Session;
use bluequic_core::{ConnectionError as Lost, VarInt};
#[cfg(feature = "tls")]
use bluequic_tls::{TlsSession, browntls};

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ConnectionError {
    /// The connection ended as QUIC connections do: one side closed it, it
    /// timed out, or an error ended it.
    ///
    /// [`ClosedLocally`](Lost::ClosedLocally) stands for
    /// [`Connection::close`](crate::Connection::close),
    /// [`Endpoint::close`](crate::Endpoint::close), and dropping every
    /// handle.
    Lost(Lost),
    /// TLS failed on this side, for example because it does not trust the
    /// certificate of the peer.
    ///
    /// If TLS fails on the other side, this side gets
    /// [`ClosedByPeer`](Lost::ClosedByPeer) with the
    /// [alert](bluequic_core::TransportErrorCode::alert) instead. What QUIC
    /// itself finds wrong with a handshake, such as missing transport
    /// parameters, is [`Lost`](Self::Lost), even if its code is an alert.
    #[cfg(feature = "tls")]
    Tls {
        /// What the peer is told.
        error: bluequic_core::TransportError,
        /// What happened, with details that the peer does not get.
        reason: Arc<browntls::Error>,
    },
    /// The endpoint's task ended: its socket failed or its runtime shut
    /// down.
    EndpointStopped,
    /// The connection's task panicked. The cause is a defect in a
    /// [`SessionDriver`](crate::SessionDriver) or in this library.
    TaskFailed,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lost(err) => err.fmt(f),
            #[cfg(feature = "tls")]
            Self::Tls { error, reason } => write!(f, "{}: {reason}", error.code),
            Self::EndpointStopped => f.write_str("the endpoint stopped"),
            Self::TaskFailed => f.write_str("the connection's task failed"),
        }
    }
}

impl ConnectionError {
    /// The error for `lost`, which ended the connection of `session`.
    #[cfg_attr(not(feature = "tls"), allow(unused_variables))]
    pub(crate) fn new(lost: Lost, session: &dyn Session) -> Self {
        #[cfg(feature = "tls")]
        if let Lost::Transport(error) = &lost {
            let session: &dyn Any = session;
            let session = session.downcast_ref::<TlsSession>();
            if let Some(reason) = session.and_then(TlsSession::tls_error) {
                return Self::Tls {
                    error: error.clone(),
                    reason: Arc::new(reason.clone()),
                };
            }
        }
        Self::Lost(lost)
    }
}

impl std::error::Error for ConnectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Lost(err) => Some(err),
            #[cfg(feature = "tls")]
            Self::Tls { reason, .. } => Some(&**reason),
            Self::EndpointStopped | Self::TaskFailed => None,
        }
    }
}

impl From<Lost> for ConnectionError {
    fn from(err: Lost) -> Self {
        Self::Lost(err)
    }
}

/// Why nothing can be read from a stream.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ReadError {
    /// The peer abandoned the stream with this code. Data that was not read
    /// yet may be lost, except what the peer promised to deliver
    /// ([`SendStream::reset_at`](crate::SendStream::reset_at)): that was read
    /// before this error.
    Reset(VarInt),
    /// The connection ended.
    ConnectionLost(ConnectionError),
    /// This side stopped the stream.
    ClosedStream,
    /// The server refused 0-RTT, and with it every stream opened before.
    ZeroRttRejected,
}

/// Why nothing can be written to a stream.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum WriteError {
    /// The peer no longer reads the stream and gave this code.
    Stopped(VarInt),
    /// The connection ended.
    ConnectionLost(ConnectionError),
    /// This side finished or reset the stream.
    ClosedStream,
    /// The server refused 0-RTT, and with it every stream opened before.
    /// The data must be sent again on a new stream.
    ZeroRttRejected,
}

macro_rules! stream_error {
    ($name:ident, $code:ident, $text:literal) => {
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::$code(code) => write!(f, concat!($text, " (code {})"), code.into_u64()),
                    Self::ConnectionLost(err) => write!(f, "connection lost: {err}"),
                    Self::ClosedStream => f.write_str("the stream is closed"),
                    Self::ZeroRttRejected => f.write_str("the server rejected 0-RTT"),
                }
            }
        }

        impl std::error::Error for $name {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                match self {
                    Self::ConnectionLost(err) => Some(err),
                    _ => None,
                }
            }
        }

        impl From<ConnectionError> for $name {
            fn from(err: ConnectionError) -> Self {
                Self::ConnectionLost(err)
            }
        }

        impl From<$name> for io::Error {
            fn from(err: $name) -> Self {
                let kind = match &err {
                    $name::$code(_) | $name::ZeroRttRejected => io::ErrorKind::ConnectionReset,
                    $name::ConnectionLost(_) | $name::ClosedStream => io::ErrorKind::NotConnected,
                };
                Self::new(kind, err)
            }
        }
    };
}

stream_error!(ReadError, Reset, "the peer reset the stream");
stream_error!(WriteError, Stopped, "the peer stopped reading");

/// The stream was finished, reset or stopped before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedStream;

impl fmt::Display for ClosedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the stream is closed")
    }
}

impl std::error::Error for ClosedStream {}

/// Why a datagram was not sent.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum SendDatagramError {
    /// The peer receives no datagrams. From
    /// [`try_send_datagram`](crate::Connection::try_send_datagram) during the
    /// handshake, it may also be that the peer did not say so yet.
    Unsupported,
    /// The datagram is above
    /// [`max_datagram_payload`](crate::Connection::max_datagram_payload).
    TooLarge,
    /// Too many datagrams wait to be sent. Only
    /// [`try_send_datagram`](crate::Connection::try_send_datagram) returns
    /// this.
    Blocked,
    /// The connection ended.
    ConnectionLost(ConnectionError),
}

impl fmt::Display for SendDatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("the peer receives no datagrams"),
            Self::TooLarge => f.write_str("the datagram does not fit into a packet"),
            Self::Blocked => f.write_str("too many datagrams wait to be sent"),
            Self::ConnectionLost(err) => write!(f, "connection lost: {err}"),
        }
    }
}

impl std::error::Error for SendDatagramError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConnectionLost(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ConnectionError> for SendDatagramError {
    fn from(err: ConnectionError) -> Self {
        Self::ConnectionLost(err)
    }
}

/// Why an endpoint starts no connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectError {
    /// The endpoint was closed or its task ended.
    EndpointStopped,
    /// The endpoint does not have this socket, or no longer.
    SocketRetired,
    /// The transport refused the configuration or the address.
    Refused(bluequic_core::ConnectError),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndpointStopped => f.write_str("the endpoint stopped"),
            Self::SocketRetired => f.write_str("the endpoint does not use this socket"),
            Self::Refused(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EndpointStopped | Self::SocketRetired => None,
            Self::Refused(err) => Some(err),
        }
    }
}

/// Why [`Connection::open_path`](crate::Connection::open_path) opened no path.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum OpenPathError {
    /// The endpoint of the connection does not have this socket, or no longer.
    SocketRetired,
    /// The transport opens no such path.
    Refused(bluequic_core::OpenPathError),
    /// The path did not work, or the peer does not want it.
    Abandoned(bluequic_core::TransportErrorCode),
    /// The connection ended.
    ConnectionLost(ConnectionError),
}

impl fmt::Display for OpenPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SocketRetired => f.write_str("the endpoint does not use this socket"),
            Self::Refused(err) => err.fmt(f),
            Self::Abandoned(code) => write!(f, "the path was abandoned: {code}"),
            Self::ConnectionLost(err) => write!(f, "connection lost: {err}"),
        }
    }
}

impl std::error::Error for OpenPathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused(err) => Some(err),
            Self::ConnectionLost(err) => Some(err),
            Self::SocketRetired | Self::Abandoned(_) => None,
        }
    }
}

impl From<ConnectionError> for OpenPathError {
    fn from(err: ConnectionError) -> Self {
        Self::ConnectionLost(err)
    }
}

#[cfg(all(test, feature = "tls"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use bluequic_core::crypto::{ClientCrypto, EncryptionLevel};
    use bluequic_core::{TransportError, TransportErrorCode, Version};
    use bluequic_tls::ClientConfig;
    use browntls::crypto::native;

    use super::*;

    #[test]
    fn only_a_failure_of_tls_is_labelled_so() {
        let provider = Arc::new(native::default_provider());
        let mut config = browntls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&browntls::version::TLS13])
            .unwrap()
            .with_root_certificates(browntls::RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"test/1".to_vec()];
        let config = ClientConfig::new(Arc::new(config)).unwrap();
        let mut session = config
            .start_session(Version::V1, "localhost", Vec::new())
            .unwrap();

        // An alert that the transport raises on its own.
        let missing = TransportError::new(TransportErrorCode::crypto(109), "none");
        for lost in [Lost::Transport(missing), Lost::TimedOut] {
            let error = ConnectionError::new(lost.clone(), &*session);
            assert_eq!(error, ConnectionError::Lost(lost));
        }

        // A client gets no ClientHello.
        let hello = [1, 0, 0, 0];
        let error = session.read_handshake(EncryptionLevel::Initial, &hello);
        let error = error.unwrap_err();
        let labelled = ConnectionError::new(Lost::Transport(error.clone()), &*session);
        assert!(matches!(labelled, ConnectionError::Tls { error: told, .. } if told == error));
        let error = ConnectionError::new(Lost::TimedOut, &*session);
        assert_eq!(error, ConnectionError::Lost(Lost::TimedOut));
    }
}
