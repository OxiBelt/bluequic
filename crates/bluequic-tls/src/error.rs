//! Configurations QUIC cannot use, and the QUIC errors of TLS failures (RFC
//! 9001 §4.8).

use core::fmt;

use bluequic_core::{TransportError, TransportErrorCode};
use browntls::{AlertDescription, Error};

/// The transport error for `error`, which TLS returned after raising
/// `alert`.
///
/// The peer sees the reason, so it says no more than the code does.
pub(crate) fn transport_error(error: &Error, alert: Option<AlertDescription>) -> TransportError {
    match (alert, error) {
        (Some(alert), _) => {
            TransportError::new(TransportErrorCode::crypto(alert.into()), "TLS alert")
        }
        // browntls raises no alert where RFC 9001 asks for this code instead
        // (§4.1.3, §4.4, §4.6.1, §8.4).
        (
            None,
            Error::PeerMisbehaved(_)
            | Error::PeerIncompatible(_)
            | Error::InvalidMessage(_)
            | Error::InappropriateMessage { .. }
            | Error::InappropriateHandshakeMessage { .. },
        ) => TransportError::new(
            TransportErrorCode::PROTOCOL_VIOLATION,
            "handshake message that QUIC does not allow",
        ),
        (None, _) => TransportError::new(TransportErrorCode::INTERNAL_ERROR, "TLS failed"),
    }
}

/// Why a configuration cannot be used with QUIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// TLS 1.3 is not enabled; QUIC uses nothing older (RFC 9001 §4.2).
    Tls13Required,
    /// The provider lacks TLS_AES_128_GCM_SHA256 with its QUIC algorithm,
    /// which protects every Initial and Retry packet (RFC 9001 §5.2, §5.8).
    /// RFC 9846 §9.1 makes the suite mandatory to implement.
    InitialSuiteRequired,
    /// No application protocol is configured (RFC 9001 §8.1).
    AlpnRequired,
    /// `max_early_data_size` is neither 0 nor `u32::MAX` (RFC 9001 §4.6.1).
    InvalidMaxEarlyDataSize,
    /// The secret of a [`ResetKey`](crate::ResetKey) or
    /// [`TokenKey`](crate::TokenKey) has fewer than 32 bytes.
    SecretTooShort,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tls13Required => "QUIC requires TLS 1.3",
            Self::InitialSuiteRequired => {
                "QUIC requires TLS_AES_128_GCM_SHA256 in the crypto provider"
            }
            Self::AlpnRequired => "QUIC requires at least one ALPN protocol",
            Self::InvalidMaxEarlyDataSize => {
                "QUIC requires max_early_data_size to be 0 or u32::MAX"
            }
            Self::SecretTooShort => "the secret has fewer than 32 bytes",
        })
    }
}

impl core::error::Error for ConfigError {}
