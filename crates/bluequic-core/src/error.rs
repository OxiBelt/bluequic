//! Transport errors (RFC 9000 §11.1, §20.1).

use alloc::borrow::Cow;
use core::fmt;

/// A transport error code, as a CONNECTION_CLOSE frame of type 0x1c carries it
/// (RFC 9000 §20.1).
///
/// The value is a variable-length integer on the wire, below 2^62.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransportErrorCode(u64);

macro_rules! codes {
    ($($(#[$doc:meta])* $name:ident = $value:literal;)*) => {
        impl TransportErrorCode {
            $($(#[$doc])* pub const $name: Self = Self($value);)*

            /// The name RFC 9000 gives the code, if it is a fixed one.
            pub(crate) const fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

codes! {
    /// The connection closes without an error.
    NO_ERROR = 0x00;
    /// The endpoint cannot continue because of an internal error.
    INTERNAL_ERROR = 0x01;
    /// The server refuses the connection.
    CONNECTION_REFUSED = 0x02;
    /// More data arrived than the limits allowed.
    FLOW_CONTROL_ERROR = 0x03;
    /// A stream above the advertised limit was used.
    STREAM_LIMIT_ERROR = 0x04;
    /// A frame arrived for a stream in a state that does not permit it.
    STREAM_STATE_ERROR = 0x05;
    /// The final size of a stream changed or was exceeded.
    FINAL_SIZE_ERROR = 0x06;
    /// A frame was badly formatted.
    FRAME_ENCODING_ERROR = 0x07;
    /// The transport parameters were malformed, missing or invalid.
    TRANSPORT_PARAMETER_ERROR = 0x08;
    /// The peer provided more connection IDs than the limit.
    CONNECTION_ID_LIMIT_ERROR = 0x09;
    /// The peer broke a rule that has no more specific code.
    PROTOCOL_VIOLATION = 0x0a;
    /// A client's Initial carried an invalid Retry token.
    INVALID_TOKEN = 0x0b;
    /// The application or its protocol closed the connection.
    APPLICATION_ERROR = 0x0c;
    /// More CRYPTO data arrived than could be buffered.
    CRYPTO_BUFFER_EXCEEDED = 0x0d;
    /// A key update broke the rules (RFC 9001 §6).
    KEY_UPDATE_ERROR = 0x0e;
    /// The AEAD usage limits were reached (RFC 9001 §6.6).
    AEAD_LIMIT_REACHED = 0x0f;
    /// No viable network path is left.
    NO_VIABLE_PATH = 0x10;
    /// Version negotiation failed its authentication (RFC 9368 §4).
    VERSION_NEGOTIATION_ERROR = 0x11;
    /// The application abandoned the path (RFC 10069 §4.2.1).
    APPLICATION_ABANDON_PATH = 0x3e;
    /// The endpoint has no resources for the path (RFC 10069 §4.2.1).
    PATH_RESOURCE_LIMIT_REACHED = 0x3e75;
    /// The path is unstable or performs badly (RFC 10069 §4.2.1).
    PATH_UNSTABLE_OR_POOR = 0x3e76;
    /// There is no connection ID for the path (RFC 10069 §4.2.1).
    NO_CID_AVAILABLE_FOR_PATH = 0x3e77;
}

impl TransportErrorCode {
    /// The CRYPTO_ERROR code of a TLS alert: 0x0100 plus the alert
    /// (RFC 9001 §4.8).
    pub const fn crypto(alert: u8) -> Self {
        // `u64::from` is not `const`.
        Self(0x0100 | alert as u64)
    }

    /// The code with this value, or `None` if it does not fit in a
    /// variable-length integer.
    pub const fn from_u64(value: u64) -> Option<Self> {
        if value < 1 << 62 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The numeric value, below 2^62.
    pub const fn into_u64(self) -> u64 {
        self.0
    }

    /// The TLS alert of a CRYPTO_ERROR code.
    pub const fn alert(self) -> Option<u8> {
        if self.0 >> 8 == 1 {
            Some((self.0 & 0xff) as u8)
        } else {
            None
        }
    }
}

impl fmt::Display for TransportErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = self.name() {
            f.write_str(name)
        } else if let Some(alert) = self.alert() {
            write!(f, "CRYPTO_ERROR(TLS alert {alert})")
        } else {
            write!(f, "transport error {:#x}", self.0)
        }
    }
}

impl fmt::Debug for TransportErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An error that ends a connection, and what the CONNECTION_CLOSE frame says
/// about it.
///
/// The reason goes to the peer over the network: it must not hold
/// secrets or local details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportError {
    /// The error code.
    pub code: TransportErrorCode,
    /// The type of the frame that triggered the error, if known.
    pub frame_type: Option<u64>,
    /// A diagnostic for the peer's operator.
    pub reason: Cow<'static, str>,
}

impl TransportError {
    /// An error without a frame type.
    pub fn new(code: TransportErrorCode, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            frame_type: None,
            reason: reason.into(),
        }
    }

    /// Names the frame type that triggered the error.
    #[must_use]
    pub fn with_frame_type(mut self, frame_type: u64) -> Self {
        self.frame_type = Some(frame_type);
        self
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(frame_type) = self.frame_type {
            write!(f, " in frame {frame_type:#x}")?;
        }
        if !self.reason.is_empty() {
            write!(f, ": {}", self.reason)?;
        }
        Ok(())
    }
}

impl core::error::Error for TransportError {}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn crypto_errors_carry_the_alert() {
        let code = TransportErrorCode::crypto(0x78);
        assert_eq!(code.into_u64(), 0x0178);
        assert_eq!(code.alert(), Some(0x78));
        assert_eq!(TransportErrorCode::PROTOCOL_VIOLATION.alert(), None);
        assert_eq!(
            TransportErrorCode::from_u64(0x0200).and_then(TransportErrorCode::alert),
            None
        );
    }

    #[test]
    fn codes_fit_in_a_varint() {
        assert!(TransportErrorCode::from_u64((1 << 62) - 1).is_some());
        assert_eq!(TransportErrorCode::from_u64(1 << 62), None);
    }

    #[test]
    fn errors_name_the_code_and_the_frame() {
        let error = TransportError::new(TransportErrorCode::FINAL_SIZE_ERROR, "size changed")
            .with_frame_type(0x04);
        assert_eq!(
            error.to_string(),
            "FINAL_SIZE_ERROR in frame 0x4: size changed"
        );
    }
}
