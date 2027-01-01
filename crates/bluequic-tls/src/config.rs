//! TLS configurations checked for use with QUIC.
//!
//! The checks run once, when the configuration is built, so that a mistake
//! does not surface as a failure of every connection.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;

use bluequic_core::crypto::{
    ClientCrypto, CryptoError, InitialCrypto, Keys, ServerCrypto, Session, TAG_LEN,
};
use bluequic_core::{ConnectionId, Side, Version};
use browntls::ProtocolVersion;
use browntls::pki_types::ServerName;

use crate::error::ConfigError;
use crate::keys::{InitialSuite, quic_version};
use crate::session::{Source, TlsSession};

/// A client's TLS configuration, checked for use with QUIC.
///
/// For 0-RTT, set `enable_early_data` in the browntls configuration. Data sent
/// in 0-RTT can be replayed, so only an application whose protocol allows for
/// that may use it (RFC 9001 §5.6, §9.2).
///
/// With the feature `extended-key-update`, set `extended_key_update` in the
/// browntls configuration to offer Extended Key Update to servers. The client
/// then neither asks for nor uses tickets, so it has no 0-RTT, whatever the
/// server supports. The TLS code points are provisional: both sides need
/// versions of browntls that agree on them.
///
/// Without that feature of this crate, leave `extended_key_update` unset, even
/// if something else in the build makes browntls offer it: TLS would negotiate
/// an exchange that the transport does not know of.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    tls: Arc<browntls::ClientConfig>,
    initial: InitialSuite,
}

impl ClientConfig {
    /// Checks `tls`: TLS 1.3 enabled, TLS_AES_128_GCM_SHA256 available and
    /// at least one ALPN protocol.
    ///
    /// Other TLS versions may stay enabled; QUIC connections offer TLS 1.3
    /// only.
    pub fn new(tls: Arc<browntls::ClientConfig>) -> Result<Self, ConfigError> {
        if !tls.supports_version(ProtocolVersion::TLSv1_3) {
            return Err(ConfigError::Tls13Required);
        }
        if tls.alpn_protocols.is_empty() {
            return Err(ConfigError::AlpnRequired);
        }
        let initial = InitialSuite::new(tls.crypto_provider())?;
        Ok(Self { tls, initial })
    }

    /// The TLS configuration.
    pub fn tls(&self) -> &Arc<browntls::ClientConfig> {
        &self.tls
    }

    /// Whether the keys of every suite that TLS may choose work on several
    /// paths (RFC 10069 §2.4).
    fn has_path_keys(&self) -> bool {
        self.tls.supports_quic_multipath()
    }
}

/// A server's TLS configuration, checked for use with QUIC.
///
/// For 0-RTT, set `max_early_data_size` to `u32::MAX` in the browntls
/// configuration; RFC 9001 §4.6.1 gives no other value a meaning. 0-RTT is
/// accepted only if the server's current limits are no lower than those of
/// the connection the ticket is from (RFC 9000 §7.4.1). The remaining limits
/// of the replay protection are those of browntls and of the application
/// protocol (RFC 9001 §9.2).
///
/// The session's resumption data in browntls belongs to this crate.
///
/// With the feature `extended-key-update`, set `extended_key_update` in the
/// browntls configuration to agree to the Extended Key Update that clients
/// offer. The server then issues and takes no tickets. [`ClientConfig`] says
/// more.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    tls: Arc<browntls::ServerConfig>,
    initial: InitialSuite,
}

impl ServerConfig {
    /// Checks `tls`: TLS 1.3 enabled, TLS_AES_128_GCM_SHA256 available, at
    /// least one ALPN protocol, and `max_early_data_size` either 0 (no 0-RTT)
    /// or `u32::MAX`.
    pub fn new(tls: Arc<browntls::ServerConfig>) -> Result<Self, ConfigError> {
        if !tls.supports_version(ProtocolVersion::TLSv1_3) {
            return Err(ConfigError::Tls13Required);
        }
        if tls.alpn_protocols.is_empty() {
            return Err(ConfigError::AlpnRequired);
        }
        if !matches!(tls.max_early_data_size, 0 | u32::MAX) {
            return Err(ConfigError::InvalidMaxEarlyDataSize);
        }
        let initial = InitialSuite::new(tls.crypto_provider())?;
        Ok(Self { tls, initial })
    }

    /// The TLS configuration.
    pub fn tls(&self) -> &Arc<browntls::ServerConfig> {
        &self.tls
    }

    /// Whether the keys of every suite that TLS may choose work on several
    /// paths (RFC 10069 §2.4).
    pub(crate) fn has_path_keys(&self) -> bool {
        self.tls.supports_quic_multipath()
    }
}

/// Implements [`InitialCrypto`] with the fields and methods `initial` and
/// `has_path_keys`.
macro_rules! initial_crypto {
    ($config:ty) => {
        impl InitialCrypto for $config {
            fn supports_version(&self, version: Version) -> bool {
                quic_version(version).is_ok()
            }

            fn initial_keys(
                &self,
                version: Version,
                client_dst_cid: &ConnectionId,
                side: Side,
            ) -> Result<Keys, CryptoError> {
                self.initial.initial_keys(version, client_dst_cid, side)
            }

            fn retry_integrity_tag(
                &self,
                version: Version,
                original_dst_cid: &ConnectionId,
                retry: &[u8],
            ) -> Result<[u8; TAG_LEN], CryptoError> {
                self.initial
                    .retry_integrity_tag(version, original_dst_cid, retry)
            }

            fn supports_multipath(&self) -> bool {
                self.has_path_keys()
            }
        }
    };
}

pub(crate) use initial_crypto;

initial_crypto!(ClientConfig);
initial_crypto!(ServerConfig);

/// A session that TLS refused to start: a mistake in the configuration, as
/// nothing was received yet.
fn start_error(error: browntls::Error) -> CryptoError {
    CryptoError::Other(error.to_string().into())
}

impl ClientCrypto for ClientConfig {
    fn start_session(
        &self,
        version: Version,
        server_name: &str,
        transport_parameters: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        let version = quic_version(version)?;
        let name = ServerName::try_from(server_name)
            .map_err(|_| CryptoError::InvalidServerName)?
            .to_owned();
        TlsSession::client(self.tls.clone(), version, name, transport_parameters)
            .map(|session| Box::new(session) as Box<dyn Session>)
            .map_err(start_error)
    }
}

impl ServerCrypto for ServerConfig {
    fn start_session(
        &self,
        version: Version,
        transport_parameters: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        let version = quic_version(version)?;
        TlsSession::server(self.tls.clone(), version, transport_parameters)
            .map(|session| Box::new(session) as Box<dyn Session>)
            .map_err(start_error)
    }

    fn start_open_session(&self, version: Version) -> Result<Box<dyn Session>, CryptoError> {
        let source = Source::Fixed(self.clone());
        let session = TlsSession::accepting_server(source, quic_version(version)?, None);
        Ok(Box::new(session))
    }
}

#[cfg(all(test, feature = "native"))]
#[allow(clippy::unwrap_used)]
mod tests;
