//! Servers that choose their TLS configuration by ClientHello.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;

use bluequic_core::crypto::{CryptoError, InitialCrypto, Keys, ServerCrypto, Session, TAG_LEN};
use bluequic_core::{ConnectionId, Side, Version};
use browntls::AlertDescription;
use browntls::crypto::CryptoProvider;
use browntls::server::ClientHello;

use crate::config::{ServerConfig, initial_crypto};
use crate::error::ConfigError;
use crate::keys::{InitialSuite, quic_version};
use crate::session::{Source, TlsSession};

/// The configuration for one connection, or the alert that refuses it.
pub(crate) type Choice = Result<ServerConfig, AlertDescription>;

/// A choice that takes time.
pub(crate) type PendingChoice = Pin<Box<dyn Future<Output = Choice> + Send>>;

pub(crate) enum Answer {
    Now(Choice),
    Later(PendingChoice),
}

pub(crate) type Choose = dyn Fn(ClientHello<'_>) -> Answer + Send + Sync;

/// A server's TLS configuration that is chosen for each connection, once its
/// ClientHello has arrived.
///
/// It takes the place of a [`ServerConfig`] where the server name, the
/// application protocols or anything else in the ClientHello decides on more
/// than the certificate, such as on client authentication. For certificates
/// alone, a `ResolvesServerCert` in a single configuration is enough.
///
/// The choice is the [`ServerConfig`] to go on with, or the alert that
/// refuses the client, such as
/// [`UnrecognisedName`](AlertDescription::UnrecognisedName).
///
/// ```
/// use std::collections::HashMap;
///
/// use bluequic_tls::browntls::AlertDescription;
/// use bluequic_tls::browntls::crypto::CryptoProvider;
/// use bluequic_tls::{ConfigError, ServerConfig, ServerConfigChooser};
///
/// /// Serves each name with a configuration of its own.
/// fn by_name(
///     provider: &CryptoProvider,
///     configs: HashMap<String, ServerConfig>,
/// ) -> Result<ServerConfigChooser, ConfigError> {
///     ServerConfigChooser::new(provider, move |hello| {
///         let config = hello.server_name().and_then(|name| configs.get(name));
///         config.cloned().ok_or(AlertDescription::UnrecognisedName)
///     })
/// }
/// ```
///
/// # What the choice can rely on
///
/// Nothing in a ClientHello is authenticated yet, and anyone can send one with
/// any name. With Encrypted Client Hello the choice sees the outer
/// ClientHello, whose server name is the public name; the inner one is
/// decrypted with the configuration chosen.
///
/// The transport parameters of the server do not depend on the choice. So if
/// they offer several paths (`TransportConfig::max_paths`), the cipher suites
/// of every configuration to choose from must support them
/// (`supports_quic_multipath` in browntls). Those of browntls's own providers
/// do; with others, the connection fails once such a configuration is chosen.
///
/// # Resumption
///
/// browntls resumes a session if the configuration chosen can read its ticket
/// and the server name is the same. It does not check again how the client
/// was authenticated. So configurations that authenticate clients differently
/// must share neither `session_storage` nor `ticketer`: a client could get a
/// ticket from the one that asks for less and use it with the other. Every
/// browntls configuration that is built has its own, but a clone shares them.
///
/// So keep the configurations to choose from. One that is built for a single
/// connection knows no tickets, and its clients never resume.
#[derive(Clone)]
pub struct ServerConfigChooser {
    initial: InitialSuite,
    has_path_keys: bool,
    choose: Arc<Choose>,
}

impl ServerConfigChooser {
    /// Chooses with `choose`, at once.
    ///
    /// `choose` runs while the connection processes the ClientHello and must
    /// not block; see [`Self::new_async`] for a choice that has to wait. If it
    /// panics, the session has failed.
    ///
    /// Initial packets, which come before the choice, are protected with
    /// `provider`, and several paths are offered only if its cipher suites
    /// support them. Fails if it lacks TLS_AES_128_GCM_SHA256.
    pub fn new(
        provider: &CryptoProvider,
        choose: impl Fn(ClientHello<'_>) -> Choice + Send + Sync + 'static,
    ) -> Result<Self, ConfigError> {
        Self::with(provider, move |hello| Answer::Now(choose(hello)))
    }

    /// Chooses with the future that `choose` returns, which may wait, for
    /// example to load a certificate.
    ///
    /// The ClientHello is gone by the time the future runs, so `choose` takes
    /// out of it what the future needs:
    ///
    /// ```
    /// use bluequic_tls::browntls::AlertDescription;
    /// use bluequic_tls::browntls::crypto::CryptoProvider;
    /// use bluequic_tls::{ConfigError, ServerConfig, ServerConfigChooser};
    ///
    /// /// The application's lookup.
    /// async fn load(name: Option<String>) -> Option<ServerConfig> {
    /// #   let _ = name;
    /// #   None
    /// }
    ///
    /// fn loading(provider: &CryptoProvider) -> Result<ServerConfigChooser, ConfigError> {
    ///     ServerConfigChooser::new_async(provider, |hello| {
    ///         let name = hello.server_name().map(str::to_owned);
    ///         async { load(name).await.ok_or(AlertDescription::UnrecognisedName) }
    ///     })
    /// }
    /// ```
    ///
    /// The endpoints of `bluequic-tokio` run the future in the connection's
    /// task. Without them, call [`TlsSession::poll_server_config`].
    ///
    /// The transport acknowledges packets meanwhile. The future is dropped
    /// with the session.
    ///
    /// One datagram is enough to start the future, and its source address can
    /// be forged. If the choice is expensive, have clients prove their address
    /// first (`Incoming::retry`). Nor does the transport limit how long it
    /// takes, as a client that keeps sending keeps its connection from timing
    /// out: give the future a timeout.
    pub fn new_async<F>(
        provider: &CryptoProvider,
        choose: impl Fn(ClientHello<'_>) -> F + Send + Sync + 'static,
    ) -> Result<Self, ConfigError>
    where
        F: Future<Output = Choice> + Send + 'static,
    {
        Self::with(provider, move |hello| {
            Answer::Later(Box::pin(choose(hello)))
        })
    }

    fn start(
        &self,
        version: Version,
        params: Option<Vec<u8>>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        let source = Source::Choice(self.choose.clone());
        let session = TlsSession::accepting_server(source, quic_version(version)?, params);
        Ok(Box::new(session))
    }

    fn with(
        provider: &CryptoProvider,
        choose: impl Fn(ClientHello<'_>) -> Answer + Send + Sync + 'static,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            initial: InitialSuite::new(provider)?,
            has_path_keys: provider.supports_quic_multipath(),
            choose: Arc::new(choose),
        })
    }

    fn has_path_keys(&self) -> bool {
        self.has_path_keys
    }
}

initial_crypto!(ServerConfigChooser);

impl ServerCrypto for ServerConfigChooser {
    fn start_session(
        &self,
        version: Version,
        transport_parameters: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        self.start(version, Some(transport_parameters))
    }

    fn start_open_session(&self, version: Version) -> Result<Box<dyn Session>, CryptoError> {
        self.start(version, None)
    }
}

impl fmt::Debug for ServerConfigChooser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfigChooser")
            .field("initial", &self.initial)
            .finish_non_exhaustive()
    }
}
