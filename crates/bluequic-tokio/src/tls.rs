//! The I/O side of the TLS session (feature `tls`).
//!
//! What the browntls session of `bluequic-tls` needs from the network or a
//! runtime goes here.
//!
//! * [`revocation`]: answers the certificate status queries that stop a
//!   handshake.
//!
//!   Endpoints use it for every connection; see
//!   [`EndpointBuilder::session_driver`](crate::EndpointBuilder::session_driver).
//! * [`Connection::with_tls`]: what TLS negotiated.
//! * [`ConnectionError::Tls`](crate::ConnectionError::Tls): why TLS failed.
//!
//! # 0-RTT
//!
//! A client resumes and sends 0-RTT data if its browntls configuration has
//! `enable_early_data`, keeps its session store between connections and has a
//! verifier that asks for no certificate status. The server's needs a
//! `max_early_data_size` of `u32::MAX` and, if it verifies clients, a verifier
//! of that kind too. Then
//! [`Connecting::into_early`](crate::Connecting::into_early) gives a connection
//! that sends at once.

pub mod revocation;

use std::any::Any;

pub use bluequic_tls;
use bluequic_tls::TlsSession;

use crate::Connection;

impl Connection {
    /// Reads from the browntls session, or returns `None` if the application
    /// configured another one.
    ///
    /// ```
    /// use bluequic_tokio::Connection;
    /// use bluequic_tokio::tls::bluequic_tls::browntls::pki_types::CertificateDer;
    ///
    /// /// The certificate of the peer, once the handshake is complete.
    /// fn certificate(connection: &Connection) -> Option<CertificateDer<'static>> {
    ///     connection.with_tls(|session| {
    ///         let chain = session.tls().peer_certificates()?;
    ///         chain.first().map(|cert| cert.clone().into_owned())
    ///     })?
    /// }
    /// ```
    ///
    /// Until the handshake [completed](Connection::is_connected), nothing
    /// here is certain: an attacker may have chosen it.
    ///
    /// The connection stands still meanwhile, so `read` must not block or
    /// use this connection.
    pub fn with_tls<T>(&self, read: impl FnOnce(&TlsSession) -> T) -> Option<T> {
        self.with_session(|session| {
            let session: &dyn Any = session;
            session.downcast_ref().map(read)
        })
    }
}
