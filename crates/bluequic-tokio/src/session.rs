//! Work that a handshake waits for outside the transport.

use std::fmt;
use std::sync::Arc;
use std::task::{Context, Poll};

use bluequic_core::crypto::Session;

/// Answers what the TLS session of one connection waits for, such as the
/// status of a certificate.
///
/// The connection's task polls it during the handshake, next to its socket
/// and timers, so packets are acknowledged meanwhile (RFC 9001 §4.1.4). It is
/// dropped when the handshake completes or the connection ends.
///
/// The session of a client can be replaced by a new one, if the server turns out
/// not to have the version of QUIC that the connection started in. The old one
/// has read nothing then. So a driver should not remember anything about a
/// session before that waits for something.
pub trait SessionDriver: Send + 'static {
    /// Does what can be done now and arranges for `cx` to be woken when more
    /// can be.
    ///
    /// `Ready` means that the session got an answer. The transport then calls
    /// [`Session::write_handshake`], whose error closes the connection if
    /// the answer ended the handshake, and this is called again. `Pending`
    /// means that nothing changed. The connection stands still during the
    /// call, so it must not block.
    fn poll(&mut self, cx: &mut Context<'_>, session: &mut dyn Session) -> Poll<()>;
}

/// Makes the [`SessionDriver`] of each new connection.
#[derive(Clone)]
pub(crate) struct SessionDrivers(Arc<dyn Fn() -> Box<dyn SessionDriver> + Send + Sync>);

impl SessionDrivers {
    pub(crate) fn new<D: SessionDriver>(make: impl Fn() -> D + Send + Sync + 'static) -> Self {
        Self(Arc::new(move || Box::new(make())))
    }

    pub(crate) fn make(&self) -> Box<dyn SessionDriver> {
        (self.0)()
    }
}

/// Answers certificate status queries. An answer that ends the handshake
/// leaves the session failed, and the transport hears of it from there.
#[cfg(feature = "tls")]
impl SessionDriver for crate::tls::revocation::RevocationAnswers {
    fn poll(&mut self, cx: &mut Context<'_>, session: &mut dyn Session) -> Poll<()> {
        match Self::poll(self, cx, session) {
            Ok(false) => Poll::Pending,
            Ok(true) | Err(_) => Poll::Ready(()),
        }
    }
}

impl fmt::Debug for SessionDrivers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionDrivers").finish_non_exhaustive()
    }
}
