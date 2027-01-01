//! The TLS handshake of one connection, by encryption level (RFC 9001 §4).
//!
//! [`browntls::quic`] reads handshake bytes without being told their
//! encryption level, and moves to the next level inside a call. So
//! [`TlsSession`] collects what TLS has to send right after every input: the
//! key changes among it tell the level TLS reads at from then on, and data at
//! any other level is refused before TLS sees it (§4.1.3).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use bluequic_core::crypto::{CryptoError, DirectionalKeys, EncryptionLevel, KeyChange, Session};
use bluequic_core::{TransportError, TransportErrorCode, Version};
use browntls::Error;
use browntls::pki_types::ServerName;
use browntls::quic::{self, Connection};
use browntls::revocation::{RevocationQuery, RevocationResponse};

use crate::early_data;
use crate::error::transport_error;
use crate::keys::{directional, key_change, quic_version};

mod accept;
#[cfg(feature = "extended-key-update")]
mod extended;

pub(crate) use accept::Source;
use accept::{Choosing, Reading, Undecided, zero_rtt_terms};

/// Handshake bytes of one level, and the keys that follow them.
struct Flight {
    bytes: Vec<u8>,
    change: Option<KeyChange>,
}

/// How far TLS is.
#[allow(
    clippy::large_enum_variant,
    reason = "a session spends its life in the largest one"
)]
enum Tls {
    /// A server without a configuration, or without its transport parameters,
    /// reads the ClientHello.
    Reading(Box<Reading>),
    /// It waits for its transport parameters.
    Undecided(Box<Undecided>),
    /// It waits for the choice of its configuration.
    Choosing(Box<Choosing>),
    /// All others: browntls has a connection.
    Running(Connection),
    /// The session failed before there was one, or the choice panicked.
    Over,
}

/// The TLS session of one connection.
///
/// The transport drives it through [`Session`].
///
/// # Certificate status queries
///
/// If the browntls configuration asks for certificate status, TLS may stop
/// with a query in [`Self::pending_revocation`]. Whoever can answer it
/// downcasts the transport's session to this type, passes the answer to
/// [`Self::resolve_revocation`], and has the transport ask for output.
///
/// # Servers that choose their configuration
///
/// The session of a [`ServerConfigChooser`](crate::ServerConfigChooser) may
/// stop in the same way until the choice is made: see
/// [`Self::poll_server_config`].
pub struct TlsSession {
    tls: Tls,
    /// What the transport has not taken yet.
    to_send: VecDeque<Flight>,
    /// Whether TLS moved on from the Initial level.
    past_initial: bool,
    /// On a client that offers 0-RTT, the server's transport parameters from
    /// the connection its ticket is from.
    remembered: Option<Vec<u8>>,
    /// Whether the transport has the 0-RTT keys already.
    zero_rtt_keys_taken: bool,
    /// Whether 0-RTT was accepted, once that is decided.
    zero_rtt_accepted: Option<bool>,
    /// The failure that ended the session, for the peer and as TLS put it.
    failed: Option<(TransportError, Option<Error>)>,
}

impl TlsSession {
    pub(crate) fn client(
        config: Arc<browntls::ClientConfig>,
        version: quic::Version,
        name: ServerName<'static>,
        params: Vec<u8>,
    ) -> Result<Self, Error> {
        let conn = quic::ClientConnection::new(config, version, name, params)?;
        let mut session = Self::new(Tls::Running(conn.into()));
        session.collect();
        let offer = session.tls().filter(|conn| conn.zero_rtt_keys().is_some());
        match offer.map(Connection::quic_transport_parameters) {
            Some(remembered) => session.remembered = remembered.map(<[u8]>::to_vec),
            None => session.zero_rtt_accepted = Some(false),
        }
        Ok(session)
    }

    pub(crate) fn server(
        config: Arc<browntls::ServerConfig>,
        version: quic::Version,
        params: Vec<u8>,
    ) -> Result<Self, Error> {
        let terms = zero_rtt_terms(&params);
        let mut conn = quic::ServerConnection::new(config, version, params)?;
        match terms {
            Some((stored, limits)) => {
                conn.set_resumption_data(&stored);
                conn.set_zero_rtt_check(move |attempt| {
                    early_data::permitted(&limits, attempt.resumption_data())
                });
            }
            // Nothing to compare: without a check TLS would accept 0-RTT.
            None => conn.reject_early_data(),
        }
        Ok(Self::new(Tls::Running(conn.into())))
    }

    fn new(tls: Tls) -> Self {
        Self {
            tls,
            to_send: VecDeque::new(),
            past_initial: false,
            remembered: None,
            zero_rtt_keys_taken: false,
            zero_rtt_accepted: None,
            failed: None,
        }
    }

    /// The browntls connection, for what TLS negotiated: the cipher suite,
    /// key exchange group, peer certificates, resumption and more.
    ///
    /// `None` on a server that has yet to
    /// [choose](crate::ServerConfigChooser) its configuration or the version of
    /// QUIC, or failed before.
    pub fn tls(&self) -> Option<&Connection> {
        match &self.tls {
            Tls::Running(conn) => Some(conn),
            Tls::Reading(_) | Tls::Undecided(_) | Tls::Choosing(_) | Tls::Over => None,
        }
    }

    /// Why TLS failed, if it did, with details that the peer does not get.
    pub fn tls_error(&self) -> Option<&Error> {
        self.failed.as_ref()?.1.as_ref()
    }

    /// The certificate status query that TLS waits for, if any. A session
    /// that failed waits for nothing.
    pub fn pending_revocation(&self) -> Option<&RevocationQuery> {
        match self.failed {
            Some(_) => None,
            None => self.tls()?.pending_revocation(),
        }
    }

    /// Answers the pending query with this `id` and goes on with the
    /// handshake, including bytes received in the meantime.
    ///
    /// Afterwards [`Session::write_handshake`] may have output although
    /// nothing arrived. An error closes the connection, like one from
    /// [`Session::read_handshake`]; [`Session::write_handshake`] returns it
    /// too, so the transport learns of it either way. An answer to a query that is not pending
    /// is ignored, and the result is `Ok(false)`.
    pub fn resolve_revocation(
        &mut self,
        id: u64,
        response: RevocationResponse,
    ) -> Result<bool, TransportError> {
        self.check_usable()?;
        if self.pending_revocation().map(RevocationQuery::id) != Some(id) {
            return Ok(false);
        }
        let Tls::Running(conn) = &mut self.tls else {
            return Ok(false);
        };
        let result = conn.resolve_peer_revocation(id, response);
        self.after_input(result).map(|()| true)
    }

    /// The level TLS reads handshake bytes at now.
    fn read_level(&self) -> EncryptionLevel {
        if !self.is_handshaking() {
            EncryptionLevel::OneRtt
        } else if self.past_initial {
            EncryptionLevel::Handshake
        } else {
            EncryptionLevel::Initial
        }
    }

    fn check_usable(&self) -> Result<(), TransportError> {
        match (&self.failed, &self.tls) {
            (Some((error, _)), _) => Err(error.clone()),
            // The application's choice panicked, and the caller went on.
            (None, Tls::Over) => Err(TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "TLS failed",
            )),
            (None, _) => Ok(()),
        }
    }

    /// Ends the session. What it still had to send is void.
    fn fail(&mut self, error: TransportError, source: Option<Error>) -> TransportError {
        self.to_send.clear();
        if self.tls().is_none() {
            // Ends the choice in progress.
            self.tls = Tls::Over;
        }
        self.failed = Some((error.clone(), source));
        error
    }

    /// Ends the session if TLS failed.
    fn check(&mut self, result: Result<(), Error>) -> Result<(), TransportError> {
        result.map_err(|source| {
            let error = transport_error(&source, self.tls().and_then(Connection::alert));
            self.fail(error, Some(source))
        })
    }

    fn after_input(&mut self, result: Result<(), Error>) -> Result<(), TransportError> {
        self.check(result)?;
        self.collect();
        #[cfg(feature = "extended-key-update")]
        self.take_new_keys()?;
        if self.zero_rtt_accepted.is_none() {
            self.zero_rtt_accepted = self.decide_zero_rtt();
        }
        Ok(())
    }

    /// Takes all that TLS has to send, with the key changes in between.
    fn collect(&mut self) {
        let Tls::Running(conn) = &mut self.tls else {
            return;
        };
        loop {
            let mut bytes = Vec::new();
            let change = conn.write_hs(&mut bytes);
            let change = change.map(|change| key_change(change, conn));
            let last = change.is_none();
            self.past_initial |= !last;
            if !last || !bytes.is_empty() {
                self.to_send.push_back(Flight { bytes, change });
            }
            if last {
                return;
            }
        }
    }

    fn decide_zero_rtt(&self) -> Option<bool> {
        match self.tls()? {
            // The keys go when a HelloRetryRequest or ServerHello refuses
            // 0-RTT. Otherwise the EncryptedExtensions decide.
            Connection::Client(conn) => (conn.zero_rtt_keys().is_none()
                || conn.fresh_quic_transport_parameters().is_some())
            .then(|| conn.is_early_data_accepted()),
            // A server decides with the ClientHello it goes on with.
            Connection::Server(conn) => self.past_initial.then(|| conn.is_early_data_accepted()),
        }
    }
}

fn violation(reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::PROTOCOL_VIOLATION, reason)
}

impl Session for TlsSession {
    fn read_handshake(
        &mut self,
        level: EncryptionLevel,
        data: &[u8],
    ) -> Result<(), TransportError> {
        self.check_usable()?;
        // RFC 9001 §8.3.
        if level == EncryptionLevel::ZeroRtt {
            return Err(self.fail(violation("CRYPTO frame in a 0-RTT packet"), None));
        }
        // A retransmission brings nothing new, at whatever level.
        if data.is_empty() {
            return Ok(());
        }
        if level != self.read_level() {
            let error = violation("handshake data at the wrong encryption level");
            return Err(self.fail(error, None));
        }
        let Tls::Running(conn) = &mut self.tls else {
            return self.read_client_hello(data);
        };
        let result = conn.read_hs(data);
        self.after_input(result)
    }

    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Result<Option<KeyChange>, TransportError> {
        self.check_usable()?;
        while let Some(flight) = self.to_send.pop_front() {
            out.extend_from_slice(&flight.bytes);
            if flight.change.is_some() {
                return Ok(flight.change);
            }
        }
        Ok(None)
    }

    fn is_handshaking(&self) -> bool {
        self.tls().is_none_or(|conn| conn.is_handshaking())
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        // TLS may have failed halfway through the message that has them.
        self.check_usable().ok()?;
        match self.tls()? {
            // Those of a ClientHello that a HelloRetryRequest answers are not
            // final.
            Connection::Server(_) if !self.past_initial => None,
            // Not the remembered ones of a client that offers 0-RTT.
            conn => conn.fresh_quic_transport_parameters(),
        }
    }

    fn undecided_client_parameters(&self) -> Option<&[u8]> {
        match &self.tls {
            Tls::Undecided(undecided) => Some(undecided.client_parameters()),
            Tls::Reading(_) | Tls::Choosing(_) | Tls::Running(_) | Tls::Over => None,
        }
    }

    fn set_version(&mut self, version: Version) -> Result<(), CryptoError> {
        let version = quic_version(version)?;
        let too_late = || CryptoError::Other("not the time to change the version".into());
        match &mut self.tls {
            Tls::Undecided(undecided) => {
                undecided.set_version(version);
                Ok(())
            }
            Tls::Running(conn) => conn.set_version(version).map_err(|_| too_late()),
            Tls::Reading(_) | Tls::Choosing(_) | Tls::Over => Err(too_late()),
        }
    }

    fn set_transport_parameters(&mut self, encoded: Vec<u8>) -> Result<(), TransportError> {
        self.check_usable()?;
        self.take_parameters(encoded)
    }

    fn remembered_transport_parameters(&self) -> Option<&[u8]> {
        self.remembered.as_deref()
    }

    fn zero_rtt_keys(&mut self) -> Option<DirectionalKeys> {
        // A client has them until 0-RTT is refused, a server once it accepts.
        let Tls::Running(conn) = &mut self.tls else {
            return None;
        };
        let usable = match conn {
            Connection::Client(_) => self.zero_rtt_accepted != Some(false),
            Connection::Server(_) => self.zero_rtt_accepted == Some(true),
        };
        if !usable || self.zero_rtt_keys_taken || self.failed.is_some() {
            return None;
        }
        let keys = conn.zero_rtt_keys().map(directional);
        self.zero_rtt_keys_taken = keys.is_some();
        keys
    }

    fn zero_rtt_accepted(&self) -> Option<bool> {
        self.zero_rtt_accepted
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        // TLS notes a protocol before it refuses it.
        self.check_usable().ok()?;
        self.tls()?.alpn_protocol()
    }

    fn server_name(&self) -> Option<&str> {
        match self.tls()? {
            Connection::Client(_) => None,
            Connection::Server(conn) => conn.server_name(),
        }
    }

    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        let conn = self.tls().ok_or(CryptoError::NotReady)?;
        match conn.export_keying_material(out, label, context) {
            Ok(_) => Ok(()),
            Err(Error::HandshakeNotComplete) => Err(CryptoError::NotReady),
            Err(_) => Err(export_failed()),
        }
    }

    #[cfg(feature = "extended-key-update")]
    fn start_extended_key_update(&mut self) -> Result<(), CryptoError> {
        self.start_exchange()
    }

    #[cfg(feature = "extended-key-update")]
    fn confirm_extended_key_update(&mut self, generation: u64) -> Result<(), TransportError> {
        self.confirm_exchange(generation)
    }

    #[cfg(feature = "extended-key-update")]
    fn export_generation_keying_material(
        &self,
        generation: u64,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        self.export_at(generation, out, label, context)
    }

    #[cfg(feature = "extended-key-update")]
    fn discard_exporter(&mut self, generation: u64) {
        if let Tls::Running(conn) = &mut self.tls {
            conn.discard_exporter(generation);
        }
    }
}

fn export_failed() -> CryptoError {
    CryptoError::Other("exporting keying material failed".into())
}

impl fmt::Debug for TlsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSession")
            .field("read_level", &self.read_level())
            .field("has_config", &self.tls().is_some())
            .field("zero_rtt_accepted", &self.zero_rtt_accepted)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "native"))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
