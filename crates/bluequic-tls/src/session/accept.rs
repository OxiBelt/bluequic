//! A server session up to the choice of its configuration.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem;
use core::task::{Context, Poll};

use bluequic_core::{Side, TransportError, TransportErrorCode, TransportParameters};
use browntls::quic::{Accepted, Acceptor, ServerConnection, Version};
use browntls::{AlertDescription, Error};

use super::{Tls, TlsSession, violation};
use crate::ServerConfig;
use crate::chooser::{Answer, Choice, Choose, PendingChoice};
use crate::early_data;
use crate::error::transport_error;

/// Where the configuration comes from.
pub(crate) enum Source {
    Fixed(ServerConfig),
    Choice(Arc<Choose>),
}

/// A server that reads the ClientHello.
pub(super) struct Reading {
    acceptor: Acceptor,
    source: Source,
    version: Version,
    /// `None` if they depend on the ClientHello.
    params: Option<Vec<u8>>,
}

/// A server that waits for its transport parameters.
pub(super) struct Undecided {
    accepted: Accepted,
    source: Source,
    version: Version,
}

impl Undecided {
    pub(super) fn set_version(&mut self, version: Version) {
        self.version = version;
    }

    pub(super) fn client_parameters(&self) -> &[u8] {
        self.accepted.quic_transport_parameters()
    }
}

/// A server that waits for its configuration.
pub(super) struct Choosing {
    accepted: Accepted,
    choice: PendingChoice,
    terms: Terms,
}

/// What QUIC decided for a server.
struct Terms {
    /// The version to go on in.
    version: Version,
    params: Vec<u8>,
}

/// The terms for 0-RTT of a server that sends `params`: what goes into its
/// tickets, and its limits. `None` if it has to refuse 0-RTT, as there is
/// nothing to compare and TLS alone would accept it.
pub(super) fn zero_rtt_terms(params: &[u8]) -> Option<(Vec<u8>, TransportParameters)> {
    let limits = TransportParameters::decode(Side::Server, params).ok()?;
    Some((early_data::stored(&limits)?, limits))
}

/// Whether a server that sends `params` offers several paths (RFC 10069 §2.1).
fn offers_paths(params: &[u8]) -> bool {
    TransportParameters::decode(Side::Server, params)
        .is_ok_and(|params| params.initial_max_path_id.is_some())
}

/// The connection that goes on from `accepted` with `config`.
fn configure(
    mut accepted: Accepted,
    config: &ServerConfig,
    terms: Terms,
) -> Result<ServerConnection, (Error, Option<AlertDescription>)> {
    let Terms { version, params } = terms;
    let config = config.tls().clone();
    let Some((stored, limits)) = zero_rtt_terms(&params) else {
        accepted.reject_early_data();
        return accepted.into_connection_with_version(config, version, params);
    };
    accepted.set_zero_rtt_check(move |attempt| {
        early_data::permitted(&limits, attempt.resumption_data())
    });
    let mut conn = accepted.into_connection_with_version(config, version, params)?;
    // In time, as tickets follow the client's Finished.
    conn.set_resumption_data(&stored);
    Ok(conn)
}

impl TlsSession {
    /// A server that reads the ClientHello before it has its configuration, or
    /// before it has its transport parameters, which are `None` then.
    pub(crate) fn accepting_server(
        source: Source,
        version: Version,
        params: Option<Vec<u8>>,
    ) -> Self {
        Self::new(Tls::Reading(Box::new(Reading {
            acceptor: Acceptor::new(version),
            source,
            version,
            params,
        })))
    }

    /// Whether the ClientHello has arrived and the server waits for the
    /// choice of its configuration, as it can with
    /// [`ServerConfigChooser::new_async`](crate::ServerConfigChooser::new_async).
    pub fn is_choosing_config(&self) -> bool {
        matches!(self.tls, Tls::Choosing(_))
    }

    /// Runs the choice of the server's configuration, if the session
    /// [waits](Self::is_choosing_config) for it.
    ///
    /// `Ok(true)` means that the handshake went on, so
    /// [`Session::write_handshake`] may have output. After `Ok(false)` nothing
    /// changed; a choice in progress wakes `cx` when it can go on. An error
    /// closes the connection, like one from [`Session::read_handshake`];
    /// [`Session::write_handshake`] returns it too, so the transport learns
    /// of it either way.
    ///
    /// [`Session::read_handshake`]: bluequic_core::crypto::Session::read_handshake
    /// [`Session::write_handshake`]: bluequic_core::crypto::Session::write_handshake
    pub fn poll_server_config(&mut self, cx: &mut Context<'_>) -> Result<bool, TransportError> {
        if !self.is_choosing_config() {
            return Ok(false);
        }
        // Taken out, so that the session has failed if the choice panics.
        let Tls::Choosing(mut choosing) = mem::replace(&mut self.tls, Tls::Over) else {
            return Ok(false);
        };
        let Poll::Ready(choice) = choosing.choice.as_mut().poll(cx) else {
            self.tls = Tls::Choosing(choosing);
            return Ok(false);
        };
        let Choosing {
            accepted, terms, ..
        } = *choosing;
        self.go_on(accepted, choice, terms).map(|()| true)
    }

    /// Reads data while there is no configuration.
    pub(super) fn read_client_hello(&mut self, data: &[u8]) -> Result<(), TransportError> {
        let mut reading = match mem::replace(&mut self.tls, Tls::Over) {
            Tls::Reading(reading) => reading,
            // The client has nothing to say before it has an answer.
            Tls::Undecided(_) | Tls::Choosing(_) => {
                let error = violation("handshake data behind the ClientHello");
                return Err(self.fail(error, None));
            }
            // The caller checked that this is a session without a connection
            // that can go on.
            tls @ (Tls::Running(_) | Tls::Over) => {
                self.tls = tls;
                return self.check_usable();
            }
        };
        let accepted = match reading.acceptor.read_hs(data) {
            Ok(Some(accepted)) => accepted,
            Ok(None) => {
                self.tls = Tls::Reading(reading);
                return Ok(());
            }
            Err((source, alert)) => {
                let error = transport_error(&source, alert);
                return Err(self.fail(error, Some(source)));
            }
        };
        let Reading {
            source,
            version,
            params,
            ..
        } = *reading;
        match params {
            Some(params) => self.configure(accepted, source, Terms { version, params }),
            None => {
                self.tls = Tls::Undecided(Box::new(Undecided {
                    accepted,
                    source,
                    version,
                }));
                Ok(())
            }
        }
    }

    /// Takes the transport parameters of a server that has yet to get them.
    pub(super) fn take_parameters(&mut self, params: Vec<u8>) -> Result<(), TransportError> {
        match mem::replace(&mut self.tls, Tls::Over) {
            Tls::Reading(mut reading) => {
                reading.params = Some(params);
                self.tls = Tls::Reading(reading);
                Ok(())
            }
            Tls::Undecided(undecided) => {
                let Undecided {
                    accepted,
                    source,
                    version,
                } = *undecided;
                self.configure(accepted, source, Terms { version, params })
            }
            tls @ (Tls::Choosing(_) | Tls::Running(_) | Tls::Over) => {
                self.tls = tls;
                Err(TransportError::new(
                    TransportErrorCode::INTERNAL_ERROR,
                    "TLS has its transport parameters already",
                ))
            }
        }
    }

    /// Goes on with the configuration, or waits until it is chosen.
    fn configure(
        &mut self,
        accepted: Accepted,
        source: Source,
        terms: Terms,
    ) -> Result<(), TransportError> {
        let choose = match source {
            Source::Fixed(config) => return self.go_on(accepted, Ok(config), terms),
            Source::Choice(choose) => choose,
        };
        match choose(accepted.client_hello()) {
            Answer::Now(choice) => self.go_on(accepted, choice, terms),
            Answer::Later(choice) => {
                self.tls = Tls::Choosing(Box::new(Choosing {
                    accepted,
                    choice,
                    terms,
                }));
                Ok(())
            }
        }
    }

    /// Goes on with the configuration chosen.
    fn go_on(
        &mut self,
        accepted: Accepted,
        choice: Choice,
        terms: Terms,
    ) -> Result<(), TransportError> {
        let config = match choice {
            Ok(config) => config,
            // The peer sees the same as if TLS had raised the alert.
            Err(alert) => {
                let code = TransportErrorCode::crypto(alert.into());
                return Err(self.fail(TransportError::new(code, "TLS alert"), None));
            }
        };
        // The offer stands whatever the choice, and TLS may choose any suite.
        if !config.has_path_keys() && offers_paths(&terms.params) {
            let error = TransportError::new(TransportErrorCode::INTERNAL_ERROR, "TLS failed");
            let source = "the TLS configuration chosen supports only one path";
            return Err(self.fail(error, Some(Error::General(source.into()))));
        }
        match configure(accepted, &config, terms) {
            Ok(conn) => {
                self.tls = Tls::Running(conn.into());
                self.after_input(Ok(()))
            }
            Err((source, alert)) => {
                let error = transport_error(&source, alert);
                Err(self.fail(error, Some(source)))
            }
        }
    }
}
