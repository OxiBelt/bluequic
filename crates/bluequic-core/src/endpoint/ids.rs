//! Issuing connection IDs (RFC 9000 §5.1).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use super::{ConnectionHandle, Endpoint};
use crate::cid::{ConnectionId, MAX_CID_LEN, ResetToken};
use crate::cid_generator::ConnectionIdGenerator;
use crate::config::TransportConfig;
use crate::connection::{ConnectionEvent, MAX_PATHS, ToConnection};
use crate::crypto::{CryptoError, InitialCrypto};

/// How often a generator may repeat connection IDs that are in use.
const MAX_ATTEMPTS: usize = 256;

/// A generator whose connection IDs do not have the
/// [length](crate::EndpointConfig::connection_id_len) of those of the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongConnectionIdLength {
    /// The length of the endpoint's connection IDs.
    pub expected: usize,
    /// The length of those of the generator.
    pub actual: usize,
}

impl fmt::Display for WrongConnectionIdLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { expected, actual } = self;
        write!(
            f,
            "connection IDs of {actual} bytes for an endpoint with {expected}"
        )
    }
}

impl core::error::Error for WrongConnectionIdLength {}

impl Endpoint {
    /// Has another generator choose all connection IDs from now on; without
    /// one they are random.
    ///
    /// Connections keep those they have: call [`Self::renew_ids`] for each of
    /// them if they should not. All connection IDs of an endpoint have the
    /// same length, because the header of a packet does not tell it.
    pub fn set_connection_ids(
        &mut self,
        generator: Option<Box<dyn ConnectionIdGenerator>>,
    ) -> Result<(), WrongConnectionIdLength> {
        if let Some(generator) = &generator {
            let expected = self.config.connection_id_len;
            let actual = generator.connection_id_len();
            if expected != actual || actual == 0 {
                return Err(WrongConnectionIdLength { expected, actual });
            }
        }
        self.generator = generator;
        Ok(())
    }

    /// How many more connection IDs the generator has, see
    /// [`ConnectionIdGenerator::remaining`].
    pub fn remaining_connection_ids(&self) -> Option<u64> {
        self.generator.as_ref()?.remaining()
    }

    /// Has a connection replace the connection IDs that it issued. The caller
    /// passes the event to [`Connection::handle_event`]; it must not get lost,
    /// nor overtake events that the endpoint returned before.
    /// Returns `None` if there is no such connection, or if this endpoint uses
    /// no connection IDs.
    ///
    /// The peer uses the new ones as soon as it knows them. The old ones still
    /// lead to the connection until the peer retired them.
    ///
    /// Only one replacement runs at a time: another one starts when the peer
    /// retired all that the last one replaced. A peer that does not, against RFC
    /// 9000 §5.1.2, keeps the connection from ever using a newer generator. The
    /// application can close connections that should not outlive a configuration.
    ///
    /// [`Connection::handle_event`]: crate::Connection::handle_event
    pub fn renew_ids(&self, handle: ConnectionHandle) -> Option<ConnectionEvent> {
        let has_ids = self.config.connection_id_len > 0;
        (has_ids && self.connections.contains_key(&handle))
            .then_some(ConnectionEvent(ToConnection::RenewIds))
    }

    /// How many connection IDs lead to connections, for tests.
    #[cfg(all(test, feature = "testing"))]
    pub(crate) fn issued_ids(&self) -> usize {
        self.ids.len()
    }

    /// Whether connections get connection IDs beyond the first.
    pub(super) fn has_spare_ids(&self) -> bool {
        (self.generator.as_ref()).is_none_or(|generator| generator.has_spares())
    }

    /// The `initial_max_path_id` of a connection, if it can have multiple
    /// paths: each needs connection IDs of its own (RFC 10069 §2.1).
    pub(super) fn max_path_id(
        &self,
        config: &TransportConfig,
        crypto: &dyn InitialCrypto,
    ) -> Option<u32> {
        let has_ids = self.config.connection_id_len > 0 && self.has_spare_ids();
        let paths = config.max_paths?.get().min(MAX_PATHS);
        (has_ids && crypto.supports_multipath()).then_some(paths - 1)
    }

    /// Issues connection IDs for a path to a connection that asked for
    /// `requested`. `has_any` is false if the peer is to retire all of those it has.
    pub(super) fn issue_ids(
        &mut self,
        handle: ConnectionHandle,
        path: u32,
        requested: usize,
        has_any: bool,
    ) -> Option<ConnectionEvent> {
        let count = if self.has_spare_ids() {
            requested
        } else {
            requested.min(usize::from(!has_any))
        };
        let mut ids = Vec::new();
        for _ in 0..count {
            // With fewer the peer can move less often, no more.
            let Ok(id) = self.new_id() else {
                break;
            };
            let entry = self.connections.get_mut(&handle)?;
            self.ids.insert(id.0, handle);
            entry.ids.insert(id.0);
            ids.push(id);
        }
        Some(ConnectionEvent(ToConnection::Ids {
            path,
            requested,
            ids,
        }))
    }

    /// A connection ID that is not in use, and its reset token.
    pub(super) fn new_id(&mut self) -> Result<(ConnectionId, ResetToken), CryptoError> {
        let len = self.config.connection_id_len;
        for _ in 0..MAX_ATTEMPTS {
            let random = &*self.config.random;
            let id = if let Some(generator) = &mut self.generator {
                generator.generate(random)?
            } else {
                let mut bytes = [0; MAX_CID_LEN];
                random.fill(&mut bytes[..len])?;
                ConnectionId::new(&bytes[..len]).unwrap_or(ConnectionId::EMPTY)
            };
            if id.len() != len {
                break;
            }
            if id.is_empty() || !self.ids.contains_key(&id) {
                return Ok((id, self.config.reset_key.reset_token(&id)));
            }
        }
        Err(CryptoError::Other("no new connection ID".into()))
    }
}
