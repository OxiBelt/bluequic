//! How a server's connection starts: the endpoint only checks that a client is
//! genuine, and the connection answers it.

use alloc::vec::Vec;

use super::{Connection, Datagram, ToEndpoint};
use crate::crypto::EncryptionLevel;
use crate::time::Instant;

impl Connection {
    /// Takes the datagrams that waited for the decision to accept the client.
    /// Returns whether the first one is genuine; without that there is no
    /// connection.
    ///
    /// TLS gets none of it before [`Self::start_handshake`], because its answer
    /// is the most expensive part of a handshake and the endpoint waits for
    /// this call.
    pub(crate) fn accept_client(&mut self, now: Instant, datagrams: Vec<Datagram>) -> bool {
        let mut datagrams = datagrams.into_iter();
        let Some(first) = datagrams.next() else {
            return false;
        };
        self.waiting = Some(datagrams.collect());
        #[cfg(feature = "receive-timestamps")]
        {
            self.timestamp_basis = self.timestamp_basis.min(first.received_at);
        }
        self.log_start(now);
        let is_genuine = self.on_datagram(now, first);
        self.log_changes();
        is_genuine
    }

    /// Whether TLS has yet to get what the client sent.
    pub(super) fn is_waiting_to_start(&self) -> bool {
        self.waiting.is_some()
    }

    /// Gives TLS what the client sent so far, unless that happened already.
    pub(super) fn start_handshake(&mut self, now: Instant) {
        let Some(waiting) = self.stop_waiting() else {
            return;
        };
        if let Err(error) = self.read_crypto(now, EncryptionLevel::Initial) {
            self.fail(now, error);
        }
        // The first datagram may hold 0-RTT packets too.
        self.retry_undecryptable(now);
        for datagram in waiting {
            self.on_datagram(now, datagram);
        }
    }

    /// Returns the datagrams that wait for the start of the handshake, and
    /// tells the endpoint that they do not any more.
    pub(super) fn stop_waiting(&mut self) -> Option<Vec<Datagram>> {
        let waiting = self.waiting.take()?;
        self.endpoint_events.push_back(ToEndpoint::Started);
        Some(waiting)
    }
}
