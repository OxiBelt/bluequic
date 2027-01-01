//! When a connection exchanges new keys
//! (draft-ietf-quic-extended-key-update-03).

use super::{Connection, Event};
use crate::crypto::EncryptionLevel;
use crate::error::TransportError;
use crate::recovery::Space;
use crate::time::Instant;

/// The connection failed, and is closed by now.
#[derive(Debug)]
pub(super) struct Failed;

/// The exchanges of a connection.
#[derive(Debug, Default)]
pub(super) struct Exchanges {
    /// Whether this side asked for new keys and has none yet.
    is_requested: bool,
    /// The generation the application knows of.
    generation: u64,
    /// The generation that the session knows the peer to use.
    confirmed: u64,
    /// When the interval to the next exchange began: when the current keys
    /// came into use, but not before the handshake was confirmed.
    since: Option<Instant>,
    /// When the peer last got an answer to a request.
    answered_at: Option<Instant>,
}

impl Exchanges {
    /// Starts to count the age of the first keys.
    pub(super) fn start_interval(&mut self, now: Instant) {
        self.since.get_or_insert(now);
    }
}

impl Connection {
    /// Whether both sides negotiated Extended Key Update, once the handshake is
    /// complete.
    pub fn uses_extended_key_update(&self) -> bool {
        self.is_complete && self.protection.uses_extended_key_update()
    }

    /// How many key updates preceded the keys this endpoint sends with now.
    pub fn key_generation(&self) -> u64 {
        self.protection.key_generation()
    }

    /// Drops the exporter secret of the key generation before the current one,
    /// if `generation` is that one.
    ///
    /// Whoever learns the secret can compute what was exported from it. Only
    /// the application knows when its peer no longer uses that. Without this
    /// call the secret stays until the next exchange.
    pub fn discard_exporter(&mut self, generation: u64) {
        if generation < self.key_generation() {
            self.session.discard_exporter(generation);
        }
    }

    /// Asks the peer for new keys, and returns whether that is possible now.
    pub(super) fn start_exchange(&mut self, now: Instant) -> Result<bool, Failed> {
        let permitted_at = self
            .protection
            .extended_key_update_permitted_at(self.largest_pto())
            .filter(|_| !self.is_closed() && !self.extended.is_requested);
        if permitted_at.is_none_or(|at| at > now)
            || self.session.start_extended_key_update().is_err()
        {
            return Ok(false);
        }
        self.extended.is_requested = true;
        // A request of the peer that waited crosses this one.
        let result = self
            .drive_handshake(now)
            .and_then(|()| self.read_crypto(now, EncryptionLevel::OneRtt));
        self.check(now, result)?;
        Ok(true)
    }

    /// Closes the connection after an error.
    fn check(&mut self, now: Instant, result: Result<(), TransportError>) -> Result<(), Failed> {
        result.map_err(|error| {
            self.fail(now, error);
            Failed
        })
    }

    /// When the current keys reach the age at which this side replaces them.
    fn interval_ends(&self) -> Option<Instant> {
        let interval = self.config.extended_key_update_interval?;
        // If TLS refuses, this is also the time until the next attempt.
        Some(self.extended.since? + interval.max(self.largest_pto()))
    }

    /// Starts an exchange if the keys are old or nearly used up.
    pub(super) fn start_due_exchange(&mut self, now: Instant) -> Result<(), Failed> {
        let is_old = self.interval_ends().is_some_and(|at| at <= now);
        if !self.uses_extended_key_update()
            || !(is_old || self.protection.needs_extended_key_update())
        {
            return Ok(());
        }
        let is_permitted = self.exchange_start().is_some_and(|at| at <= now);
        if !self.start_exchange(now)? && is_old && is_permitted {
            // TLS does not permit it. The timer must not stay due.
            self.extended.since = Some(now);
        }
        Ok(())
    }

    /// When an exchange is due and permitted, as far as that is known.
    fn exchange_start(&self) -> Option<Instant> {
        if self.extended.is_requested || !self.uses_extended_key_update() {
            return None;
        }
        let due = self.interval_ends()?;
        let permitted_at = self
            .protection
            .extended_key_update_permitted_at(self.largest_pto())?;
        Some(due.max(permitted_at))
    }

    /// Until when requests of the peer wait
    /// (draft-ietf-tls-extended-key-update-14 §14.3).
    ///
    /// While this side waits for a response they do not, since the response
    /// may come after a request that crossed.
    fn requests_held_until(&self) -> Option<Instant> {
        let answered_at = self
            .extended
            .answered_at
            .filter(|_| !self.extended.is_requested)?;
        Some(answered_at + self.config.extended_key_update_spacing)
    }

    /// Whether what the peer's TLS session sent has to wait.
    pub(super) fn holds_requests(&self, now: Instant) -> bool {
        self.requests_held_until().is_some_and(|until| now < until)
    }

    /// When [`Self::handle_exchange_timeout`] has something to do.
    pub(super) fn exchange_deadline(&self) -> Option<Instant> {
        let crypto = &self.spaces[Space::Data as usize].crypto_in;
        let held = self.requests_held_until().filter(|_| crypto.readable() > 0);
        [held, self.exchange_start()].into_iter().flatten().min()
    }

    /// Answers a request that waited, or starts an exchange.
    pub(super) fn handle_exchange_timeout(&mut self, now: Instant) -> Result<(), Failed> {
        let result = self.read_crypto(now, EncryptionLevel::OneRtt);
        self.check(now, result)?;
        self.start_due_exchange(now)
    }

    /// Notes that the TLS sessions agreed on new keys.
    pub(super) fn on_exchange(&mut self, now: Instant, initiated: bool) {
        self.extended.is_requested = false;
        if !initiated {
            self.extended.answered_at = Some(now);
        }
    }

    /// Tells the session of new keys once the peer uses them. This precedes the
    /// CRYPTO data of the packet that shows it, which may ask for others.
    pub(super) fn confirm_key_generation(&mut self) -> Result<(), TransportError> {
        let generation = self.protection.peer_key_generation();
        if generation == self.extended.confirmed || !self.uses_extended_key_update() {
            return Ok(());
        }
        self.extended.confirmed = generation;
        self.session.confirm_extended_key_update(generation)
    }

    /// Tells the application of new keys once this side uses them.
    pub(super) fn note_key_generation(&mut self, now: Instant) {
        let generation = self.protection.key_generation();
        if generation == self.extended.generation || !self.uses_extended_key_update() {
            return;
        }
        self.extended.generation = generation;
        self.extended.since = Some(now);
        self.events.push_back(Event::KeysUpdated { generation });
        // The peer must see the new keys, and acknowledge them, before either
        // side can drop the old ones or start another exchange.
        self.ping_pending = true;
    }
}
