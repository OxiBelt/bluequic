//! Extended Key Update (draft-ietf-quic-extended-key-update-03) as handles
//! see it. The transport does all of the work, timers included.

use super::{Connection, State};
use crate::error::ConnectionError;

impl State {
    /// The generation of the current keys, if Extended Key Update makes them.
    fn key_generation(&self) -> Option<u64> {
        let transport = &self.transport;
        transport
            .uses_extended_key_update()
            .then(|| transport.key_generation())
    }
}

impl Connection {
    /// How many times Extended Key Update replaced the keys that this side
    /// sends with.
    ///
    /// `None` if the two sides did not negotiate it, and until the handshake
    /// [completed](Self::is_connected).
    pub fn key_generation(&self) -> Option<u64> {
        self.0.0.lock().key_generation()
    }

    /// Waits until an Extended Key Update brought keys of a later generation
    /// than `after`, and returns the generation of the current keys.
    ///
    /// Either side may have started it: the application with
    /// [`update_keys`](Self::update_keys), or the connection by itself. No
    /// generation is missed between two calls if each passes what the one
    /// before returned, but several may pass at once. One that came before
    /// the connection ended is still returned, and the next call fails.
    ///
    /// Without Extended Key Update this waits until the connection ends. See
    /// [`key_generation`](Self::key_generation).
    ///
    /// An application that protects data with keying material of the
    /// connection can change it along with the keys:
    ///
    /// ```
    /// use bluequic_tokio::bluequic::crypto::CryptoError;
    /// use bluequic_tokio::{Connection, ConnectionError};
    ///
    /// async fn follow(connection: &Connection) -> Result<(), ConnectionError> {
    ///     let mut generation = 0;
    ///     loop {
    ///         let mut key = [0; 32];
    ///         let exported: Result<(), CryptoError> = connection.with_session(|session| {
    ///             session.export_generation_keying_material(generation, &mut key, b"label", None)
    ///         });
    ///         if exported.is_ok() {
    ///             // Use `key`, and tell the peer that it is of `generation`.
    ///         }
    ///         generation = connection.keys_updated(generation).await?;
    ///     }
    /// }
    /// ```
    ///
    /// The session keeps the secrets of the newest generation and of the one
    /// before it. The peer can be one generation behind or ahead for a moment.
    /// Once neither side uses keys of the earlier one, drop its secret with
    /// [`discard_exporter`](Self::discard_exporter).
    pub async fn keys_updated(&self, after: u64) -> Result<u64, ConnectionError> {
        let shared = &self.0.0;
        let later = |state: &mut State| state.key_generation().filter(|now| *now > after);
        shared.wait(&shared.keys_updated, later).await
    }

    /// Drops the secret that keying material of `generation` is exported from.
    ///
    /// Whoever learns the secret can compute that keying material. Only the
    /// application knows when both sides are done with it. If it does not say
    /// so, the next Extended Key Update drops the secret.
    ///
    /// Nothing happens if `generation` is the [current
    /// one](Self::key_generation) or a later one, or if its secret is gone.
    pub fn discard_exporter(&self, generation: u64) {
        self.0.0.lock().transport.discard_exporter(generation);
    }
}
