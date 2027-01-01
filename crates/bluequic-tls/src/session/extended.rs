//! Extended Key Update (draft-ietf-quic-extended-key-update-03), which browntls
//! negotiates and computes.

use alloc::vec::Vec;

use bluequic_core::TransportError;
use bluequic_core::crypto::{CryptoError, KeyChange};
use browntls::Error;

use super::{Flight, Tls, TlsSession, export_failed};
use crate::keys::packet_keys;

impl TlsSession {
    /// Takes the keys of an exchange that the last input completed, and goes
    /// on with the input that TLS kept back until then.
    ///
    /// The response that leads to them is among the output already. TLS has no
    /// other keys before [`Self::confirm_exchange`], and refuses a further
    /// request until then.
    pub(super) fn take_new_keys(&mut self) -> Result<(), TransportError> {
        let Tls::Running(conn) = &mut self.tls else {
            return Ok(());
        };
        let Some(update) = conn.take_extended_key_update() else {
            return Ok(());
        };
        let result = conn.read_hs(&[]);
        self.to_send.push_back(Flight {
            bytes: Vec::new(),
            change: Some(KeyChange::Extended {
                keys: packet_keys(update.keys),
                initiated: update.initiated,
            }),
        });
        self.check(result)?;
        self.collect();
        Ok(())
    }

    pub(super) fn start_exchange(&mut self) -> Result<(), CryptoError> {
        let conn = match (&self.failed, &mut self.tls) {
            (None, Tls::Running(conn)) => conn,
            _ => return Err(CryptoError::NotReady),
        };
        // The transport asks for an exchange only once that is so.
        conn.confirm_handshake()
            .and_then(|()| conn.start_extended_key_update())
            .map_err(|error| {
                if is_too_early(&error) {
                    CryptoError::NotReady
                } else {
                    CryptoError::Other("Extended Key Update failed to start".into())
                }
            })?;
        self.collect();
        Ok(())
    }

    pub(super) fn confirm_exchange(&mut self, generation: u64) -> Result<(), TransportError> {
        self.check_usable()?;
        let Tls::Running(conn) = &mut self.tls else {
            return Ok(());
        };
        let result = conn.confirm_extended_key_update(generation);
        self.check(result)
    }

    pub(super) fn export_at(
        &self,
        generation: u64,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        let conn = self.tls().ok_or(CryptoError::NotReady)?;
        conn.export_keying_material_at(generation, out, label, context)
            .map(|_| ())
            .map_err(|error| {
                if is_too_early(&error) {
                    CryptoError::NotReady
                } else {
                    export_failed()
                }
            })
    }
}

/// Whether TLS refused because of where the connection stands.
fn is_too_early(error: &Error) -> bool {
    matches!(
        error,
        Error::ExtendedKeyUpdate(_) | Error::HandshakeNotComplete
    )
}
