//! What a connection logs without the feature `qlog`: nothing.

use core::ops::Range;

use super::path::Addresses;
use super::receive::Opened;
use super::{Connection, ConnectionError};
use crate::cid::{ConnectionId, ResetToken};
use crate::codec::VarInt;
use crate::crypto::EncryptionLevel;
use crate::datagram::{EcnCodepoint, Transmit};
use crate::frame::SentFrame;
use crate::packet::{InvariantHeader, Packet};
use crate::recovery::{Outcome, Space};
use crate::time::Instant;
use crate::transport_parameters::TransportParameters;
use crate::types::Version;

#[allow(clippy::unused_self)]
impl Connection {
    pub(crate) const fn start_qlog(
        &mut self,
        _: Instant,
        _: &ConnectionId,
        _: Option<&TransportParameters>,
    ) {
    }

    pub(super) const fn log_decided_version(&mut self, _: &TransportParameters) {}

    pub(super) const fn log_changed_version(&mut self) {}

    pub(super) const fn log_second_attempt(&mut self, _: &mut Self, _: &[Version]) {}

    pub(super) const fn log_start(&mut self, _: Instant) {}

    pub(super) const fn log_peer_parameters(&mut self, _: &TransportParameters) {}

    pub(super) const fn log_plaintext(&mut self, _: EncryptionLevel, _: &[u8], _: usize) {}

    pub(super) const fn log_sent(&mut self, _: EncryptionLevel, _: u64, _: bool, _: Addresses) {}

    pub(super) const fn log_received(
        &mut self,
        _: Addresses,
        _: bool,
        _: Opened,
        _: usize,
        _: &[u8],
        _: Range<usize>,
    ) {
    }

    pub(super) const fn log_dropped(
        &mut self,
        _: Addresses,
        _: Option<&Packet>,
        _: usize,
        _: &str,
    ) {
    }

    pub(super) const fn log_buffered(&mut self, _: Addresses, _: &Packet) {}

    pub(super) const fn log_retry(&mut self, _: Addresses, _: &Packet, _: &[u8], _: bool) {}

    pub(super) const fn log_version_negotiation(
        &mut self,
        _: Addresses,
        _: &InvariantHeader<'_>,
        _: usize,
    ) {
    }

    pub(super) const fn log_reset(&mut self, _: Addresses, _: Option<(usize, Option<ResetToken>)>) {
    }

    pub(super) const fn log_datagram_received(&mut self, _: usize, _: Option<EcnCodepoint>) {}

    pub(super) const fn log_datagrams_sent(&mut self, _: &Transmit) {}

    pub(super) const fn log_outcome(&mut self, _: Space, _: &Outcome) {}

    pub(super) const fn log_retransmits(&mut self, _: &[SentFrame]) {}

    pub(super) const fn log_timeouts(&mut self, _: Instant) {}

    pub(super) const fn log_validated(&mut self, _: Addresses) {}

    pub(super) const fn log_stream_call(&mut self) {}

    pub(super) const fn log_changes(&mut self) {}

    pub(super) const fn log_closed_locally(&mut self, _: VarInt, _: &[u8]) {}

    pub(super) const fn log_closed(&mut self, _: &ConnectionError) {}
}
