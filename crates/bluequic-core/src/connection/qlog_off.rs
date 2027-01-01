//! What a connection logs without the feature `qlog`: nothing.

use super::{Connection, ConnectionError};
use crate::cid::ConnectionId;
use crate::codec::VarInt;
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

    pub(super) const fn log_changes(&mut self) {}

    pub(super) const fn log_closed_locally(&mut self, _: VarInt, _: &[u8]) {}

    pub(super) const fn log_closed(&mut self, _: &ConnectionError) {}
}
