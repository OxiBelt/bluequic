//! What a connection logs (draft-ietf-quic-qlog-quic-events-16).
//!
//! Most events are changes of a state that the connection has anyway, so
//! [`Connection::log_changes`] finds them at the end of each call by comparing
//! the state with the one it logged last. Only what leaves no state behind is
//! logged where it happens: packets, what became of them, and errors.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use core::net::SocketAddr;

use super::close::State;
use super::path::Addresses;
use super::versions::client_parameters;
use super::{Connection, ConnectionError, LaneView, Role, ZeroRtt};
use crate::cid::ConnectionId;
use crate::codec::{VarInt, put_varint};
use crate::error::TransportErrorCode;
use crate::qlog::{self, Array, Config, Hex, Importance, Object, Trace};
use crate::recovery::Space;
use crate::time::Instant;
use crate::transport_parameters::TransportParameters;
use crate::types::Version;

mod frames;
mod keys;
mod packets;
mod paths;
mod recovery;
mod streams;
mod timers;
mod tuples;

/// The log of a connection, and the state that it tells so far.
#[derive(Debug)]
pub(super) struct Log {
    trace: Trace,
    file_name: String,
    phase: Phase,
    keys: keys::KeyLog,
    /// For each path ID in use.
    recovery: BTreeMap<u32, recovery::RecoveryLog>,
    tuples: tuples::Tuples,
    /// For each path ID in use.
    paths: BTreeMap<u32, paths::PathLog>,
    timers: timers::Timers,
    /// Why the connection cannot send data.
    blocked: Option<&'static str>,
    /// The packet that is being sent.
    plaintext: Option<packets::Plaintext>,
    /// Where the events of the received datagram start.
    datagram_start: usize,
}

/// The connection states that are logged (§4.5), in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Attempted,
    HandshakeStarted,
    HandshakeComplete,
    HandshakeConfirmed,
    Closing,
    Draining,
    Closed,
}

impl Phase {
    /// The states that a connection passes one after the other.
    const HANDSHAKE: [Self; 3] = [
        Self::HandshakeStarted,
        Self::HandshakeComplete,
        Self::HandshakeConfirmed,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Attempted => "attempted",
            Self::HandshakeStarted => "handshake_started",
            Self::HandshakeComplete => "handshake_complete",
            Self::HandshakeConfirmed => "handshake_confirmed",
            Self::Closing => "closing",
            Self::Draining => "draining",
            Self::Closed => "closed",
        }
    }
}

/// The qlog of the connection, if
/// [`EndpointConfig::qlog`](crate::EndpointConfig::qlog) is set.
impl Connection {
    /// Appends the records that were logged since the last call to `out`. What
    /// comes first is the description of the log, and each record is whole.
    ///
    /// Call it when the other calls are done, and once more after the last
    /// [`EndpointEvent`](crate::EndpointEvent). The connection keeps no more than
    /// [`max_buffer`](Config::max_buffer) bytes and leaves out events beyond.
    pub fn take_qlog(&mut self, out: &mut alloc::vec::Vec<u8>) {
        let is_over = matches!(self.state, State::Drained);
        if let Some(log) = &mut self.qlog {
            log.trace.take(out, is_over);
        }
    }

    /// Stops logging, and drops the records that were not taken.
    pub fn stop_qlog(&mut self) {
        self.qlog = None;
        self.streams.log.enable(false);
        self.datagrams.log.enable(false);
    }

    /// A name for the file of the log that no other connection has, whatever
    /// the peer does: the client's first Destination Connection ID, the side
    /// of this endpoint and a random number. `None` without a log.
    pub fn qlog_file_name(&self) -> Option<&str> {
        self.qlog.as_ref().map(|log| log.file_name.as_str())
    }

    /// The log, for events of other layers that happen now. `None` without a
    /// log.
    pub fn qlog(&mut self, now: Instant) -> Option<&mut Trace> {
        self.log_start(now);
        self.undated_qlog()
    }

    /// The log, for [events](Trace::undated_event) of layers that do not know
    /// the time. `None` without a log.
    pub fn undated_qlog(&mut self) -> Option<&mut Trace> {
        self.qlog.as_mut().map(|log| &mut log.trace)
    }
}

impl Connection {
    /// Starts the log, if the configuration wants one. `first_dst_id` is the
    /// Destination Connection ID of the client's first packet, and `server` what
    /// a server declares.
    pub(crate) fn start_qlog(
        &mut self,
        now: Instant,
        first_dst_id: &ConnectionId,
        server: Option<&TransportParameters>,
    ) {
        let Some(config) = self.endpoint.qlog.clone() else {
            return;
        };
        // Without a random number the names of files could collide. The
        // connection has no use for such a random source either.
        let Ok(random) = self.random_u64() else {
            return;
        };
        let mut trace = Trace::new(config, first_dst_id, self.side, now);
        let Config {
            addresses: logs_addresses,
            ..
        } = *trace.config();
        trace.event("quic:connection_started", Importance::Base, |data| {
            // The I/O layer does not tell the local port, without which there
            // is no local address to log.
            data.object("local", |local| {
                endpoint_info(local, None, &[self.handshake_id]);
            });
            data.object("remote", |remote| {
                let address = self.path.addresses.remote;
                let address = logs_addresses.then_some(address);
                endpoint_info(remote, address, self.peer_src_id.as_slice());
            });
        });
        match (&self.role, server) {
            (Role::Client { .. }, _) => self.log_attempt(&mut trace, &[]),
            // It decides with the client's first message.
            (Role::Server { undecided, .. }, Some(server)) if undecided.is_none() => {
                self.log_accepted(&mut trace, server);
            }
            _ => {}
        }
        if let ZeroRtt::Offered(remembered) = &self.zero_rtt {
            trace.event("quic:parameters_restored", Importance::Base, |data| {
                restorable_parameters(data, remembered);
            });
        }
        trace.event("quic:connection_state_updated", Importance::Base, |data| {
            data.field("new", Phase::Attempted.name());
        });
        self.qlog = Some(Box::new(Log {
            trace,
            file_name: qlog::file_name(first_dst_id, self.side, random),
            phase: Phase::Attempted,
            keys: Default::default(),
            recovery: Default::default(),
            tuples: Default::default(),
            paths: Default::default(),
            timers: Default::default(),
            blocked: None,
            plaintext: None,
            datagram_start: 0,
        }));
        self.streams.log.enable(true);
        self.datagrams.log.enable(true);
        // The tuple of the handshake is the first one.
        self.log_tuples();
        self.log_keys();
        self.log_recovery_parameters();
        self.log_paths();
    }

    /// Logs the version in which this client starts, and what it declares.
    /// `offered` are the versions of a Version Negotiation packet, if it starts
    /// because of one.
    fn log_attempt(&self, trace: &mut Trace, offered: &[Version]) {
        let (chosen, available) = (self.versions.original, &self.versions.available);
        log_versions(trace, available, offered, Some(chosen));
        let (versions, id) = ((chosen, available.as_slice()), self.handshake_id);
        let max_path_id = self.local_max_path_id;
        let local = client_parameters(&self.endpoint, &self.config, versions, max_path_id, id);
        log_parameters(trace, "local", &local);
    }

    /// Logs the version that this server uses, and what it declares.
    fn log_accepted(&self, trace: &mut Trace, local: &TransportParameters) {
        if let Role::Server { config, .. } = &self.role {
            let own = config.accepted(&config.versions.acceptable);
            log_versions(trace, &[], &own, Some(self.versions.current));
        }
        log_parameters(trace, "local", local);
    }

    /// Like [`Self::log_accepted`], for a server that could not tell before it
    /// had the client's first message.
    pub(super) fn log_decided_version(&mut self, local: &TransportParameters) {
        // It is put back below.
        if let Some(mut log) = self.qlog.take() {
            self.log_accepted(&mut log.trace, local);
            if self.versions.current != self.versions.original {
                log.keys.on_new_version(&mut log.trace);
            }
            self.qlog = Some(log);
        }
    }

    /// Logs that the server changed the version.
    pub(super) fn log_changed_version(&mut self) {
        if let Some(log) = &mut self.qlog {
            log_versions(&mut log.trace, &[], &[], Some(self.versions.current));
            log.keys.on_new_version(&mut log.trace);
        }
    }

    /// Goes on with the log of `first`, which a Version Negotiation packet with
    /// the versions `supported` ended. This is the second attempt.
    pub(super) fn log_second_attempt(&mut self, first: &mut Self, supported: &[Version]) {
        if let Some(mut log) = first.qlog.take() {
            log.keys.on_second_attempt(&mut log.trace, self.side);
            self.log_attempt(&mut log.trace, supported);
            self.qlog = Some(log);
        }
    }

    /// Tells the log the time of a call.
    pub(super) fn log_start(&mut self, now: Instant) {
        if let Some(log) = &mut self.qlog {
            log.trace.set_time(now);
        }
    }

    /// Logs what a call changed.
    pub(super) fn log_changes(&mut self) {
        self.log_keys();
        self.log_tuples();
        self.log_paths();
        self.log_recovery();
        self.log_streams();
        self.log_blocked();
        self.log_timers();
        // The last events about a tuple come before its end.
        self.log_old_tuples();
        // It is put back below.
        let Some(mut log) = self.qlog.take() else {
            return;
        };
        self.log_phase(&mut log);
        self.qlog = Some(log);
    }

    /// Logs what the peer declares, before anything can be wrong with it.
    pub(super) fn log_peer_parameters(&mut self, peer: &TransportParameters) {
        if let Some(log) = &mut self.qlog {
            log_parameters(&mut log.trace, "remote", peer);
        }
    }

    fn log_phase(&self, log: &mut Log) {
        let phase = self.phase();
        if phase <= log.phase {
            return;
        }
        // One call can complete and confirm the handshake.
        let passed = Phase::HANDSHAKE.into_iter().filter(|p| *p < phase);
        let passed = passed.filter(|_| phase <= Phase::HandshakeConfirmed);
        for new in passed.chain([phase]) {
            if new <= log.phase {
                continue;
            }
            let old = core::mem::replace(&mut log.phase, new);
            log.trace
                .event("quic:connection_state_updated", Importance::Base, |data| {
                    data.field("old", old.name()).field("new", new.name());
                });
        }
    }

    fn phase(&self) -> Phase {
        let handshake = Space::Handshake;
        match self.state {
            State::Closing { .. } => Phase::Closing,
            State::Draining { .. } => Phase::Draining,
            State::Drained => Phase::Closed,
            State::Active if self.is_confirmed => Phase::HandshakeConfirmed,
            State::Active if self.is_complete => Phase::HandshakeComplete,
            State::Active
                if self.recovery.next_number(handshake) > 0
                    || (self.spaces[handshake as usize].received.largest()).is_some() =>
            {
                Phase::HandshakeStarted
            }
            State::Active => Phase::Attempted,
        }
    }

    /// Logs that the application closes the connection.
    pub(super) fn log_closed_locally(&mut self, code: VarInt, reason: &[u8]) {
        self.log_end(|data| {
            data.field("initiator", "local");
            application_error(data, "application_error", code);
            data.field("reason", &*String::from_utf8_lossy(reason));
            data.field("trigger", "application");
        });
    }

    /// Logs why the connection ends.
    pub(super) fn log_closed(&mut self, error: &ConnectionError) {
        if let (ConnectionError::VersionMismatch { supported }, Some(log)) = (error, &mut self.qlog)
        {
            log_versions(&mut log.trace, &self.versions.available, supported, None);
        }
        let now = self.qlog.as_ref().map(|log| log.trace.time());
        let is_idle = self.idle_deadline().is_some_and(|at| Some(at) <= now);
        self.log_end(|data| match error {
            ConnectionError::Transport(error) => {
                data.field("initiator", "local");
                transport_error(data, "connection_error", error.code);
                data.field("reason", &*error.reason);
                data.field("trigger", "error");
            }
            ConnectionError::ClosedByPeer(error) => {
                data.field("initiator", "remote");
                transport_error(data, "connection_error", error.code);
                data.field("reason", &*error.reason);
                let is_error = error.code != TransportErrorCode::NO_ERROR;
                data.field("trigger", if is_error { "error" } else { "unspecified" });
            }
            ConnectionError::ClosedByApplication { code, reason } => {
                data.field("initiator", "remote");
                application_error(data, "application_error", *code);
                data.field("reason", &*String::from_utf8_lossy(reason));
                data.field("trigger", "application");
            }
            // `log_closed_locally` knows more.
            ConnectionError::ClosedLocally => {
                data.field("initiator", "local");
                data.field("trigger", "application");
            }
            ConnectionError::TimedOut => {
                data.field("initiator", "local");
                // Otherwise the only path failed its validation.
                data.field("trigger", if is_idle { "idle_timeout" } else { "aborted" });
            }
            ConnectionError::Reset => {
                data.field("initiator", "remote");
                data.field("trigger", "stateless_reset");
            }
            ConnectionError::VersionMismatch { .. } => {
                data.field("initiator", "local");
                data.field("trigger", "version_mismatch");
            }
        });
    }

    fn log_end(&mut self, data: impl FnOnce(&mut Object<'_>)) {
        if let Some(log) = &mut self.qlog {
            let name = "quic:connection_closed";
            log.trace.event(name, Importance::Base, data);
        }
    }
}

fn log_versions(trace: &mut Trace, client: &[Version], server: &[Version], new: Option<Version>) {
    trace.event("quic:version_information", Importance::Core, |data| {
        for (name, versions) in [("server_versions", server), ("client_versions", client)] {
            // The schema has no empty list.
            if !versions.is_empty() {
                data.array(name, |out| {
                    for version in versions {
                        push_version(out, *version);
                    }
                });
            }
        }
        if let Some(new) = new {
            data.object("chosen_version", |out| version(out, new));
        }
    });
}

fn log_parameters(trace: &mut Trace, initiator: &str, params: &TransportParameters) {
    let Config {
        addresses, tokens, ..
    } = *trace.config();
    trace.event("quic:parameters_set", Importance::Core, |data| {
        data.field("initiator", initiator);
        parameters(data, params, addresses, tokens);
    });
}

/// Writes a TupleEndpointInfo (§8.5).
fn endpoint_info(out: &mut Object<'_>, address: Option<SocketAddr>, ids: &[ConnectionId]) {
    if let Some(address) = address {
        socket_address(out, address);
    }
    if !ids.is_empty() {
        out.array("connection_ids", |out| {
            for id in ids {
                out.push(id);
            }
        });
    }
}

/// Writes an address in the field for its family.
fn socket_address(out: &mut Object<'_>, address: SocketAddr) {
    let name = match address {
        SocketAddr::V4(_) => "address_v4",
        SocketAddr::V6(_) => "address_v6",
    };
    out.object(name, |out| {
        out.field("ip", &*alloc::format!("{}", address.ip()));
        out.field("port", address.port());
    });
}

/// Writes a QuicVersion (§8.1).
fn version(out: &mut Object<'_>, version: Version) {
    out.field("value", Hex(&version.0.to_be_bytes()));
    let name = match version {
        Version::NEGOTIATION => Some("version_negotiation"),
        Version::V1 => Some("v1"),
        Version::V2 => Some("v2"),
        version if version.is_reserved() => Some("reserved"),
        _ => None,
    };
    out.field("name", name);
}

/// Bytes that are logged only if the configuration asks for them.
fn hidden(bytes: &[u8], is_wanted: bool) -> Option<Hex<'_>> {
    is_wanted.then_some(Hex(bytes))
}

fn push_version(out: &mut Array<'_>, value: Version) {
    out.object(|out| version(out, value));
}

/// Writes a transport error, whose number has a field of its own if it has no
/// name (§8.14, §8.16).
fn transport_error(out: &mut Object<'_>, field: &str, code: TransportErrorCode) {
    if code.alert().is_some() {
        let name = alloc::format!("crypto_error_{:#x}", code.into_u64());
        out.field(field, name.as_str());
    } else if let Some(name) = code.name()
        // Later documents have further codes, which the schema does not name.
        && code.into_u64() <= TransportErrorCode::VERSION_NEGOTIATION_ERROR.into_u64()
    {
        out.field(field, name.to_ascii_lowercase().as_str());
    } else {
        out.field(field, "unknown");
        out.field("error_code", code.into_u64());
    }
}

fn application_error(out: &mut Object<'_>, field: &str, code: VarInt) {
    out.field(field, "unknown");
    out.field("error_code", code.into_u64());
}

/// Writes all transport parameters (§5.2).
fn parameters(
    out: &mut Object<'_>,
    params: &TransportParameters,
    logs_addresses: bool,
    logs_tokens: bool,
) {
    out.field(
        "original_destination_connection_id",
        params.original_destination_connection_id,
    );
    out.field(
        "initial_source_connection_id",
        params.initial_source_connection_id,
    );
    out.field(
        "retry_source_connection_id",
        params.retry_source_connection_id,
    );
    let token = params.stateless_reset_token.filter(|_| logs_tokens);
    let token = token.as_ref().map(|token| Hex(token.as_bytes()));
    out.field("stateless_reset_token", token);
    out.field("ack_delay_exponent", params.ack_delay_exponent);
    out.field("max_ack_delay", params.max_ack_delay);
    restorable_parameters(out, params);
    if let Some(preferred) = &params.preferred_address {
        out.object("preferred_address", |out| {
            if logs_addresses {
                let addresses = [
                    preferred.ipv4.map(SocketAddr::V4),
                    preferred.ipv6.map(SocketAddr::V6),
                ];
                for address in addresses.into_iter().flatten() {
                    socket_address(out, address);
                }
            }
            out.field("connection_id", preferred.connection_id);
            // The schema requires the field, so without the token it is empty.
            let token = preferred.stateless_reset_token.as_bytes();
            let token = if logs_tokens { token.as_slice() } else { &[] };
            out.field("stateless_reset_token", Hex(token));
        });
    }
    if let Some(versions) = &params.version_information {
        out.object("version_information", |out| {
            out.object("chosen_version", |out| version(out, versions.chosen));
            out.array("available_versions", |out| {
                for version in &versions.available {
                    push_version(out, *version);
                }
            });
        });
    }
    // It defaults to false.
    out.field("grease_quic_bit", params.grease_quic_bit.then_some(true));
    if params.unnamed_integers().next().is_some() {
        out.array("unknown_parameters", |out| {
            for (id, value) in params.unnamed_integers() {
                let mut bytes = alloc::vec::Vec::new();
                put_varint(&mut bytes, value);
                out.object(|out| {
                    out.field("id", id).field("value", Hex(&bytes));
                });
            }
        });
    }
}

/// Writes the transport parameters that 0-RTT remembers (§5.3).
fn restorable_parameters(out: &mut Object<'_>, params: &TransportParameters) {
    out.field("disable_active_migration", params.disable_active_migration);
    for (name, value) in [
        ("max_idle_timeout", params.max_idle_timeout),
        ("max_udp_payload_size", params.max_udp_payload_size),
        (
            "active_connection_id_limit",
            params.active_connection_id_limit,
        ),
        ("initial_max_data", params.initial_max_data),
        (
            "initial_max_stream_data_bidi_local",
            params.initial_max_stream_data_bidi_local,
        ),
        (
            "initial_max_stream_data_bidi_remote",
            params.initial_max_stream_data_bidi_remote,
        ),
        (
            "initial_max_stream_data_uni",
            params.initial_max_stream_data_uni,
        ),
        ("initial_max_streams_bidi", params.initial_max_streams_bidi),
        ("initial_max_streams_uni", params.initial_max_streams_uni),
        ("max_datagram_frame_size", params.max_datagram_frame_size),
    ] {
        out.field(name, value);
    }
    out.field("reset_stream_at", params.reset_stream_at.then_some(true));
}
