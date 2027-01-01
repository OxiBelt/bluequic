//! Version negotiation (RFC 9368, RFC 9369 §4).
//!
//! A server may go on in another version than the client started in, if both
//! are compatible: that is the same connection. A server that does not have the
//! client's version at all names those it has in a Version Negotiation packet.
//! The client then starts again in one of them, and this is another connection
//! to QUIC but the same [`Connection`] here.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::SocketAddr;

use super::handshake::local_parameters;
use super::{ConnectError, Connection, ConnectionError, Event, Role, Setup, SetupRole, ZeroRtt};
use crate::cid::{ConnectionId, ResetToken};
use crate::config::{ClientConfig, EndpointConfig, ServerConfig, TransportConfig};
use crate::crypto::CryptoError;
use crate::datagram::LocalAddress;
use crate::error::{TransportError, TransportErrorCode};
use crate::packet::{InvariantHeader, LongType, supported_versions};
use crate::time::Instant;
use crate::transport_parameters::{TransportParameters, VersionInformation};
use crate::types::{Side, Version};

/// The length of the connection ID that a client invents for a server (RFC 9000
/// §7.2).
const INVENTED_ID: usize = 8;

/// The versions of one connection.
#[derive(Debug)]
pub(super) struct Versions {
    /// The version of the client's first packet.
    pub(super) original: Version,
    /// The version that this endpoint sends in.
    pub(super) current: Version,
    /// Whether the version cannot change any more.
    pub(super) is_settled: bool,
    /// On a client, the versions it can use, by descending preference.
    pub(super) available: Vec<Version>,
    /// Whether a client chose the original version because of a Version
    /// Negotiation packet, which anyone can forge.
    pub(super) is_second_attempt: bool,
}

impl Versions {
    pub(super) fn new(original: Version, role: &SetupRole) -> Self {
        let mut versions = Self {
            original,
            current: original,
            is_settled: true,
            available: Vec::new(),
            is_second_attempt: false,
        };
        match role {
            SetupRole::Client {
                config,
                is_second_attempt,
                ..
            } => {
                versions.available.clone_from(&config.versions);
                versions.is_second_attempt = *is_second_attempt;
                let mut others = config.versions.iter();
                versions.is_settled = !others.any(|other| versions.may_change_to(*other));
            }
            SetupRole::Server { undecided, .. } => versions.is_settled = undecided.is_none(),
        }
        versions
    }

    pub(super) fn current(&self) -> Version {
        self.current
    }

    /// The version for a packet of this type. 0-RTT packets keep the original
    /// one, as their keys do (RFC 9369 §4.1).
    pub(super) fn to_send(&self, ty: LongType) -> Version {
        match ty {
            LongType::ZeroRtt => self.original,
            LongType::Initial | LongType::Handshake => self.current,
        }
    }

    /// Whether a server can answer this client in another version.
    fn may_change_to(&self, version: Version) -> bool {
        version != self.original
            && self.available.contains(&version)
            && self.original.is_compatible_with(version)
    }

    /// Whether a packet has a version that belongs to its type. All others are
    /// dropped (RFC 9369 §4.1).
    pub(super) fn accepts(&self, side: Side, ty: LongType, version: Version) -> bool {
        let is_known = version == self.current || version == self.original;
        match (side, ty) {
            (_, LongType::ZeroRtt) => version == self.original,
            // The client may not know yet that the version changed.
            (Side::Server, LongType::Initial) => is_known,
            // Without keys the packet waits, and comes here again later.
            (Side::Server, LongType::Handshake) => version == self.current || !self.is_settled,
            (Side::Client, _) if self.is_settled => version == self.current,
            (Side::Client, _) => is_known || self.may_change_to(version),
        }
    }

    /// Whether a client accepts a Retry packet of this version.
    pub(super) fn accepts_retry(&self, version: Version) -> bool {
        version == self.original
    }
}

/// The first version of a list by descending preference that others offer too.
fn select(preferred: &[Version], offered: &[Version]) -> Option<Version> {
    let mut preferred = preferred.iter().copied();
    preferred.find(|version| version.is_supported() && offered.contains(version))
}

fn negotiation_error(reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::VERSION_NEGOTIATION_ERROR, reason)
}

fn internal_error(reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::INTERNAL_ERROR, reason)
}

/// What a client needs to start again in another version.
pub(super) struct Restart {
    config: ClientConfig,
    server_name: String,
}

impl Restart {
    pub(super) fn new(config: ClientConfig, server_name: String) -> Box<Self> {
        Box::new(Self {
            config,
            server_name,
        })
    }
}

/// How a client starts in `version`, and the connection ID that it invents for
/// the server.
#[allow(clippy::too_many_arguments)]
pub(crate) fn client_setup(
    endpoint: &Arc<EndpointConfig>,
    config: ClientConfig,
    server_name: String,
    version: Version,
    is_second_attempt: bool,
    max_path_id: Option<u32>,
    local_id: (ConnectionId, ResetToken),
    remote: SocketAddr,
    local: LocalAddress,
) -> Result<Setup, ConnectError> {
    let transport = &config.transport;
    let versions = (version, config.versions.as_slice());
    let params = client_parameters(endpoint, transport, versions, max_path_id, local_id.0);
    let params = params.encode(Side::Client);
    let params = params.map_err(ConnectError::InvalidConfiguration)?;
    let mut remote_id = [0; INVENTED_ID];
    endpoint.random.fill(&mut remote_id)?;
    let remote_id = ConnectionId::new(&remote_id).unwrap_or(ConnectionId::EMPTY);
    let crypto = &config.crypto;
    Ok(Setup {
        endpoint: endpoint.clone(),
        version,
        session: crypto.start_session(version, &server_name, params)?,
        initial_keys: crypto.initial_keys(version, &remote_id, Side::Client)?,
        role: SetupRole::Client {
            config,
            server_name,
            is_second_attempt,
        },
        remote,
        local,
        local_id,
        max_path_id,
        remote_id,
    })
}

/// The transport parameters of a client. `versions` are the one it starts in
/// and those it can use.
pub(super) fn client_parameters(
    endpoint: &EndpointConfig,
    config: &TransportConfig,
    (chosen, available): (Version, &[Version]),
    max_path_id: Option<u32>,
    local_id: ConnectionId,
) -> TransportParameters {
    TransportParameters {
        version_information: Some(VersionInformation {
            chosen,
            available: available.to_vec(),
        }),
        initial_max_path_id: max_path_id,
        ..local_parameters(endpoint, config, local_id)
    }
}

/// The version in which a server goes on with a client that started in
/// `original` (RFC 9368 §2.3).
///
/// Whatever is wrong with the client's parameters leaves the version as it is:
/// with Encrypted Client Hello these need not be the real ones, which
/// [`Connection::check_versions`] sees.
pub(super) fn choose(config: &ServerConfig, original: Version, client: &[u8]) -> Version {
    let client = TransportParameters::decode(Side::Client, client);
    let offer = client.ok().and_then(|client| client.version_information);
    let Some(offer) = offer.filter(|offer| offer.chosen == original) else {
        return original;
    };
    let mut acceptable = config.versions.acceptable.iter().copied();
    let chosen = acceptable.find(|version| {
        offer.available.contains(version)
            && config.accepts(*version)
            && original.is_compatible_with(*version)
    });
    chosen.unwrap_or(original)
}

impl Connection {
    /// Decides on the version of a connection to this server once the client's
    /// first message is there, and on what depends on it. Returns whether it did,
    /// and the session can go on.
    pub(super) fn decide_version(&mut self) -> Result<bool, TransportError> {
        let Role::Server {
            config,
            undecided: params @ Some(_),
        } = &mut self.role
        else {
            return Ok(false);
        };
        let Some(client) = self.session.undecided_client_parameters() else {
            return Ok(false);
        };
        let version = choose(config, self.versions.original, client);
        if version != self.versions.current {
            let keys = (config.crypto).initial_keys(version, &self.original_dst_id, Side::Server);
            let keys = keys.map_err(|_| internal_error("no Initial keys"))?;
            self.protection.add_initial_keys(keys);
            self.protection.switch_initial_keys();
            let result = self.session.set_version(version);
            result.map_err(|_| internal_error("TLS does not change the version"))?;
            self.versions.current = version;
        }
        self.versions.is_settled = true;
        let Some(mut params) = params.take() else {
            return Ok(false);
        };
        if let Some(versions) = &mut params.version_information {
            versions.chosen = version;
        }
        self.log_decided_version(&params);
        let params = params.encode(Side::Server);
        let params = params.map_err(|_| internal_error("the configuration has invalid values"))?;
        self.session.set_transport_parameters(params)?;
        Ok(true)
    }

    /// Prepares a client to open an Initial packet of a version that the server
    /// may have changed to. Returns whether the keys are there.
    pub(super) fn prepare_version(&mut self, version: Version) -> bool {
        let Role::Client {
            crypto,
            other_keys: prepared,
            ..
        } = &mut self.role
        else {
            // A server has the keys since it decided.
            return true;
        };
        if *prepared == Some(version) {
            return true;
        }
        let server_id = self.retry_src_id.as_ref().unwrap_or(&self.original_dst_id);
        let Ok(keys) = crypto.initial_keys(version, server_id, Side::Client) else {
            return false;
        };
        self.protection.add_initial_keys(keys);
        *prepared = Some(version);
        true
    }

    /// Notes the version of a genuine Initial packet. The first one that
    /// differs from the original version tells a client the version that the
    /// server chose.
    pub(super) fn on_initial_version(&mut self, version: Version) -> Result<(), TransportError> {
        if self.side.is_server() || self.versions.is_settled || version == self.versions.current {
            return Ok(());
        }
        let result = self.session.set_version(version);
        result.map_err(|_| internal_error("TLS does not change the version"))?;
        self.protection.switch_initial_keys();
        self.versions.current = version;
        self.versions.is_settled = true;
        self.log_changed_version();
        Ok(())
    }

    /// Notes that a server sent CRYPTO data, which it does only in the version
    /// that it chose.
    pub(super) fn settle_version(&mut self) {
        self.versions.is_settled |= self.side.is_client();
    }

    /// Checks what the peer says about versions, which nobody could change on
    /// the way (RFC 9368 §4).
    pub(super) fn check_versions(&self, peer: &TransportParameters) -> Result<(), TransportError> {
        let versions = &self.versions;
        let has_changed = versions.current != versions.original;
        let Some(info) = &peer.version_information else {
            // A server that only knows version 1 need not say so (§8).
            let may_be_missing =
                !has_changed && (!versions.is_second_attempt || versions.original == Version::V1);
            return if may_be_missing {
                Ok(())
            } else {
                Err(negotiation_error("no version information"))
            };
        };
        if self.side.is_server() {
            // The client's packets had the version that it chose.
            if info.chosen != versions.original {
                return Err(negotiation_error(
                    "the chosen version is not the one in use",
                ));
            }
            if has_changed && !info.available.contains(&versions.current) {
                return Err(negotiation_error(
                    "the client did not offer the version in use",
                ));
            }
            return Ok(());
        }
        if info.chosen != versions.current {
            return Err(negotiation_error(
                "the chosen version is not the one in use",
            ));
        }
        if versions.is_second_attempt {
            // With what the server really has, this client would have chosen the
            // same version, or somebody forged the Version Negotiation packet.
            let mut offered = info.available.clone();
            offered.push(versions.current);
            if info.available.is_empty()
                || select(&versions.available, &offered) != Some(versions.original)
            {
                return Err(negotiation_error("the version was downgraded"));
            }
        }
        Ok(())
    }

    /// Processes a Version Negotiation packet (RFC 9368 §2.1, §4).
    pub(super) fn on_version_negotiation(&mut self, now: Instant, header: &InvariantHeader<'_>) {
        let Some(supported) = self.negotiated_versions(header) else {
            return;
        };
        let Role::Client { restart, .. } = &mut self.role else {
            return;
        };
        let Some(restart) = restart.take() else {
            return;
        };
        match select(&self.versions.available, &supported) {
            Some(version) => {
                if let Err(error) = self.start_again(now, *restart, version, &supported) {
                    self.fail(now, error);
                }
            }
            None => self.abandon(ConnectionError::VersionMismatch { supported }),
        }
    }

    /// The versions of a Version Negotiation packet, if it is an answer to this
    /// client and refuses its version.
    pub(super) fn negotiated_versions(&self, header: &InvariantHeader<'_>) -> Option<Vec<Version>> {
        let InvariantHeader::Long {
            dst_cid,
            src_cid,
            rest,
            ..
        } = *header
        else {
            return None;
        };
        // It is gone after the first genuine packet, and in a second attempt.
        let may_restart = matches!(&self.role, Role::Client { restart, .. } if restart.is_some());
        let is_answer =
            dst_cid == self.handshake_id.as_slice() && src_cid == self.original_dst_id.as_slice();
        if self.is_closed() || self.retry_src_id.is_some() || !may_restart || !is_answer {
            return None;
        }
        let supported: Vec<_> = supported_versions(rest)?.collect();
        (!supported.contains(&self.versions.original)).then_some(supported)
    }

    /// Starts again in another version, with nothing left of the first attempt
    /// but the connection ID of this client.
    fn start_again(
        &mut self,
        now: Instant,
        restart: Restart,
        version: Version,
        supported: &[Version],
    ) -> Result<(), TransportError> {
        let Restart {
            mut config,
            server_name,
        } = restart;
        // The application may have changed it since: `disable_mtu_discovery`,
        // `set_ack_frequency`.
        config.transport = self.config.clone();
        let token = self.endpoint.reset_key.reset_token(&self.handshake_id);
        let addresses = self.path.addresses;
        let setup = client_setup(
            &self.endpoint,
            config,
            server_name,
            version,
            true,
            self.local_max_path_id,
            (self.handshake_id, token),
            addresses.remote,
            addresses.local,
        );
        let setup = setup.map_err(|error| match error {
            ConnectError::Crypto(CryptoError::UnsupportedVersion(_)) => {
                internal_error("TLS does not have the version")
            }
            _ => internal_error("the second attempt does not start"),
        })?;
        let original_dst_id = setup.remote_id;
        let mut next = Self::new(setup, original_dst_id, now)?;
        next.events = core::mem::take(&mut self.events);
        next.endpoint_events = core::mem::take(&mut self.endpoint_events);
        next.ping_pending = self.ping_pending;
        next.wants_path = self.wants_path;
        core::mem::swap(&mut next.streams, &mut self.streams);
        next.streams.start_again();
        core::mem::swap(&mut next.datagrams, &mut self.datagrams);
        next.datagrams.clear_outgoing();
        if matches!(self.zero_rtt, ZeroRtt::Offered(_)) {
            next.events.push_back(Event::ZeroRttRejected);
        }
        next.log_second_attempt(self, supported);
        *self = next;
        Ok(())
    }
}
