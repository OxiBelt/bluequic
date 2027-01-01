//! Configurations and in-memory handshakes for the unit tests.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::any::Any;

use bluequic_core::crypto::{ClientCrypto, EncryptionLevel, KeyChange, ServerCrypto, Session};
use bluequic_core::{Side, TransportError, TransportParameters, Version};
use browntls::crypto::cipher::{AeadKey, Iv};
use browntls::crypto::{CryptoProvider, native};
use browntls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use browntls::{CipherSuiteCommon, RootCertStore, Tls13CipherSuite, quic};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};

use crate::{ClientConfig, ServerConfig, TlsSession};

pub(crate) const ALPN: &[u8] = b"test/1";

/// A CA and a certificate for `localhost` under it, fresh for each test.
pub(crate) struct Identity {
    ca: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    key: Vec<u8>,
}

pub(crate) fn identity() -> Identity {
    identity_under("bluequic test CA")
}

pub(crate) fn identity_under(ca_name: &str) -> Identity {
    identity_for(ca_name, vec![String::from("localhost")])
}

pub(crate) fn identity_for(ca_name: &str, names: Vec<String>) -> Identity {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(DnType::CommonName, String::from(ca_name));
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(names)
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    Identity {
        ca: CertificateDer::from(ca_cert.der().to_vec()),
        leaf: CertificateDer::from(leaf.der().to_vec()),
        key: key.serialize_der(),
    }
}

pub(crate) fn roots(id: &Identity) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(id.ca.clone()).unwrap();
    roots
}

pub(crate) fn tls_client(id: &Identity, provider: CryptoProvider) -> browntls::ClientConfig {
    let mut config = browntls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&browntls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots(id))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config
}

pub(crate) fn tls_server(id: &Identity, provider: CryptoProvider) -> browntls::ServerConfig {
    let mut config = browntls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&browntls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![id.leaf.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key.clone())),
        )
        .unwrap();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config
}

/// QUIC keys of an application's provider that know one path only.
struct OnePath(&'static dyn quic::Algorithm);

impl quic::Algorithm for OnePath {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        self.0.packet_key(key, iv)
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        self.0.header_protection_key(key)
    }

    fn aead_key_len(&self) -> usize {
        self.0.aead_key_len()
    }
}

/// The native provider with one suite, its least preferred, that does not
/// support several paths.
pub(crate) fn one_path_provider() -> CryptoProvider {
    let mut provider = native::default_provider();
    let suites = &mut provider.cipher_suites;
    let index = suites.iter().rposition(|suite| suite.tls13().is_some());
    let suite = suites[index.unwrap()].tls13().unwrap();
    let common = CipherSuiteCommon {
        suite: suite.common.suite,
        hash_provider: suite.common.hash_provider,
        confidentiality_limit: suite.common.confidentiality_limit,
    };
    let algorithm: &'static OnePath = Box::leak(Box::new(OnePath(suite.quic.unwrap())));
    let changed: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
        common,
        hkdf_provider: suite.hkdf_provider,
        aead_alg: suite.aead_alg,
        quic: Some(algorithm),
    }));
    suites[index.unwrap()] = changed.into();
    provider
}

pub(crate) fn configs() -> (ClientConfig, ServerConfig) {
    let id = identity();
    (
        ClientConfig::new(Arc::new(tls_client(&id, native::default_provider()))).unwrap(),
        ServerConfig::new(Arc::new(tls_server(&id, native::default_provider()))).unwrap(),
    )
}

/// Configurations whose tickets allow 0-RTT.
pub(crate) fn zero_rtt_configs() -> (ClientConfig, ServerConfig) {
    let id = identity();
    let mut client = tls_client(&id, native::default_provider());
    client.enable_early_data = true;
    let mut server = tls_server(&id, native::default_provider());
    server.max_early_data_size = u32::MAX;
    (
        ClientConfig::new(Arc::new(client)).unwrap(),
        ServerConfig::new(Arc::new(server)).unwrap(),
    )
}

/// Configurations that ask for Extended Key Update, with everything that would
/// permit 0-RTT without it.
#[cfg(feature = "extended-key-update")]
pub(crate) fn extended_configs(
    provider: &CryptoProvider,
    client_asks: bool,
    server_asks: bool,
) -> (ClientConfig, ServerConfig) {
    let id = identity();
    let mut client = tls_client(&id, provider.clone());
    client.enable_early_data = true;
    client.extended_key_update = client_asks;
    let mut server = tls_server(&id, provider.clone());
    server.max_early_data_size = u32::MAX;
    server.extended_key_update = server_asks;
    (
        ClientConfig::new(Arc::new(client)).unwrap(),
        ServerConfig::new(Arc::new(server)).unwrap(),
    )
}

/// Parameters with this `initial_max_data`.
pub(crate) fn params(max_data: u64) -> Vec<u8> {
    let mut params = TransportParameters::default();
    params.initial_max_data = max_data;
    params.encode(Side::Server).unwrap()
}

/// The `initial_max_data` of [`client`] and [`server`].
pub(crate) const CLIENT_MAX_DATA: u64 = 100;
pub(crate) const SERVER_MAX_DATA: u64 = 200;

fn concrete(session: Box<dyn Session>) -> TlsSession {
    let session: Box<dyn Any> = session;
    *session.downcast().unwrap()
}

pub(crate) fn client(config: &ClientConfig) -> Peer {
    let params = params(CLIENT_MAX_DATA);
    let session = config.start_session(Version::V1, "localhost", params);
    Peer::new(concrete(session.unwrap()))
}

pub(crate) fn server_with(config: &impl ServerCrypto, params: Vec<u8>) -> Peer {
    Peer::new(concrete(config.start_session(Version::V1, params).unwrap()))
}

pub(crate) fn server(config: &impl ServerCrypto) -> Peer {
    server_with(config, params(SERVER_MAX_DATA))
}

/// A server that gets its parameters after the ClientHello.
pub(crate) fn open_server(config: &impl ServerCrypto) -> Peer {
    Peer::new(concrete(config.start_open_session(Version::V1).unwrap()))
}

/// Handshake bytes and the level they are sent at.
pub(crate) type Message = (EncryptionLevel, Vec<u8>);

/// A session with what a transport keeps next to it.
pub(crate) struct Peer {
    pub(crate) session: TlsSession,
    /// The level to send at.
    level: EncryptionLevel,
    /// The levels of the bytes and the key changes put out, in order.
    pub(crate) log: Vec<String>,
}

impl Peer {
    fn new(session: TlsSession) -> Self {
        Self {
            session,
            level: EncryptionLevel::Initial,
            log: Vec::new(),
        }
    }

    /// Takes all handshake bytes there are, and the key changes.
    pub(crate) fn take_output(&mut self) -> (Vec<Message>, Vec<KeyChange>) {
        let (mut flights, mut changes) = (Vec::new(), Vec::new());
        loop {
            let mut bytes = Vec::new();
            let change = self.session.write_handshake(&mut bytes).unwrap();
            if !bytes.is_empty() {
                self.log.push(format!("{:?} data", self.level));
                flights.push((self.level, bytes));
            }
            let Some(change) = change else {
                return (flights, changes);
            };
            self.level = match change {
                KeyChange::Handshake(_) => EncryptionLevel::Handshake,
                _ => EncryptionLevel::OneRtt,
            };
            self.log.push(format!("{:?} keys", self.level));
            changes.push(change);
        }
    }

    pub(crate) fn read(&mut self, flights: &[Message]) -> Result<(), TransportError> {
        flights
            .iter()
            .try_for_each(|(level, data)| self.session.read_handshake(*level, data))
    }
}

/// Moves handshake bytes both ways until neither side has any.
pub(crate) fn run(client: &mut Peer, server: &mut Peer) -> Result<(), TransportError> {
    loop {
        let (from_client, _) = client.take_output();
        server.read(&from_client)?;
        let (from_server, _) = server.take_output();
        client.read(&from_server)?;
        if from_client.is_empty() && from_server.is_empty() {
            return Ok(());
        }
    }
}
