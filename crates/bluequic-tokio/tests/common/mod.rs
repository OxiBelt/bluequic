//! In-memory handshakes whose client asks for certificate status.

#![allow(dead_code, reason = "each test uses a part")]

use std::sync::Arc;

use bluequic_core::crypto::{ClientCrypto, EncryptionLevel, KeyChange, ServerCrypto, Session};
use bluequic_core::{Side, TransportParameters, Version};
use bluequic_tokio::tls::bluequic_tls::{ClientConfig, ServerConfig};
use browntls::client::WebPkiServerVerifier;
use browntls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use browntls::crypto::native;
use browntls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use browntls::revocation::{PeerEvidence, RevocationCheck, RevocationResponse, RevocationStatus};
use browntls::{
    CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme, version,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};

/// The status response that [`Asking`] accepts.
pub(crate) const GOOD: &[u8] = b"good";

/// A query with a request of its own, then those after it.
fn ask(remaining: u8) -> RevocationCheck {
    if remaining == 0 {
        return RevocationCheck::Complete(Some(RevocationStatus::Good));
    }
    RevocationCheck::pending(
        [7; 32],
        vec!["http://ocsp.invalid/".into()],
        vec![0x30, 1, remaining],
        move |response| match response {
            RevocationResponse::Der(der) if der == GOOD => Ok(ask(remaining - 1)),
            RevocationResponse::Der(_) => Err(CertificateError::InvalidOcspResponse.into()),
            _ => Err(CertificateError::UnknownRevocationStatus.into()),
        },
    )
}

/// Verifies the certificate, then asks `queries` times for a status.
#[derive(Debug)]
struct Asking {
    inner: Arc<WebPkiServerVerifier>,
    queries: u8,
}

impl ServerCertVerifier for Asking {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        staple: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner.verify_server_cert(end, chain, name, staple, now)
    }

    fn verify_server_cert_with_evidence(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_server_cert(end, chain, name, &[], now)?;
        Ok(ask(self.queries))
    }

    fn revocation_enabled(&self) -> bool {
        // TLS resumes no session with this on.
        self.queries > 0
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Configurations with a certificate for `localhost` of their own, whose tickets
/// allow 0-RTT.
pub(crate) fn configs(queries: u8) -> (ClientConfig, ServerConfig) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&key, &Issuer::new(ca, ca_key))
        .unwrap();

    let provider = Arc::new(native::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert.der().to_vec()))
        .unwrap();
    let roots = Arc::new(roots);
    let verifier = Asking {
        inner: WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .unwrap(),
        queries,
    };
    let mut client = browntls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client
        .dangerous()
        .set_certificate_verifier(Arc::new(verifier));
    client.alpn_protocols = vec![b"test/1".to_vec()];
    client.enable_early_data = true;

    let mut server = browntls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    server.alpn_protocols = vec![b"test/1".to_vec()];
    server.max_early_data_size = u32::MAX;
    (
        ClientConfig::new(Arc::new(client)).unwrap(),
        ServerConfig::new(Arc::new(server)).unwrap(),
    )
}

/// A session and the level it sends at.
pub(crate) struct Peer {
    pub(crate) session: Box<dyn Session>,
    level: EncryptionLevel,
}

impl Peer {
    fn new(session: Box<dyn Session>) -> Self {
        Self {
            session,
            level: EncryptionLevel::Initial,
        }
    }

    /// Takes the handshake bytes to send, each with its level.
    fn output(&mut self) -> Vec<(EncryptionLevel, Vec<u8>)> {
        let mut flights = Vec::new();
        loop {
            let mut bytes = Vec::new();
            let change = self.session.write_handshake(&mut bytes).unwrap();
            if !bytes.is_empty() {
                flights.push((self.level, bytes));
            }
            self.level = match change {
                Some(KeyChange::Handshake(_)) => EncryptionLevel::Handshake,
                Some(KeyChange::OneRtt { .. }) => EncryptionLevel::OneRtt,
                None => return flights,
            };
        }
    }
}

/// Hands all output of `from` to `to`.
fn transfer(from: &mut Peer, to: &mut Peer) {
    for (level, bytes) in from.output() {
        to.session.read_handshake(level, &bytes).unwrap();
    }
}

/// A client that has read the server's first flight, and the server. The
/// client then waits for `queries` status responses, one after the other.
pub(crate) fn waiting(queries: u8) -> (Peer, Peer) {
    let (client, server) = configs(queries);
    let params = |sender| TransportParameters::default().encode(sender).unwrap();
    let client = client.start_session(Version::V1, "localhost", params(Side::Client));
    let server = server.start_session(Version::V1, params(Side::Server));
    let (mut client, mut server) = (Peer::new(client.unwrap()), Peer::new(server.unwrap()));
    transfer(&mut client, &mut server);
    transfer(&mut server, &mut client);
    assert_eq!(client.session.is_handshaking(), queries > 0);
    (client, server)
}

/// Completes a handshake whose client waits for nothing any more.
pub(crate) fn finish(client: &mut Peer, server: &mut Peer) {
    transfer(client, server);
    assert!(!client.session.is_handshaking() && !server.session.is_handshaking());
}
