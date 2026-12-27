//! Certificate status queries, which stop the handshake until answered.

use alloc::string::String;

use browntls::client::WebPkiServerVerifier;
use browntls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use browntls::pki_types::{CertificateDer, UnixTime};
use browntls::revocation::{PeerEvidence, RevocationCheck, RevocationStatus};
use browntls::{CertificateError, DigitallySignedStruct, SignatureScheme};

use super::*;

/// Verifies the certificate, then asks for a status that `[1]` answers.
#[derive(Debug)]
struct Asking(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for Asking {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        staple: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.0.verify_server_cert(end, chain, name, staple, now)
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
        let urls = vec![String::from("http://ocsp.invalid/")];
        Ok(RevocationCheck::pending(
            [7; 32],
            urls,
            vec![0x30, 0],
            |response| match response {
                RevocationResponse::Der(der) if der == [1] => {
                    Ok(RevocationCheck::Complete(Some(RevocationStatus::Good)))
                }
                _ => Err(CertificateError::UnknownRevocationStatus.into()),
            },
        ))
    }

    fn revocation_enabled(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// A client that has all of the server's first flight and waits for the
/// status, and the server.
fn waiting() -> (Peer, Peer) {
    let id = identity();
    let provider = Arc::new(native::default_provider());
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots(&id)), provider.clone())
            .build()
            .unwrap();
    let mut tls = tls_client(&id, native::default_provider());
    tls.dangerous()
        .set_certificate_verifier(Arc::new(Asking(verifier)));
    let client_config = ClientConfig::new(Arc::new(tls)).unwrap();
    let tls = tls_server(&id, native::default_provider());
    let server_config = ServerConfig::new(Arc::new(tls)).unwrap();

    let (mut c, mut s) = (client(&client_config), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    // Tickets, at the 1-RTT level, follow later.
    let (mut flights, _) = s.take_output();
    flights.retain(|(level, _)| *level != EncryptionLevel::OneRtt);
    c.read(&flights).unwrap();
    (c, s)
}

#[test]
fn an_answer_continues_the_handshake_without_new_input() {
    let (mut c, mut s) = waiting();
    // The Handshake keys come before the query.
    assert_eq!(c.take_output().0, []);
    assert!(c.session.is_handshaking());
    let id = c.session.pending_revocation().unwrap().id();

    // An answer to another query changes nothing.
    let other = c
        .session
        .resolve_revocation(id.wrapping_add(1), RevocationResponse::Unavailable);
    assert_eq!(other, Ok(false));
    assert!(c.session.pending_revocation().is_some());

    let answer = RevocationResponse::Der(vec![1]);
    assert_eq!(c.session.resolve_revocation(id, answer), Ok(true));
    assert!(c.session.pending_revocation().is_none());
    assert!(!c.session.is_handshaking());
    let (finished, changes) = c.take_output();
    assert!(matches!(changes[..], [KeyChange::OneRtt { .. }]));
    s.read(&finished).unwrap();
    assert!(!s.session.is_handshaking());

    // A late second answer is ignored too.
    let answer = RevocationResponse::Der(vec![1]);
    assert_eq!(c.session.resolve_revocation(id, answer), Ok(false));
}

#[test]
fn a_missing_answer_closes_the_connection() {
    let (mut c, _) = waiting();
    let id = c.session.pending_revocation().unwrap().id();
    let error = c
        .session
        .resolve_revocation(id, RevocationResponse::Unavailable)
        .unwrap_err();
    // CRYPTO_ERROR, whatever alert TLS chose.
    assert!(error.code.alert().is_some());
    assert!(c.session.is_handshaking());
    // The transport learns of it when it asks for output.
    let again = c.session.write_handshake(&mut Vec::new());
    assert_eq!(again.err(), Some(error));
}

#[test]
fn a_session_that_failed_asks_for_nothing() {
    let (mut c, _) = waiting();
    assert!(c.session.pending_revocation().is_some());
    let result = c.session.read_handshake(EncryptionLevel::OneRtt, b"x");
    assert_eq!(result.unwrap_err().code, PROTOCOL_VIOLATION);
    assert!(c.session.pending_revocation().is_none());
}
