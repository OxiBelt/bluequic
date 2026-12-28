//! Certificates that go compressed (RFC 8879).

use alloc::format;

use super::*;
use crate::compress::{default_cert_compressors, default_cert_decompressors};

/// The handshake type of CompressedCertificate.
const COMPRESSED_CERTIFICATE: u8 = 25;

/// Runs a handshake and returns the types of the messages in the server's
/// Handshake flight, and its length.
fn server_flight(id: &Identity, algorithm: Option<usize>) -> (Vec<u8>, usize) {
    let mut tls = tls_client(id, native::default_provider());
    tls.cert_decompressors = default_cert_decompressors().to_vec();
    let client_config = ClientConfig::new(Arc::new(tls)).unwrap();
    let mut tls = tls_server(id, native::default_provider());
    tls.cert_compressors = algorithm
        .map(|index| default_cert_compressors()[index])
        .into_iter()
        .collect();
    let server_config = ServerConfig::new(Arc::new(tls)).unwrap();

    let (mut c, mut s) = (client(&client_config), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    let (flights, _) = s.take_output();
    let mut data = &flights[1].1[..];
    let len = data.len();
    let mut types = Vec::new();
    while !data.is_empty() {
        types.push(data[0]);
        data = split_message(data).1;
    }
    c.read(&flights).unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(!c.session.is_handshaking() && !s.session.is_handshaking());
    assert!(c.session.tls().unwrap().peer_certificates().is_some());
    (types, len)
}

#[test]
fn every_algorithm_shortens_the_server_flight() {
    let mut names: Vec<_> = (0..20)
        .map(|index| format!("host-{index}.service.example"))
        .collect();
    names.push("localhost".into());
    let id = identity_for("bluequic test CA", names);
    let (types, plain) = server_flight(&id, None);
    assert!(!types.contains(&COMPRESSED_CERTIFICATE));
    for index in 0..default_cert_compressors().len() {
        let (types, compressed) = server_flight(&id, Some(index));
        assert!(types.contains(&COMPRESSED_CERTIFICATE));
        assert!(compressed + 100 < plain, "{compressed} of {plain}");
    }
}
