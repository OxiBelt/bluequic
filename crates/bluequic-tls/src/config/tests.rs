//! The configuration checks, and the packets of RFC 9001 Appendix A and RFC 9369
//! Appendix A as the configurations' keys protect them.

use alloc::string::String;
use alloc::vec;
use core::time::Duration;

use bluequic_core::Instant;
use bluequic_core::crypto::{EncryptionLevel, PacketProtection};
use browntls::AlertDescription;
use browntls::crypto::{CryptoProvider, native};
use hex::decode;

use super::*;
use crate::ServerConfigChooser;
use crate::testing::*;

/// The Destination Connection ID of both appendices.
fn dst_cid() -> ConnectionId {
    ConnectionId::new(&decode("8394c8f03e515708").unwrap()).unwrap()
}

/// Checks that `sender` protects the packet as Appendix A does, and that the
/// other side opens the result.
fn check_initial(
    version: Version,
    sender: Side,
    pn: u64,
    header: &str,
    payload: &[u8],
    sample: &str,
    sent: [&str; 2],
) {
    let (client, server) = configs();
    let keys = |side| match side {
        Side::Client => client.initial_keys(version, &dst_cid(), side).unwrap(),
        Side::Server => server.initial_keys(version, &dst_cid(), side).unwrap(),
    };
    let level = EncryptionLevel::Initial;

    let mut packet = decode(header).unwrap();
    let pn_len = usize::from(packet[0] & 3) + 1;
    let pn_offset = packet.len() - pn_len;
    packet.extend_from_slice(payload);
    packet.extend_from_slice(&[0; TAG_LEN]);
    PacketProtection::new(sender, keys(sender))
        .seal(level, pn, &mut packet, pn_offset)
        .unwrap();
    let hex = hex::encode(&packet);
    assert!(hex.starts_with(sent[0]) && hex.ends_with(sent[1]));
    assert_eq!(hex::encode(&packet[pn_offset + 4..][..16]), sample);

    let receiver = match sender {
        Side::Client => Side::Server,
        Side::Server => Side::Client,
    };
    let mut protection = PacketProtection::new(receiver, keys(receiver));
    let unprotected = protection
        .unprotect_header(level, &mut packet, pn_offset)
        .unwrap();
    assert_eq!(u64::from(unprotected.truncated_packet_number()), pn);
    let now = Instant::from_origin(Duration::ZERO);
    let opened = protection
        .open(unprotected, pn, &mut packet, now, Duration::ZERO)
        .unwrap();
    assert_eq!(&packet[opened.payload], payload);
}

/// Appendix A.2.
#[test]
fn a_client_initial_is_protected_as_in_the_rfc() {
    let crypto = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868\
        04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578\
        616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
        04616c706e000500050100000000003300260024001d00209370b2c9caa47fba\
        baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400\
        0d0010000e0403050306030203080408050806002d00020101001c0002400100\
        3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000\
        75300901100f088394c8f03e51570806048000ffff";
    let mut payload = decode(crypto).unwrap();
    payload.resize(1162, 0);
    check_initial(
        Version::V1,
        Side::Client,
        2,
        "c300000001088394c8f03e5157080000449e00000002",
        &payload,
        "d1b1c98dd7689fb8ec11d242b123dc9b",
        // The end is the tag, which depends on all of the payload.
        [
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
            "e221af44860018ab0856972e194cd934",
        ],
    );
    check_initial(
        Version::V2,
        Side::Client,
        2,
        "d36b3343cf088394c8f03e5157080000449e00000002",
        &payload,
        "ffe67b6abcdb4298b485dd04de806071",
        [
            "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485",
            "a18b2faa745b6fe189cf772a9f84cbfc",
        ],
    );
}

/// Appendix A.3.
#[test]
fn a_server_initial_is_protected_as_in_the_rfc() {
    let payload = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
        88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
        0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
        020304";
    let payload = decode(payload).unwrap();
    check_initial(
        Version::V1,
        Side::Server,
        1,
        "c1000000010008f067a5502a4262b50040750001",
        &payload,
        "2cd0991cd25b0aac406a5816b6394100",
        [
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
            "3d20398c276456cbc42158407dd074ee",
        ],
    );
    check_initial(
        Version::V2,
        Side::Server,
        1,
        "d16b3343cf0008f067a5502a4262b50040750001",
        &payload,
        "6f05d8a4398c47089698baeea26b91eb",
        [
            "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698",
            "1a3e2c43edd9ce7ca84bed8521e2e140",
        ],
    );
}

/// Appendix A.4.
#[test]
fn a_retry_has_the_integrity_tag_of_the_rfc() {
    let (client, server) = configs();
    let version_1 = "ff000000010008f067a5502a4262b574\
        6f6b656e04a265ba2eff4d829058fb3f\
        0f2496ba";
    let version_2 = "cf6b3343cf0008f067a5502a4262b574\
        6f6b656ec8646ce8bfe33952d9555436\
        65dcc7b6";
    for (version, retry) in [(Version::V1, version_1), (Version::V2, version_2)] {
        let retry = decode(retry).unwrap();
        let (retry, tag) = retry.split_at(retry.len() - TAG_LEN);
        for tagger in [&client as &dyn InitialCrypto, &server] {
            let computed = tagger.retry_integrity_tag(version, &dst_cid(), retry);
            assert_eq!(computed.unwrap(), tag);
        }
    }
}

#[test]
fn other_versions_are_refused() {
    let (client, server) = configs();
    let version = Version(0xff00_001d);
    assert!(!client.supports_version(version) && !server.supports_version(version));
    let refused = CryptoError::UnsupportedVersion(version);
    let initial = client.initial_keys(version, &dst_cid(), Side::Client);
    assert_eq!(initial.err(), Some(refused.clone()));
    let tag = server.retry_integrity_tag(version, &dst_cid(), &[]);
    assert_eq!(tag.err(), Some(refused.clone()));
    let session = client.start_session(version, "localhost", params(0));
    assert_eq!(session.err(), Some(refused.clone()));
    let session = server.start_session(version, params(0));
    assert_eq!(session.err(), Some(refused));
}

#[test]
fn a_server_name_must_be_valid() {
    let (client, _) = configs();
    for name in ["", "a b", "example..com"] {
        let session = client.start_session(Version::V1, name, params(0));
        assert_eq!(session.err(), Some(CryptoError::InvalidServerName));
    }
    for name in ["example.com", "192.0.2.1", "2001:db8::1"] {
        assert!(client.start_session(Version::V1, name, params(0)).is_ok());
    }
}

#[test]
fn unusable_configurations_are_refused() {
    let id = identity();
    let client = |change: fn(&mut browntls::ClientConfig)| {
        let mut tls = tls_client(&id, native::default_provider());
        change(&mut tls);
        ClientConfig::new(Arc::new(tls)).err()
    };
    let server = |change: fn(&mut browntls::ServerConfig)| {
        let mut tls = tls_server(&id, native::default_provider());
        change(&mut tls);
        ServerConfig::new(Arc::new(tls)).err()
    };
    assert_eq!((client(|_| ()), server(|_| ())), (None, None));

    let no_alpn = Some(ConfigError::AlpnRequired);
    assert_eq!(client(|tls| tls.alpn_protocols.clear()), no_alpn);
    assert_eq!(server(|tls| tls.alpn_protocols.clear()), no_alpn);
    assert_eq!(server(|tls| tls.max_early_data_size = u32::MAX), None);
    assert_eq!(
        server(|tls| tls.max_early_data_size = 1000),
        Some(ConfigError::InvalidMaxEarlyDataSize)
    );
}

#[test]
fn the_suite_of_initial_packets_is_required() {
    let id = identity();
    let mut provider = native::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.suite() != browntls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    let required = Some(ConfigError::InitialSuiteRequired);
    let tls = tls_client(&id, provider.clone());
    assert_eq!(ClientConfig::new(Arc::new(tls)).err(), required);
    let tls = tls_server(&id, provider.clone());
    assert_eq!(ServerConfig::new(Arc::new(tls)).err(), required);
    assert_eq!(crate::TokenKey::new(&provider, &[7; 32]).err(), required);
}

/// TLS may choose any suite once the transport parameters are sent.
#[test]
fn several_paths_need_the_support_of_every_suite() {
    let id = identity();
    let supports = |provider: CryptoProvider| {
        let chooser = ServerConfigChooser::new(&provider, |_| Err(AlertDescription::InternalError));
        let server = ServerConfig::new(Arc::new(tls_server(&id, provider.clone())));
        let client = ClientConfig::new(Arc::new(tls_client(&id, provider)));
        [
            client.unwrap().supports_multipath(),
            server.unwrap().supports_multipath(),
            chooser.unwrap().supports_multipath(),
        ]
    };
    assert_eq!(supports(native::default_provider()), [true; 3]);
    #[cfg(feature = "rustcrypto")]
    assert_eq!(
        supports(browntls::crypto::rustcrypto::default_provider()),
        [true; 3]
    );
    assert_eq!(supports(one_path_provider()), [false; 3]);
}

#[test]
fn debug_output_names_no_secret() {
    let provider = native::default_provider();
    let secret = vec![7; 32];
    let reset = crate::ResetKey::new(&provider, &secret).unwrap();
    let token = crate::TokenKey::new(&provider, &secret).unwrap();
    let shown: String = alloc::format!("{reset:?} {token:?}");
    assert_eq!(shown, "ResetKey(..) TokenKey(..)");
}
