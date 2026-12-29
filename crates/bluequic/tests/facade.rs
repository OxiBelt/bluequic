//! The facade's paths name the items of the crates behind it.

// The paths are what the tests are about.
#![allow(unused_qualifications)]

use bluequic::ConnectionId;

#[test]
fn the_root_is_the_core_crate() {
    let id: Result<bluequic_core::ConnectionId, _> = ConnectionId::new(&[1, 2]);
    assert_eq!(id.map(|id| id.len()), Ok(2));
}

#[cfg(feature = "http3")]
#[test]
fn http3_names_the_same_core() {
    let side: bluequic::Side = bluequic::http3::bluequic_core::Side::Client;
    assert!(side.is_client());
}

#[cfg(feature = "tls")]
#[test]
fn tls_names_the_same_core() {
    let side: bluequic::Side = bluequic::tls::bluequic_core::Side::Client;
    assert!(side.is_client());
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_names_the_same_core() {
    let side: bluequic::Side = bluequic::tokio::bluequic::Side::Server;
    assert!(side.is_server());
}

#[cfg(all(feature = "tls", feature = "tokio"))]
#[test]
fn both_features_enable_the_tls_side_of_the_io_crate() {
    let side: bluequic::Side = bluequic::tokio::tls::bluequic_tls::bluequic_core::Side::Server;
    assert!(side.is_server());
}
