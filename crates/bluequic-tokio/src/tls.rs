//! The I/O side of the TLS session (feature `tls`).
//!
//! What the browntls session of `bluequic-tls` needs from the network or a
//! runtime goes here.
//!
//! * [`revocation`]: answers the certificate status queries that stop a
//!   handshake.
//!
//! Endpoints do not use it yet.

pub mod revocation;

pub use bluequic_tls;
