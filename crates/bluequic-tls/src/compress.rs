//! Certificate compression (RFC 8879) with titanium-press.
//!
//! Until a client's address is validated, a server sends it at most three
//! times the bytes it received (RFC 9000 §8.1). A certificate chain that is
//! compressed to fit saves the handshake a round trip.
//!
//! | Feature | Item | Algorithm |
//! |---|---|---|
//! | `zlib` | `ZLIB` | zlib (RFC 1950) |
//! | `brotli` | `BROTLI` | Brotli (RFC 7932) |
//! | `zstd` | `ZSTD` | Zstandard (RFC 8878) |
//!
//! They go into the browntls configuration before it is wrapped. A side
//! compresses what it sends with `cert_compressors`, if the peer supports it,
//! and offers to receive what is in `cert_decompressors`:
//!
//! ```
//! # #[cfg(feature = "native")]
//! # fn example(mut tls: browntls::ServerConfig) {
//! use bluequic_tls::{browntls, compress};
//!
//! tls.cert_compressors = compress::default_cert_compressors().to_vec();
//! # }
//! ```
//!
//! # Received messages
//!
//! browntls refuses a message whose declared length is over
//! `cert_decompression_limit` before it calls a decompressor. A decompressor
//! here fails if the data does not decode to exactly that length, or goes on
//! after the end. It stops at the declared length, so a small message cannot
//! make it produce more.

use browntls::compress::{CertCompressor, CertDecompressor};

#[cfg(feature = "brotli")]
mod brotli;
#[cfg(any(feature = "zlib", feature = "brotli", feature = "zstd"))]
mod util;
#[cfg(feature = "zlib")]
mod zlib;
#[cfg(feature = "zstd")]
mod zstd;

#[cfg(feature = "brotli")]
pub use self::brotli::{BROTLI, Brotli};
#[cfg(feature = "zlib")]
pub use self::zlib::{ZLIB, Zlib};
#[cfg(feature = "zstd")]
pub use self::zstd::{ZSTD, Zstd};

/// The compressors of the enabled features, in order of preference: Brotli,
/// zlib, Zstandard.
pub fn default_cert_compressors() -> &'static [&'static dyn CertCompressor] {
    COMPRESSORS
}

static COMPRESSORS: &[&dyn CertCompressor] = &[
    #[cfg(feature = "brotli")]
    &BROTLI,
    #[cfg(feature = "zlib")]
    &ZLIB,
    #[cfg(feature = "zstd")]
    &ZSTD,
];

/// The decompressors of the enabled features, in the same order.
pub fn default_cert_decompressors() -> &'static [&'static dyn CertDecompressor] {
    DECOMPRESSORS
}

static DECOMPRESSORS: &[&dyn CertDecompressor] = &[
    #[cfg(feature = "brotli")]
    &BROTLI,
    #[cfg(feature = "zlib")]
    &ZLIB,
    #[cfg(feature = "zstd")]
    &ZSTD,
];

#[cfg(all(test, any(feature = "zlib", feature = "brotli", feature = "zstd")))]
#[allow(clippy::unwrap_used)]
mod tests;
