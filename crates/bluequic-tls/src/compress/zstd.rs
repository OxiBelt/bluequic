//! Zstandard certificate compression (RFC 8878).

use alloc::vec::Vec;

use browntls::CertificateCompressionAlgorithm;
use browntls::compress::{
    CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel, DecompressionFailed,
};
use titanium_press::deflate::DecodeError;
use titanium_press::zstd::{DecodeOptions, Level, compress, decompress};

use super::util::{fill, if_shorter};

/// Zstandard certificate compression (RFC 8878).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Zstd;

/// The compressor and decompressor [`Zstd`].
pub static ZSTD: Zstd = Zstd;

impl CertCompressor for Zstd {
    fn compress(
        &self,
        input: Vec<u8>,
        level: CompressionLevel,
    ) -> Result<Vec<u8>, CompressionFailed> {
        let level = match level {
            CompressionLevel::Interactive => Level::FASTEST,
            // The best level costs far more and gains almost nothing. A client
            // can cause this work: it picks the algorithm, and the cache of
            // browntls is small.
            CompressionLevel::Amortized => Level::DEFAULT,
        };
        if_shorter(&input, compress(&input, level))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

impl CertDecompressor for Zstd {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        fill(output, decode(input, output.len()))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

/// Decodes `input`, and stops once that gives more than `limit` bytes.
pub(super) fn decode(input: &[u8], limit: usize) -> Result<Vec<u8>, DecodeError> {
    let options = DecodeOptions {
        max_output: Some(limit as u64),
        // What RFC 8878 §3.1.1.1.2 recommends to support, and browntls
        // accepts.
        max_window: 8 << 20,
        // The message is one frame; anything after it is an error.
        multi_frame: false,
    };
    decompress(input, &options)
}
