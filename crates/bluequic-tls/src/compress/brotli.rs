//! Brotli certificate compression (RFC 7932).

use alloc::vec::Vec;

use browntls::CertificateCompressionAlgorithm;
use browntls::compress::{
    CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel, DecompressionFailed,
};
use titanium_press::brotli::{DecodeOptions, Level, compress, decompress};
use titanium_press::deflate::DecodeError;

use super::util::{fill, if_shorter};

/// Brotli certificate compression (RFC 7932).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Brotli;

/// The compressor and decompressor [`Brotli`].
pub static BROTLI: Brotli = Brotli;

impl CertCompressor for Brotli {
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
        CertificateCompressionAlgorithm::Brotli
    }
}

impl CertDecompressor for Brotli {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        fill(output, decode(input, output.len()))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

/// Decodes `input`, and stops once that gives more than `limit` bytes.
pub(super) fn decode(input: &[u8], limit: usize) -> Result<Vec<u8>, DecodeError> {
    let options = DecodeOptions {
        max_output: Some(limit as u64),
    };
    decompress(input, &options)
}
