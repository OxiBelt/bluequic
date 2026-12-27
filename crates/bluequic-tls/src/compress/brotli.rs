//! Brotli certificate compression (RFC 7932).

use alloc::vec::Vec;

use browntls::CertificateCompressionAlgorithm;
use browntls::compress::{
    CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel, DecompressionFailed,
};
use titanium_press::brotli::{DecodeOptions, Level, compress, decompress};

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
            CompressionLevel::Amortized => Level::BEST,
        };
        if_shorter(&input, compress(&input, level))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

impl CertDecompressor for Brotli {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let options = DecodeOptions {
            max_output: Some(output.len() as u64),
        };
        fill(output, decompress(input, &options))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}
