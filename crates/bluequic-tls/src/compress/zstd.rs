//! Zstandard certificate compression (RFC 8878).

use alloc::vec::Vec;

use browntls::CertificateCompressionAlgorithm;
use browntls::compress::{
    CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel, DecompressionFailed,
};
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
            CompressionLevel::Amortized => Level::BEST,
        };
        if_shorter(&input, compress(&input, level))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

impl CertDecompressor for Zstd {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let options = DecodeOptions {
            max_output: Some(output.len() as u64),
            // The message is one frame; anything after it is an error.
            multi_frame: false,
            ..Default::default()
        };
        fill(output, decompress(input, &options))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}
