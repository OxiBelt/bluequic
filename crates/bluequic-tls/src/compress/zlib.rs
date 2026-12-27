//! zlib certificate compression (RFC 1950).

use alloc::vec::Vec;

use browntls::CertificateCompressionAlgorithm;
use browntls::compress::{
    CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel, DecompressionFailed,
};
use titanium_press::deflate::{InflateOptions, Level};
use titanium_press::zlib::{compress, decompress};

use super::util::{fill, if_shorter};

/// zlib certificate compression (RFC 1950).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Zlib;

/// The compressor and decompressor [`Zlib`].
pub static ZLIB: Zlib = Zlib;

impl CertCompressor for Zlib {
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
        CertificateCompressionAlgorithm::Zlib
    }
}

impl CertDecompressor for Zlib {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let options = InflateOptions {
            max_output: Some(output.len() as u64),
            ..Default::default()
        };
        fill(output, decompress(input, &options))
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zlib
    }
}
