use alloc::vec;
use alloc::vec::Vec;

use browntls::compress::{CompressionFailed, CompressionLevel};

use super::*;

/// Something like a chain of certificates: repeated names between bytes that
/// do not compress.
fn message() -> Vec<u8> {
    let mut seed = 1u32;
    let mut out = Vec::new();
    for _ in 0..8 {
        out.extend_from_slice(
            b"\x06\x03\x55\x04\x0a Example Certification Authority, http://ocsp.example/",
        );
        for _ in 0..64 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            out.push((seed >> 16) as u8);
        }
    }
    out
}

type Pair = (&'static dyn CertCompressor, &'static dyn CertDecompressor);

fn algorithms() -> Vec<Pair> {
    let compressors = default_cert_compressors().iter().copied();
    let decompressors = default_cert_decompressors().iter().copied();
    let pairs: Vec<Pair> = compressors.zip(decompressors).collect();
    for (compressor, decompressor) in &pairs {
        assert_eq!(compressor.algorithm(), decompressor.algorithm());
    }
    pairs
}

#[test]
fn every_enabled_algorithm_is_offered() {
    let enabled = [
        cfg!(feature = "brotli"),
        cfg!(feature = "zlib"),
        cfg!(feature = "zstd"),
    ];
    let enabled = enabled.iter().filter(|enabled| **enabled).count();
    assert_eq!(algorithms().len(), enabled);
    assert_eq!(default_cert_decompressors().len(), enabled);
}

#[test]
fn a_message_survives_at_every_level() {
    let message = message();
    for (compressor, decompressor) in algorithms() {
        for level in [CompressionLevel::Interactive, CompressionLevel::Amortized] {
            let compressed = compressor.compress(message.clone(), level).unwrap();
            assert!(compressed.len() < message.len());
            let mut output = vec![0; message.len()];
            decompressor.decompress(&compressed, &mut output).unwrap();
            assert_eq!(output, message);
        }
    }
}

#[test]
fn what_does_not_shrink_is_sent_as_it_is() {
    for (compressor, _) in algorithms() {
        for input in [vec![], vec![1], vec![1, 2, 3]] {
            let result = compressor.compress(input, CompressionLevel::Amortized);
            assert_eq!(result, Err(CompressionFailed));
        }
    }
}

/// RFC 8879 §4.
#[test]
fn only_the_declared_length_is_accepted() {
    let message = message();
    for (compressor, decompressor) in algorithms() {
        let compressed = compressor
            .compress(message.clone(), CompressionLevel::Interactive)
            .unwrap();
        for len in [0, 1, message.len() - 1, message.len() + 1] {
            let mut output = vec![0; len];
            assert!(decompressor.decompress(&compressed, &mut output).is_err());
        }
        let mut output = vec![0; message.len()];
        for end in 0..compressed.len() {
            let truncated = &compressed[..end];
            assert!(decompressor.decompress(truncated, &mut output).is_err());
        }
        // Other bytes, or the same stream once more, after the end.
        for extra in [&[0][..], &compressed] {
            let longer = [&compressed, extra].concat();
            assert!(decompressor.decompress(&longer, &mut output).is_err());
        }
    }
}

/// A megabyte of zeros in few bytes stops at the declared length.
#[test]
fn a_bomb_fails() {
    for (compressor, decompressor) in algorithms() {
        let bomb = compressor
            .compress(vec![0; 1 << 20], CompressionLevel::Interactive)
            .unwrap();
        assert!(bomb.len() < 10_000);
        assert!(decompressor.decompress(&bomb, &mut [0; 1000]).is_err());
    }
}

#[test]
fn corrupt_data_fails_or_fills_the_output() {
    let message = message();
    for (compressor, decompressor) in algorithms() {
        let compressed = compressor
            .compress(message.clone(), CompressionLevel::Amortized)
            .unwrap();
        let mut output = vec![0; message.len()];
        for index in 0..compressed.len() {
            for bit in 0..8 {
                let mut corrupt = compressed.clone();
                corrupt[index] ^= 1 << bit;
                // Not every algorithm has a checksum; TLS authenticates the
                // certificates. It must not panic.
                let _ = decompressor.decompress(&corrupt, &mut output);
            }
        }
    }
}
