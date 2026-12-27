//! What the algorithms have in common.

use alloc::vec::Vec;

use browntls::compress::{CompressionFailed, DecompressionFailed};

/// Returns `compressed` if it is shorter than `input`. Otherwise browntls
/// sends the message as it is.
pub(super) fn if_shorter(input: &[u8], compressed: Vec<u8>) -> Result<Vec<u8>, CompressionFailed> {
    if compressed.len() < input.len() {
        Ok(compressed)
    } else {
        Err(CompressionFailed)
    }
}

/// Copies what was decoded, if that worked and gave as much as declared.
pub(super) fn fill<E>(
    output: &mut [u8],
    decoded: Result<Vec<u8>, E>,
) -> Result<(), DecompressionFailed> {
    match decoded {
        Ok(decoded) if decoded.len() == output.len() => {
            output.copy_from_slice(&decoded);
            Ok(())
        }
        _ => Err(DecompressionFailed),
    }
}
