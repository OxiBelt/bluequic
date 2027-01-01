//! Encryption of a server ID and its nonce (§5.4.1, §5.4.2).

use super::{BlockCipher, MAX_PAYLOAD};

const MAX_HALF: usize = MAX_PAYLOAD.div_ceil(2);

/// The two halves of a payload in the four-pass algorithm. With an odd length
/// they share the byte in the middle: its high bits are the end of the left
/// half, its low bits the start of the right one.
struct Halves<'a> {
    cipher: &'a dyn BlockCipher,
    /// The length of the payload, and of one half.
    len: usize,
    half: usize,
    left: [u8; MAX_HALF],
    right: [u8; MAX_HALF],
}

impl<'a> Halves<'a> {
    /// Splits a payload of 5 to 19 bytes.
    fn new(cipher: &'a dyn BlockCipher, payload: &[u8]) -> Self {
        let len = payload.len();
        let half = len.div_ceil(2);
        let (mut left, mut right) = ([0; MAX_HALF], [0; MAX_HALF]);
        left[..half].copy_from_slice(&payload[..half]);
        right[..half].copy_from_slice(&payload[len - half..]);
        let mut halves = Self {
            cipher,
            len,
            half,
            left,
            right,
        };
        halves.clear_shared_bits();
        halves
    }

    fn clear_shared_bits(&mut self) {
        if !self.len.is_multiple_of(2) {
            self.left[self.half - 1] &= 0xf0;
            self.right[0] &= 0x0f;
        }
    }

    /// One pass. Odd ones change the right half, even ones the left half. Each
    /// is its own inverse.
    fn pass(&mut self, pass: u8) {
        let (input, output) = if pass.is_multiple_of(2) {
            (&self.right, &mut self.left)
        } else {
            (&self.left, &mut self.right)
        };
        let mut block = [0; 16];
        block[..self.half].copy_from_slice(&input[..self.half]);
        block[14] = self.len as u8;
        block[15] = pass;
        self.cipher.encrypt(&mut block);
        for (byte, mask) in output[..self.half].iter_mut().zip(block) {
            *byte ^= mask;
        }
        self.clear_shared_bits();
    }

    fn join(&self, payload: &mut [u8]) {
        payload.fill(0);
        for (byte, left) in payload.iter_mut().zip(&self.left[..self.half]) {
            *byte = *left;
        }
        let start = self.len - self.half;
        for (byte, right) in payload[start..].iter_mut().zip(&self.right) {
            *byte |= *right;
        }
    }
}

/// Encrypts a server ID and its nonce in place.
pub(super) fn encrypt(cipher: &dyn BlockCipher, payload: &mut [u8]) {
    if let Ok(block) = payload.try_into() {
        cipher.encrypt(block);
        return;
    }
    let mut halves = Halves::new(cipher, payload);
    for pass in 1..=4 {
        halves.pass(pass);
    }
    halves.join(payload);
}

/// Decrypts at least the first `needed` bytes of what [`encrypt`] made.
pub(super) fn decrypt(cipher: &dyn BlockCipher, payload: &mut [u8], needed: usize) {
    if let Ok(block) = payload.try_into() {
        cipher.decrypt(block);
        return;
    }
    let mut halves = Halves::new(cipher, payload);
    for pass in [4, 3, 2] {
        halves.pass(pass);
    }
    // The left half is complete now.
    if needed > payload.len() / 2 {
        halves.pass(1);
    }
    halves.join(payload);
}
