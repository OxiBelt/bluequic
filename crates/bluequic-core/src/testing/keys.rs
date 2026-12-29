//! Checksum "protection".

use alloc::boxed::Box;

use crate::crypto::{
    CryptoError, DirectionalKeys, HeaderKey, KeyUpdate, Keys, PacketKey, PacketKeys, SAMPLE_LEN,
    TAG_LEN,
};
use crate::types::Side;

type Secret = [u8; TAG_LEN];

/// A 128-bit FNV-1a hash of `parts`, each preceded by its length.
pub(super) fn checksum(parts: &[&[u8]]) -> [u8; TAG_LEN] {
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for part in parts {
        for byte in (part.len() as u64).to_be_bytes().iter().chain(*part) {
            hash = (hash ^ u128::from(*byte)).wrapping_mul(PRIME);
        }
    }
    hash.to_be_bytes()
}

fn sender(side: Side) -> &'static [u8] {
    match side {
        Side::Client => b"client",
        Side::Server => b"server",
    }
}

struct Key(Secret);

impl PacketKey for Key {
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        self.seal_in_place_on_path(0, packet_number, header, payload)
    }

    fn open_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.open_in_place_on_path(0, packet_number, header, payload)
    }

    fn seal_in_place_on_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        Ok(checksum(&[
            &self.0,
            &path_id.to_be_bytes(),
            &packet_number.to_be_bytes(),
            header,
            payload,
        ]))
    }

    fn open_in_place_on_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let (text, tag) = payload
            .split_last_chunk::<TAG_LEN>()
            .ok_or(CryptoError::AuthenticationFailed)?;
        let path_id = path_id.to_be_bytes();
        let packet_number = packet_number.to_be_bytes();
        if *tag != checksum(&[&self.0, &path_id, &packet_number, header, text]) {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(text.len())
    }

    // The limits of AEAD_AES_128_GCM (RFC 9001 §6.6).
    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

impl HeaderKey for Key {
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError> {
        let block = checksum(&[&self.0, sample]);
        // The low bytes of an FNV hash mix best.
        Ok([block[15], block[14], block[13], block[12], block[11]])
    }
}

fn directional(secret: &Secret, side: Side) -> DirectionalKeys {
    DirectionalKeys {
        header: Box::new(Key(checksum(&[b"header", secret, sender(side)]))),
        packet: packet_key(secret, side),
    }
}

fn packet_key(secret: &Secret, side: Side) -> Box<dyn PacketKey> {
    Box::new(Key(checksum(&[b"packet", secret, sender(side)])))
}

pub(super) fn packet_keys(secret: &Secret, side: Side) -> PacketKeys {
    PacketKeys {
        local: packet_key(secret, side),
        remote: packet_key(secret, !side),
    }
}

/// The keys of `side` from a secret both sides know.
pub(super) fn keys(secret: Secret, side: Side) -> Keys {
    Keys {
        local: directional(&secret, side),
        remote: directional(&secret, !side),
    }
}

/// The key phases after the one of `secret`.
pub(super) struct Phases {
    pub(super) secret: Secret,
    pub(super) side: Side,
}

impl KeyUpdate for Phases {
    fn next_keys(&mut self) -> PacketKeys {
        self.secret = checksum(&[b"update", &self.secret]);
        packet_keys(&self.secret, self.side)
    }
}
