#![allow(clippy::unwrap_used)]

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};
use std::collections::BTreeSet;

use super::*;

/// Every byte is the one before plus one.
#[derive(Default)]
struct Counting(AtomicU8);

impl RandomSource for Counting {
    fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        for byte in out {
            *byte = self.0.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// A permutation that mixes every byte into all others.
pub(crate) struct Toy;

impl BlockCipher for Toy {
    fn encrypt(&self, block: &mut [u8; 16]) {
        for i in 0..64 {
            let previous = block[(i + 15) % 16];
            block[i % 16] = (block[i % 16] ^ previous).wrapping_mul(5).rotate_left(3) ^ 0x5a;
        }
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        for i in (0..64).rev() {
            let previous = block[(i + 15) % 16];
            // 205 is the inverse of 5.
            let byte = (block[i % 16] ^ 0x5a).rotate_right(3).wrapping_mul(205);
            block[i % 16] = byte ^ previous;
        }
    }
}

fn config(rotation: u8, server_id_len: usize, nonce_len: usize, has_key: bool) -> Config {
    let key = has_key.then(|| Arc::new(Toy) as Arc<dyn BlockCipher>);
    Config::new(
        ConfigId::new(rotation).unwrap(),
        server_id_len,
        nonce_len,
        key,
    )
    .unwrap()
}

fn decoder(configs: &[Config]) -> Decoder {
    let mut decoder = Decoder::new();
    for config in configs {
        assert!(decoder.insert(config.clone()).is_none());
    }
    decoder
}

fn server(len: usize) -> ServerId {
    let bytes: Vec<_> = (0..len as u8).map(|i| 0xa0 + i).collect();
    ServerId::new(&bytes).unwrap()
}

#[test]
fn a_decoder_reads_every_split_and_length() {
    let random = Counting::default();
    for has_key in [false, true] {
        for server_len in 1..=ServerId::MAX_LEN {
            for nonce_len in MIN_NONCE..=MAX_PAYLOAD - server_len {
                let config = config(5, server_len, nonce_len, has_key);
                let decoder = decoder(core::slice::from_ref(&config));
                let min = config.min_connection_id_len();
                for len in [min, MAX_CID_LEN] {
                    let mut generator =
                        Generator::new(config.clone(), server(server_len), len, &random).unwrap();
                    let id = generator.generate(&random).unwrap();
                    assert_eq!((id.len(), id.as_slice()[0] >> 5), (len, 5));
                    assert_eq!(decoder.server_id(id.as_slice()), Ok(server(server_len)));
                    // A short header has more after it.
                    let mut packet = id.as_slice().to_vec();
                    packet.extend([9; 30]);
                    assert_eq!(decoder.server_id(&packet), Ok(server(server_len)));
                    let short = &id.as_slice()[..min - 1];
                    assert_eq!(decoder.server_id(short), Err(Unroutable::TooShort));
                }
            }
        }
    }
}

/// The first vector of appendix B.1 of the draft. The nonce of the second has an
/// odd number of digits, so it cannot be right.
#[test]
fn gives_the_unencrypted_test_vectors() {
    struct Fixed(&'static [u8]);
    impl RandomSource for Fixed {
        fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError> {
            out[..self.0.len()].copy_from_slice(self.0);
            Ok(())
        }
    }
    let id = ServerId::new(&[0xc4, 0x60, 0x5e]).unwrap();
    let random = Fixed(&[0, 0, 0, 0, 0x45, 0x04, 0xcc, 0x4f]);
    let generator = Generator::new(config(0, 3, 4, false), id, 8, &Counting::default());
    let id = generator.unwrap().encode_length().generate(&random);
    let expected = [0x07, 0xc4, 0x60, 0x5e, 0x45, 0x04, 0xcc, 0x4f];
    assert_eq!(id.unwrap().as_slice(), expected);
}

#[test]
fn nonces_count_up_and_wrap_until_all_are_used() {
    let random = Counting(AtomicU8::new(0xfe));
    let config = config(1, 2, 4, true);
    let decoder = decoder(core::slice::from_ref(&config));
    let mut generator = Generator::new(config, server(2), 8, &random).unwrap();
    assert_eq!(generator.remaining(), Some(1 << 32));
    generator.nonce[..4].copy_from_slice(&[0xff, 0xff, 0xff, 0xfe]);
    generator.remaining = 3;
    let mut seen = BTreeSet::new();
    for _ in 0..3 {
        assert!(generator.has_spares());
        let id = generator.generate(&random).unwrap();
        assert_eq!(decoder.server_id(id.as_slice()), Ok(server(2)));
        assert!(seen.insert(id.as_slice()[1..7].to_vec()));
    }
    assert_eq!(generator.nonce[..4], [0, 0, 0, 1]);

    // From then on they are not routable, instead of repeated.
    assert_eq!(
        (generator.remaining(), generator.has_spares()),
        (Some(0), false)
    );
    let id = generator.generate(&random).unwrap();
    assert_eq!(id.as_slice()[0], 0b1110_0111);
    assert_eq!(decoder.server_id(id.as_slice()), Err(Unroutable::NoConfig));
    assert_eq!(generator.remaining(), Some(0));
}

#[test]
fn without_a_key_there_are_no_spares() {
    let random = Counting::default();
    let generator = Generator::new(config(1, 2, 4, false), server(2), 8, &random).unwrap();
    assert_eq!(
        (generator.has_spares(), generator.remaining()),
        (false, None)
    );
    let mut generator = Generator::unroutable(20).unwrap();
    assert_eq!(
        (generator.has_spares(), generator.remaining()),
        (false, None)
    );
    let id = generator.generate(&random).unwrap();
    assert_eq!((id.len(), id.as_slice()[0]), (20, 0b1111_0011));
}

#[test]
fn the_first_octet_tells_the_length_only_if_asked() {
    let random = Counting(AtomicU8::new(0));
    let generator = || Generator::new(config(6, 2, 4, true), server(2), 9, &random).unwrap();
    let first = |generator: &mut Generator| generator.generate(&random).unwrap().as_slice()[0];
    let mut told = generator().encode_length();
    let mut random_bits = generator();
    let told: BTreeSet<_> = (0..20).map(|_| first(&mut told)).collect();
    let random_bits: BTreeSet<_> = (0..20).map(|_| first(&mut random_bits)).collect();
    assert_eq!(told, BTreeSet::from([0b1100_1000]));
    assert!(random_bits.len() > 5);
    assert!(random_bits.iter().all(|first| first >> 5 == 6));
}

#[test]
fn a_decoder_follows_the_configurations() {
    let random = Counting::default();
    let configs = [config(0, 2, 4, true), config(3, 4, 6, true)];
    let mut decoder = decoder(&configs);
    let ids = configs.clone().map(|config| {
        let server_id = server(config.server_id_len);
        let mut generator = Generator::new(config, server_id, 20, &random).unwrap();
        generator.generate(&random).unwrap()
    });
    assert_eq!(decoder.server_id(ids[0].as_slice()), Ok(server(2)));
    assert_eq!(decoder.server_id(ids[1].as_slice()), Ok(server(4)));
    assert!(decoder.remove(configs[0].id()).is_some());
    let result = decoder.server_id(ids[0].as_slice());
    assert_eq!(result, Err(Unroutable::NoConfig));
    assert!(decoder.insert(configs[1].clone()).is_some());
    assert_eq!(decoder.server_id(&[]), Err(Unroutable::TooShort));
    assert_eq!(decoder.server_id(&[0xff; 20]), Err(Unroutable::NoConfig));
}

#[test]
fn bad_lengths_are_refused() {
    let id = ConfigId::new(0).unwrap();
    assert_eq!(ConfigId::new(7), None);
    for (server_id_len, nonce_len, error) in [
        (0, 4, InvalidConfig::ServerIdLength),
        (16, 4, InvalidConfig::ServerIdLength),
        (usize::MAX, 4, InvalidConfig::ServerIdLength),
        (1, 3, InvalidConfig::NonceLength),
        (1, 19, InvalidConfig::NonceLength),
        (15, 5, InvalidConfig::NonceLength),
    ] {
        let result = Config::new(id, server_id_len, nonce_len, None);
        assert_eq!(result.err(), Some(error));
    }
    assert_eq!(ServerId::new(&[]), None);
    assert_eq!(ServerId::new(&[1; 16]), None);
    let random = Counting::default();
    let generator = |server_id, len| {
        let result = Generator::new(config(0, 3, 4, true), server_id, len, &random);
        result.err()
    };
    let error = |error| Some(GeneratorError::Config(error));
    assert_eq!(
        generator(server(2), 8),
        error(InvalidConfig::ServerIdLength)
    );
    for len in [7, 21] {
        let expected = error(InvalidConfig::ConnectionIdLength);
        assert_eq!(generator(server(3), len), expected);
    }
    for len in [0, 7, 21] {
        let result = Generator::unroutable(len);
        assert_eq!(result.err(), Some(InvalidConfig::ConnectionIdLength));
    }
}
