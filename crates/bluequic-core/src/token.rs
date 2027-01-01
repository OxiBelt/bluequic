//! Address validation tokens of a server (RFC 9000 §8.1).
//!
//! A token is encrypted and authenticated, so a server needs no memory of
//! those it gave out. Only an authentic token says anything: any other one
//! may be from a server with another key, and counts as no token.

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use crate::cid::ConnectionId;
use crate::codec::Reader;
use crate::config::ServerConfig;
use crate::crypto::{CryptoError, RandomSource};
use crate::time::Instant;
use crate::types::Version;

const RETRY: u8 = 0;
const LATER: u8 = 1;
/// What separates these tokens from anything else sealed with the key.
const CONTEXT: &[u8] = b"bluequic address token";
/// Clocks of servers that share tokens may differ by this much.
const CLOCK_SKEW: Duration = Duration::from_secs(5);

/// Tells one token for a later connection from all others.
pub(crate) type TokenId = [u8; 16];

/// What a token in an Initial packet proves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Validation {
    /// Nothing, as if there were no token.
    None,
    /// The client got this server's Retry at its address.
    Retry {
        /// The Destination Connection ID of the client's first Initial.
        original_dst_id: ConnectionId,
    },
    /// The client had this address in an earlier connection.
    Earlier(TokenId),
    /// The client answers a Retry, but not in time, from another address or in
    /// another version. It would not accept another Retry (RFC 9000 §8.1.2).
    InvalidRetry,
}

fn unix_millis(config: &ServerConfig, now: Instant) -> u64 {
    let time = config
        .unix_time_of_origin
        .saturating_add(now.since_origin());
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    // An IPv4 address looks the same on a socket for both families.
    let ip = match ip.to_canonical() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    out.extend_from_slice(&ip.octets());
}

/// The start of every token. A token is good for one version only (RFC 9369
/// §4.1, §5).
fn plaintext(kind: u8, config: &ServerConfig, version: Version, now: Instant) -> Vec<u8> {
    let mut plaintext = alloc::vec![kind];
    plaintext.extend_from_slice(&version.0.to_be_bytes());
    plaintext.extend_from_slice(&unix_millis(config, now).to_be_bytes());
    plaintext
}

/// The token of a Retry packet that gives the client `retry_src_id`.
pub(crate) fn for_retry(
    config: &ServerConfig,
    version: Version,
    remote: SocketAddr,
    original_dst_id: &ConnectionId,
    retry_src_id: &ConnectionId,
    now: Instant,
) -> Result<Vec<u8>, CryptoError> {
    let mut plaintext = plaintext(RETRY, config, version, now);
    put_ip(&mut plaintext, remote.ip());
    plaintext.extend_from_slice(&remote.port().to_be_bytes());
    for id in [original_dst_id, retry_src_id] {
        plaintext.push(id.len() as u8);
        plaintext.extend_from_slice(id.as_slice());
    }
    let mut token = Vec::new();
    config.token_key.seal(&plaintext, CONTEXT, &mut token)?;
    Ok(token)
}

/// A token for later connections in the same version, from `ip` or one of
/// `others`. The port of a client is another one each time (RFC 9000 §8.1.3).
pub(crate) fn for_later(
    config: &ServerConfig,
    version: Version,
    random: &dyn RandomSource,
    ip: IpAddr,
    others: &[IpAddr],
    now: Instant,
) -> Result<Vec<u8>, CryptoError> {
    let mut plaintext = plaintext(LATER, config, version, now);
    put_ip(&mut plaintext, ip);
    let mut id = TokenId::default();
    random.fill(&mut id)?;
    plaintext.extend_from_slice(&id);
    for ip in others {
        put_ip(&mut plaintext, *ip);
    }
    let mut token = Vec::new();
    config.token_key.seal(&plaintext, CONTEXT, &mut token)?;
    Ok(token)
}

/// Checks the token of an Initial packet of `version` from `remote` to
/// `dst_id`.
pub(crate) fn validate(
    config: &ServerConfig,
    version: Version,
    token: &[u8],
    remote: SocketAddr,
    dst_id: &ConnectionId,
    now: Instant,
) -> Validation {
    if token.is_empty() {
        return Validation::None;
    }
    let Ok(plaintext) = config.token_key.open(token, CONTEXT) else {
        return Validation::None;
    };
    parse(config, version, &plaintext, remote, dst_id, now).unwrap_or(Validation::None)
}

fn parse(
    config: &ServerConfig,
    version: Version,
    plaintext: &[u8],
    remote: SocketAddr,
    dst_id: &ConnectionId,
    now: Instant,
) -> Option<Validation> {
    let mut reader = Reader::new(plaintext);
    let kind = reader.u8().ok()?;
    let issued_in = Version(reader.u32().ok()?);
    let issued = Duration::from_millis(u64::from_be_bytes(reader.array().ok()?));
    let ip: [u8; 16] = reader.array().ok()?;
    let now = Duration::from_millis(unix_millis(config, now));
    let mut expected_ip = Vec::new();
    put_ip(&mut expected_ip, remote.ip());
    let lifetime = if kind == RETRY {
        config.retry_token_lifetime
    } else {
        config.token_lifetime
    };
    let is_usable = issued_in == version
        && issued <= now.saturating_add(CLOCK_SKEW)
        && now <= issued.saturating_add(lifetime);
    let mut is_valid = is_usable && ip == *expected_ip;

    if kind == LATER {
        let id = reader.array().ok()?;
        while let Ok(other) = reader.array::<16>() {
            is_valid |= is_usable && other == *expected_ip;
        }
        return is_valid.then_some(Validation::Earlier(id));
    }
    let port = u16::from_be_bytes(reader.array().ok()?);
    let original_dst_id = ConnectionId::new(reader.u8_bytes().ok()?).ok()?;
    let retry_src_id = reader.u8_bytes().ok()?;
    let is_valid = is_valid && port == remote.port() && retry_src_id == dst_id.as_slice();
    Some(if is_valid {
        Validation::Retry { original_dst_id }
    } else {
        Validation::InvalidRetry
    })
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use alloc::sync::Arc;

    use super::*;
    use crate::testing::TestCrypto;

    fn server_config(seed: u64) -> ServerConfig {
        let crypto = Arc::new(TestCrypto::new(seed));
        ServerConfig::new(crypto.clone(), crypto)
    }

    fn at(secs: u64) -> Instant {
        Instant::from_origin(Duration::from_secs(secs))
    }

    fn id(byte: u8) -> ConnectionId {
        ConnectionId::new(&[byte; 8]).unwrap()
    }

    const REMOTE: &str = "192.0.2.1:5000";

    fn remote(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    #[test]
    fn a_retry_token_is_good_for_one_address_id_and_time() {
        let config = server_config(1);
        let token = for_retry(
            &config,
            Version::V1,
            remote(REMOTE),
            &id(1),
            &id(2),
            at(100),
        )
        .unwrap();
        let check = |address, dst: u8, secs| {
            validate(
                &config,
                Version::V1,
                &token,
                remote(address),
                &id(dst),
                at(secs),
            )
        };
        let original_dst_id = id(1);
        let valid = Validation::Retry { original_dst_id };
        assert_eq!(check(REMOTE, 2, 100), valid);
        assert_eq!(check("[::ffff:192.0.2.1]:5000", 2, 115), valid);
        for (address, dst, secs) in [
            (REMOTE, 2, 116),
            (REMOTE, 2, 90),
            (REMOTE, 1, 100),
            ("192.0.2.1:5001", 2, 100),
            ("192.0.2.2:5000", 2, 100),
        ] {
            assert_eq!(check(address, dst, secs), Validation::InvalidRetry);
        }
    }

    /// RFC 9369 §4.1, §5.
    #[test]
    fn a_token_is_good_for_one_version() {
        let config = server_config(1);
        let version = Version::V2;
        let check = |token: &[u8], version| {
            validate(&config, version, token, remote(REMOTE), &id(2), at(100))
        };
        let token = for_retry(&config, version, remote(REMOTE), &id(1), &id(2), at(100)).unwrap();
        assert!(matches!(check(&token, version), Validation::Retry { .. }));
        assert_eq!(check(&token, Version::V1), Validation::InvalidRetry);

        let random = TestCrypto::new(3);
        let ip = remote(REMOTE).ip();
        let token = for_later(&config, version, &random, ip, &[], at(100)).unwrap();
        assert!(matches!(check(&token, version), Validation::Earlier(_)));
        assert_eq!(check(&token, Version::V1), Validation::None);
    }

    #[test]
    fn a_token_for_later_is_good_for_any_port() {
        let config = server_config(1);
        let random = TestCrypto::new(3);
        let ip = remote(REMOTE).ip();
        let token = for_later(&config, Version::V1, &random, ip, &[], at(100)).unwrap();
        let again = for_later(&config, Version::V1, &random, ip, &[], at(100)).unwrap();
        assert_ne!(token, again);
        let check = |token: &[u8], address, secs| {
            validate(
                &config,
                Version::V1,
                token,
                remote(address),
                &id(9),
                at(secs),
            )
        };
        let first = check(&token, "192.0.2.1:7", 1000);
        assert!(matches!(first, Validation::Earlier(_)));
        assert_ne!(first, check(&again, "192.0.2.1:7", 1000));
        assert_eq!(check(&token, "192.0.2.2:7", 1000), Validation::None);
        assert_eq!(check(&token, REMOTE, 700_000), Validation::None);
        assert_eq!(check(&token[1..], REMOTE, 100), Validation::None);
        assert_eq!(check(&[], REMOTE, 100), Validation::None);
        // One for several paths (RFC 10069 §3.1.3).
        let others = ["192.0.2.9", "2001:db8::9"].map(|ip| ip.parse().unwrap());
        let ip = remote(REMOTE).ip();
        let several = for_later(&config, Version::V1, &random, ip, &others, at(100)).unwrap();
        for address in ["192.0.2.1:7", "192.0.2.9:7", "[2001:db8::9]:7"] {
            let result = check(&several, address, 1000);
            assert!(matches!(result, Validation::Earlier(_)), "{address}");
            assert_eq!(check(&several, address, 700_000), Validation::None);
        }
        assert_eq!(check(&several, "192.0.2.2:7", 1000), Validation::None);

        let mut other = server_config(2);
        assert_eq!(
            validate(&other, Version::V1, &token, remote(REMOTE), &id(9), at(100)),
            Validation::None
        );
        // After a restart at 90 seconds, with the time of day.
        other = server_config(1);
        other.unix_time_of_origin = Duration::from_secs(90);
        let result = validate(&other, Version::V1, &token, remote(REMOTE), &id(9), at(20));
        assert_eq!(result, first);
    }
}
