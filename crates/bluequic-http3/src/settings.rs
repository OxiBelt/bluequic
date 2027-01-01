//! Settings (RFC 9114 §7.2.4).

use alloc::vec::Vec;
use core::fmt;

use bluequic_core::VarInt;

use crate::codec::{put_varint, read_varint};

pub(crate) const QPACK_MAX_TABLE_CAPACITY: u32 = 0x01;
pub(crate) const MAX_FIELD_SECTION_SIZE: u32 = 0x06;
pub(crate) const QPACK_BLOCKED_STREAMS: u32 = 0x07;

/// Whether HTTP/2 used the identifier for a setting that HTTP/3 does not have
/// (RFC 9114 §11.2.2).
const fn is_from_http2(id: VarInt) -> bool {
    matches!(id.into_u64(), 0x00 | 0x02..=0x05)
}

/// Whether the identifier has no meaning on purpose: `0x1f * N + 0x21`.
pub(crate) const fn is_reserved(id: VarInt) -> bool {
    id.into_u64() >= 0x21 && (id.into_u64() - 0x21).is_multiple_of(0x1f)
}

/// What an endpoint declares about itself in its SETTINGS frame.
///
/// A client that wants to use 0-RTT keeps those of the server with the
/// session ticket ([`encode`](Self::encode)) and gives them to the later
/// connection
/// ([`Config::remembered_settings`](crate::Config::remembered_settings)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// The largest field section the endpoint accepts, or `None` for no limit
    /// (SETTINGS_MAX_FIELD_SECTION_SIZE).
    pub max_field_section_size: Option<VarInt>,
    /// The largest dynamic table the endpoint keeps to decode fields
    /// (SETTINGS_QPACK_MAX_TABLE_CAPACITY).
    pub qpack_max_table_capacity: VarInt,
    /// How many streams may wait for the dynamic table
    /// (SETTINGS_QPACK_BLOCKED_STREAMS).
    pub qpack_blocked_streams: VarInt,
    /// Settings that this crate does not know, by identifier. Reserved ones
    /// that mean nothing are left out of received settings.
    pub others: Vec<(VarInt, VarInt)>,
}

/// The payload of a SETTINGS frame that RFC 9114 does not permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSettings(InvalidKind);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvalidKind {
    Truncated,
    Repeated,
    FromHttp2,
}

impl InvalidSettings {
    /// Whether the payload ended inside a setting, which is an error of the
    /// frame and not of the settings.
    pub(crate) const fn is_truncated(self) -> bool {
        matches!(self.0, InvalidKind::Truncated)
    }

    pub(crate) const fn reason(self) -> &'static str {
        match self.0 {
            InvalidKind::Truncated => "settings end inside a parameter",
            InvalidKind::Repeated => "setting occurs twice",
            InvalidKind::FromHttp2 => "setting of HTTP/2 that HTTP/3 forbids",
        }
    }
}

impl fmt::Display for InvalidSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl core::error::Error for InvalidSettings {}

impl Settings {
    /// The payload of a SETTINGS frame. Values with their defaults are left
    /// out.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut put = |id: VarInt, value: VarInt| {
            put_varint(&mut out, id);
            put_varint(&mut out, value);
        };
        if let Some(size) = self.max_field_section_size {
            put(VarInt::from_u32(MAX_FIELD_SECTION_SIZE), size);
        }
        for (id, value) in [
            (QPACK_MAX_TABLE_CAPACITY, self.qpack_max_table_capacity),
            (QPACK_BLOCKED_STREAMS, self.qpack_blocked_streams),
        ] {
            if value != VarInt::default() {
                put(VarInt::from_u32(id), value);
            }
        }
        for (id, value) in &self.others {
            put(*id, *value);
        }
        out
    }

    /// Reads the payload of a SETTINGS frame.
    pub fn decode(mut payload: &[u8]) -> Result<Self, InvalidSettings> {
        let mut settings = Self::default();
        let mut seen = Vec::new();
        while !payload.is_empty() {
            let mut varint = || {
                let (value, len) =
                    read_varint(payload).ok_or(InvalidSettings(InvalidKind::Truncated))?;
                payload = &payload[len..];
                Ok(value)
            };
            let (id, value) = (varint()?, varint()?);
            if is_from_http2(id) {
                return Err(InvalidSettings(InvalidKind::FromHttp2));
            }
            seen.push(id);
            match u32::try_from(id.into_u64()) {
                Ok(MAX_FIELD_SECTION_SIZE) => settings.max_field_section_size = Some(value),
                Ok(QPACK_MAX_TABLE_CAPACITY) => settings.qpack_max_table_capacity = value,
                Ok(QPACK_BLOCKED_STREAMS) => settings.qpack_blocked_streams = value,
                _ if is_reserved(id) => {}
                _ => settings.others.push((id, value)),
            }
        }
        seen.sort_unstable();
        if seen.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(InvalidSettings(InvalidKind::Repeated));
        }
        Ok(settings)
    }

    /// Whether an identifier is neither of a setting that this crate knows nor
    /// a forbidden one.
    pub(crate) fn is_extension(id: VarInt) -> bool {
        const KNOWN: [u32; 3] = [
            MAX_FIELD_SECTION_SIZE,
            QPACK_MAX_TABLE_CAPACITY,
            QPACK_BLOCKED_STREAMS,
        ];
        !is_from_http2(id) && !KNOWN.map(VarInt::from_u32).contains(&id)
    }

    /// The value of a setting that this crate does not know.
    pub fn other(&self, id: VarInt) -> Option<VarInt> {
        let mut others = self.others.iter();
        others
            .find(|(other, _)| *other == id)
            .map(|(_, value)| *value)
    }

    /// Whether a client that keeps to the `remembered` settings of an earlier
    /// connection also keeps to these.
    ///
    /// A server must not accept 0-RTT otherwise, and must not lower a setting
    /// after it did (RFC 9114 §7.2.4.2). The capacity of the dynamic table may
    /// change only if it was zero (RFC 9204 §3.2.3). Other settings are not
    /// compared, because their meaning is unknown here.
    pub fn permits_zero_rtt_under(&self, remembered: &Self) -> bool {
        let unlimited = VarInt::MAX;
        self.max_field_section_size.unwrap_or(unlimited)
            >= remembered.max_field_section_size.unwrap_or(unlimited)
            && self.qpack_blocked_streams >= remembered.qpack_blocked_streams
            && self.permits_table_under(remembered)
    }

    /// The part of [`Self::permits_zero_rtt_under`] about the dynamic table.
    pub(crate) fn permits_table_under(&self, remembered: &Self) -> bool {
        remembered.qpack_max_table_capacity == VarInt::default()
            || self.qpack_max_table_capacity == remembered.qpack_max_table_capacity
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn settings(max_field_section_size: u32, capacity: u32, blocked: u32) -> Settings {
        Settings {
            max_field_section_size: Some(max_field_section_size.into()),
            qpack_max_table_capacity: capacity.into(),
            qpack_blocked_streams: blocked.into(),
            others: Vec::new(),
        }
    }

    #[test]
    fn settings_round_trip() {
        let mut settings = settings(100_000, 4096, 16);
        settings.others = [(0x33.into(), 1.into())].into();
        assert_eq!(Settings::decode(&settings.encode()), Ok(settings.clone()));
        assert_eq!(settings.other(0x33.into()), Some(1.into()));
        assert_eq!(settings.other(0x34.into()), None);
        assert!(Settings::default().encode().is_empty());
        assert_eq!(Settings::decode(&[]), Ok(Settings::default()));
    }

    #[test]
    fn invalid_settings_are_refused() {
        let error = |payload: &[u8]| Settings::decode(payload).unwrap_err().0;
        assert_eq!(error(&[0x06]), InvalidKind::Truncated);
        assert_eq!(error(&[0x06, 0x40]), InvalidKind::Truncated);
        assert_eq!(error(&[0x07, 1, 0x07, 1]), InvalidKind::Repeated);
        // Also if the identifier is unknown.
        assert_eq!(error(&[0x33, 1, 0x01, 1, 0x33, 2]), InvalidKind::Repeated);
        for id in [0x00, 0x02, 0x03, 0x04, 0x05] {
            assert_eq!(error(&[id, 1]), InvalidKind::FromHttp2);
        }
    }

    #[test]
    fn reserved_settings_are_ignored() {
        // 0x21 and 0x40, the first two of the kind.
        let settings = Settings::decode(&[0x21, 5, 0x40, 0x40, 9, 0x22, 7]).unwrap();
        assert_eq!(settings.others, [(0x22.into(), 7.into())]);
    }

    #[test]
    fn zero_rtt_needs_settings_that_did_not_go_down() {
        let remembered = settings(1000, 4096, 16);
        assert!(remembered.permits_zero_rtt_under(&remembered));
        assert!(settings(1001, 4096, 17).permits_zero_rtt_under(&remembered));
        assert!(!settings(999, 4096, 16).permits_zero_rtt_under(&remembered));
        assert!(!settings(1000, 4096, 15).permits_zero_rtt_under(&remembered));
        // The capacity may not even rise, unless it was zero.
        assert!(!settings(1000, 5000, 16).permits_zero_rtt_under(&remembered));
        assert!(!settings(1000, 0, 16).permits_zero_rtt_under(&remembered));
        assert!(settings(1000, 5000, 16).permits_zero_rtt_under(&settings(1000, 0, 16)));
        assert!(!settings(1000, 0, 0).permits_zero_rtt_under(&Settings::default()));
    }
}
