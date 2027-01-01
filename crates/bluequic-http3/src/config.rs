//! The configuration of a connection.

use alloc::vec::Vec;

use bluequic_core::VarInt;

use crate::event::PushId;
use crate::settings::Settings;

/// How this side of an HTTP/3 connection behaves.
///
/// The QUIC connection has limits of its own. The peer needs at least three
/// unidirectional streams, and a server should permit 100 requests at a time
/// (RFC 9114 §6). The defaults of
/// [`TransportConfig`](bluequic_core::TransportConfig) suffice.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Config {
    /// The largest header or trailer section to accept, by the measure of RFC
    /// 9114 §4.2.2: 32 bytes for each field in addition to its name and value.
    /// The peer learns it. The default is 64 KiB.
    pub max_field_section_size: u32,
    /// How many bytes of fields from the peer to keep for compression (RFC
    /// 9204 §3.2.3). Zero turns compression with a dynamic table off. The
    /// default is 4096.
    pub qpack_max_table_capacity: u32,
    /// How many streams may wait for fields that arrive on another stream (RFC
    /// 9204 §2.1.2). Each can hold a section of
    /// [`max_field_section_size`](Self::max_field_section_size). The default
    /// is 16.
    pub qpack_blocked_streams: u32,
    /// How many bytes of sent fields to keep for compression, if the peer
    /// permits as many. The default is 4096. The time to encode a field grows
    /// with it.
    ///
    /// Someone who chooses some fields and sees the length of the packets can
    /// guess others in this table (RFC 9204 §7.1). Use zero if a connection
    /// carries messages of parties that must not learn about each other.
    pub qpack_encoder_capacity: u32,
    /// The highest push ID that a server may use at first, or `None` to permit
    /// no pushes. Only a client uses it. The default is `None`.
    ///
    /// The client keeps the request of each promise until its response was
    /// received, up to [`max_field_section_size`](Self::max_field_section_size)
    /// each.
    pub max_push_id: Option<PushId>,
    /// The server's settings from the connection that a client resumes with
    /// 0-RTT (RFC 9114 §7.2.4.2). Without 0-RTT it must be `None`.
    pub remembered_settings: Option<Settings>,
    /// Settings of extensions to send to the peer. Those that this crate sets
    /// itself, that RFC 9114 forbids, and all but the first with the same
    /// identifier are left out, because the peer would close the connection.
    pub extension_settings: Vec<(VarInt, VarInt)>,
    /// A random number, from which a setting and a frame without meaning are
    /// made. They keep peers used to ignoring what they do not know (RFC 9114
    /// §7.2.4.1). `None`, the default, sends neither.
    pub grease: Option<u32>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_field_section_size: 64 << 10,
            qpack_max_table_capacity: 4096,
            qpack_blocked_streams: 16,
            qpack_encoder_capacity: 4096,
            max_push_id: None,
            remembered_settings: None,
            extension_settings: Vec::new(),
            grease: None,
        }
    }
}

/// A number of the kind `0x1f * N + 0x21`, which the RFC reserves for
/// settings, frames, streams and error codes without a meaning.
pub(crate) fn reserved(n: u32) -> VarInt {
    // Below 2^37.
    VarInt::from_u64(0x1f * u64::from(n) + 0x21).unwrap_or_default()
}

impl Config {
    /// The settings to send.
    pub(crate) fn settings(&self) -> Settings {
        let mut settings = Settings {
            max_field_section_size: Some(self.max_field_section_size.into()),
            qpack_max_table_capacity: self.qpack_max_table_capacity.into(),
            qpack_blocked_streams: self.qpack_blocked_streams.into(),
            others: Vec::new(),
        };
        let grease = self.grease.map(|n| (reserved(n), n.into()));
        for (id, value) in self.extension_settings.iter().copied().chain(grease) {
            if Settings::is_extension(id) && settings.other(id).is_none() {
                settings.others.push((id, value));
            }
        }
        settings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_that_the_peer_would_refuse_are_left_out() {
        let setting = |id: u32, value: u32| (id.into(), value.into());
        let config = Config {
            extension_settings: [
                (0x04, 1),
                (0x06, 1),
                (0x33, 1),
                (0x33, 2),
                // The same as the one without meaning.
                (0x21, 5),
            ]
            .map(|(id, value)| setting(id, value))
            .into(),
            grease: Some(0),
            ..Config::default()
        };
        let settings = config.settings();
        assert_eq!(settings.others, [setting(0x33, 1), setting(0x21, 5)]);
        assert!(Settings::decode(&settings.encode()).is_ok());
    }
}
