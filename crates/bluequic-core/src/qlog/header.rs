//! The first record of a log (main schema §5).

use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use super::{Config, LOGLEVEL_SCHEMA, MEDIA_TYPE, Object, QUIC_SCHEMA, side_name};
use crate::cid::ConnectionId;
use crate::time::Instant;
use crate::types::Side;

const FILE_SCHEMA: &str = "urn:ietf:params:qlog:file:sequential";

/// Writes the object that describes the file and its trace. `group` is the
/// Destination Connection ID of the client's first packet.
pub(super) fn write(
    out: &mut Vec<u8>,
    config: &Config,
    group: &ConnectionId,
    side: Side,
    start: Instant,
) {
    Object::write(out, |file| {
        // These two come first, so that tools find them (§3).
        file.field("file_schema", FILE_SCHEMA);
        file.field("serialization_format", MEDIA_TYPE);
        file.object("trace", |trace| {
            trace.object("common_fields", |common| {
                common.field("group_id", group);
                common.field("time_format", "relative_to_epoch");
                common.object("reference_time", |reference| {
                    // The caller's clock is monotonic, so its epoch must be
                    // unknown (§8.1).
                    reference.field("clock_type", "monotonic");
                    reference.field("epoch", "unknown");
                    let origin = config.unix_time_of_origin;
                    let started = origin.map(|o| o.saturating_add(start.since_origin()));
                    let date = started.and_then(date_time);
                    reference.field("wall_clock_time", date.as_deref());
                });
            });
            trace.object("vantage_point", |point| {
                point.field("type", side_name(side));
            });
            trace.object("implementation", |implementation| {
                implementation.field("name", "bluequic");
                implementation.field("version", env!("CARGO_PKG_VERSION"));
            });
            trace.array("event_schemas", |schemas| {
                schemas.push(QUIC_SCHEMA).push(LOGLEVEL_SCHEMA);
                for schema in &config.event_schemas {
                    schemas.push(&**schema);
                }
            });
        });
    });
}

/// A Unix time as RFC 3339 writes it, or `None` after the year 9999, for which
/// it has no form.
fn date_time(unix: Duration) -> Option<String> {
    let seconds = unix.as_secs();
    let (days, seconds) = (seconds / 86_400, seconds % 86_400);
    let (mut year, mut day) = (1970, days);
    if days > 366 * 8_030 {
        return None;
    }
    // Whole periods of 400 years, which all have the same length.
    year += day / 146_097 * 400;
    day %= 146_097;
    let is_leap = |year: u64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    while day >= 365 + u64::from(is_leap(year)) {
        day -= 365 + u64::from(is_leap(year));
        year += 1;
    }
    let february = 28 + u64::from(is_leap(year));
    let mut month = 1;
    for len in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        if day < len {
            break;
        }
        day -= len;
        month += 1;
    }
    if year > 9999 {
        return None;
    }
    let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    let (day, ms) = (day + 1, unix.subsec_millis());
    Some(alloc::format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_follow_the_calendar() {
        let date = |ms| date_time(Duration::from_millis(ms));
        for (ms, expected) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_399_999, "2000-02-28T23:59:59.999Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (951_868_800_000, "2000-03-01T00:00:00.000Z"),
            (1_553_986_553_572, "2019-03-30T22:55:53.572Z"),
            (1_735_603_200_000, "2024-12-31T00:00:00.000Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
            (253_402_300_799_000, "9999-12-31T23:59:59.000Z"),
        ] {
            assert_eq!(date(ms).as_deref(), Some(expected));
        }
        assert_eq!(date(253_402_300_800_000), None);
        assert_eq!(date_time(Duration::MAX), None);
    }
}
