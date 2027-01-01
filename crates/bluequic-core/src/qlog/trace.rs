//! The log of a connection while it is written.

use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::json::{Encode as _, is_identifier};
use super::{Config, Importance, Object, header};
use crate::cid::ConnectionId;
use crate::time::Instant;
use crate::types::Side;

/// What starts and ends a record (RFC 7464 §2.2).
const RECORD_START: u8 = 0x1e;
const RECORD_END: u8 = b'\n';

/// The log of one connection.
///
/// The transport writes the events of the `quic` namespace. Other layers can add
/// theirs with [`Self::event`], through
/// [`Connection::qlog`](crate::Connection::qlog), or with
/// [`Self::undated_event`] if they do not know the time.
pub struct Trace {
    config: Config,
    start: Instant,
    now: Instant,
    /// Whole records.
    out: Vec<u8>,
    /// Records of events whose time is not known yet, from their name on, and
    /// where each of them ends.
    undated: Vec<u8>,
    undated_ends: Vec<usize>,
    /// How many events were left out since records were taken.
    dropped: u64,
}

impl Trace {
    /// Starts a log.
    pub(crate) fn new(config: Config, group: &ConnectionId, side: Side, now: Instant) -> Self {
        let mut out = alloc::vec![RECORD_START];
        header::write(&mut out, &config, group, side, now);
        out.push(RECORD_END);
        Self {
            config,
            start: now,
            now,
            out,
            undated: Vec::new(),
            undated_ends: Vec::new(),
            dropped: 0,
        }
    }

    /// What the log is configured with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Whether events of this importance are logged. It saves the work of
    /// collecting the data of others.
    pub fn logs(&self, importance: Importance) -> bool {
        importance <= self.config.importance
    }

    /// The time of the events that follow.
    pub(crate) fn set_time(&mut self, now: Instant) {
        // Events are in the order of their times (§8.1).
        self.now = self.now.max(now);
        self.date_events();
    }

    /// The time of the last event.
    pub(crate) fn time(&self) -> Instant {
        self.now
    }

    /// Logs an event. `name` is its namespace and type with a colon between
    /// them, such as `quic:packet_sent`, and `data` writes its fields.
    ///
    /// The schema of the namespace belongs into
    /// [`Config::event_schemas`]. A private schema must not use the
    /// namespaces of others.
    ///
    /// # Panics
    ///
    /// With debug assertions, if `name` or the name of a field has another
    /// syntax than qlog wants: lowercase letters, digits, and single
    /// underscores between them.
    pub fn event(
        &mut self,
        name: &str,
        importance: Importance,
        data: impl FnOnce(&mut Object<'_>),
    ) {
        if !self.has_room(importance) {
            return;
        }
        let start = self.out.len();
        begin(&mut self.out, self.now - self.start);
        finish(&mut self.out, name, data);
        if self.size() > self.config.max_buffer {
            self.out.truncate(start);
            self.out.shrink_to(self.config.max_buffer);
            self.dropped += 1;
        }
    }

    /// Logs an event that happens in a call which does not tell the time. The
    /// next call of the connection that does gives it its time. Otherwise this
    /// is like [`Self::event`].
    ///
    /// # Panics
    ///
    /// As [`Self::event`].
    pub fn undated_event(
        &mut self,
        name: &str,
        importance: Importance,
        data: impl FnOnce(&mut Object<'_>),
    ) {
        if !self.has_room(importance) {
            return;
        }
        let start = self.undated.len();
        finish(&mut self.undated, name, data);
        if self.size() > self.config.max_buffer {
            self.undated.truncate(start);
            self.undated.shrink_to(self.config.max_buffer);
            self.dropped += 1;
        } else {
            self.undated_ends.push(self.undated.len());
        }
    }

    /// A place in the log for [`Self::rewind`].
    pub(crate) fn mark(&self) -> usize {
        self.out.len()
    }

    /// Takes back the events since a mark, which nobody has taken yet.
    pub(crate) fn rewind(&mut self, mark: usize) {
        self.out.truncate(mark);
    }

    /// Whether there is no room for more events until the records are taken.
    pub(crate) fn is_full(&self) -> bool {
        self.dropped > 0
    }

    /// Whether to write an event. Once one had no room, neither have later
    /// ones, so that there is a single gap.
    fn has_room(&mut self, importance: Importance) -> bool {
        if !self.logs(importance) {
            return false;
        }
        self.dropped += u64::from(self.dropped > 0);
        self.dropped == 0
    }

    /// How much memory the records take.
    #[cfg(all(test, feature = "testing"))]
    pub(crate) fn capacity(&self) -> usize {
        self.out.capacity() + self.undated.capacity()
    }

    fn size(&self) -> usize {
        self.out.len() + self.undated.len()
    }

    fn date_events(&mut self) {
        let mut start = 0;
        for end in self.undated_ends.drain(..) {
            begin(&mut self.out, self.now - self.start);
            self.out.extend_from_slice(&self.undated[start..end]);
            start = end;
        }
        self.undated.clear();
    }

    /// Appends the records so far to `out`. With `is_over`, nobody will tell
    /// the time any more.
    pub(crate) fn take(&mut self, out: &mut Vec<u8>, is_over: bool) {
        if is_over {
            self.date_events();
        }
        out.append(&mut self.out);
        let dropped = core::mem::take(&mut self.dropped);
        if dropped > 0 {
            begin(out, self.now - self.start);
            finish(out, "loglevel:warning", |data| {
                let message = alloc::format!("{dropped} events were left out: the buffer was full");
                data.field("message", message.as_str());
            });
        }
    }
}

/// Starts a record with the time of an event.
fn begin(out: &mut Vec<u8>, time: Duration) {
    out.push(RECORD_START);
    out.extend_from_slice(b"{\"time\":");
    time.encode(out);
}

/// Writes the rest of a record.
fn finish(out: &mut Vec<u8>, name: &str, data: impl FnOnce(&mut Object<'_>)) {
    debug_assert!(
        name.split_once(':')
            .is_some_and(|(space, ty)| is_identifier(space) && is_identifier(ty)),
        "{name}"
    );
    out.extend_from_slice(b",\"name\":");
    name.encode(out);
    out.extend_from_slice(b",\"data\":");
    Object::write(out, data);
    out.extend_from_slice(&[b'}', RECORD_END]);
}

impl fmt::Debug for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trace")
            .field("config", &self.config)
            .field("buffered", &self.size())
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::*;

    fn at(ms: u64) -> Instant {
        Instant::from_origin(Duration::from_millis(ms))
    }

    fn trace(config: Config) -> Trace {
        let id = ConnectionId::new(&[0x5e, 0x1f]).unwrap_or(ConnectionId::EMPTY);
        Trace::new(config, &id, Side::Server, at(1000))
    }

    fn take(trace: &mut Trace) -> String {
        let mut out = Vec::new();
        trace.take(&mut out, false);
        String::from_utf8(out).unwrap_or_default()
    }

    #[test]
    fn a_log_starts_with_its_description() {
        let config = Config {
            unix_time_of_origin: Some(Duration::from_secs(1_553_986_552)),
            event_schemas: alloc::vec!["https://example.com/122026/own".into()],
            ..Config::default()
        };
        let expected = concat!(
            "\u{1e}{\"file_schema\":\"urn:ietf:params:qlog:file:sequential\",",
            "\"serialization_format\":\"application/qlog+json-seq\",",
            "\"trace\":{\"common_fields\":{\"group_id\":\"5e1f\",",
            "\"time_format\":\"relative_to_epoch\",\"reference_time\":{",
            "\"clock_type\":\"monotonic\",\"epoch\":\"unknown\",",
            "\"wall_clock_time\":\"2019-03-30T22:55:53.000Z\"}},",
            "\"vantage_point\":{\"type\":\"server\"},",
            "\"implementation\":{\"name\":\"bluequic\",\"version\":\"",
            env!("CARGO_PKG_VERSION"),
            "\"},\"event_schemas\":[\"urn:ietf:params:qlog:events:quic-16\",",
            "\"urn:ietf:params:qlog:events:loglevel\",",
            "\"https://example.com/122026/own\"]}}\n",
        );
        assert_eq!(take(&mut trace(config)), expected);
    }

    #[test]
    fn events_have_the_time_since_the_start() {
        let mut trace = trace(Config::default());
        take(&mut trace);
        trace.set_time(at(1002));
        trace.event("own:first", Importance::Core, |data| {
            data.field("a", 1u8);
        });
        trace.event("own:hidden", Importance::Extra, |_| {});
        // The clock must not go back.
        trace.set_time(at(900));
        trace.event("own:second", Importance::Base, |_| {});
        let expected = "\u{1e}{\"time\":2,\"name\":\"own:first\",\"data\":{\"a\":1}}\n\
                        \u{1e}{\"time\":2,\"name\":\"own:second\",\"data\":{}}\n";
        assert_eq!(take(&mut trace), expected);
        assert_eq!(take(&mut trace), "");
    }

    #[test]
    fn an_event_without_a_time_gets_the_next_one() {
        let mut trace = trace(Config::default());
        take(&mut trace);
        trace.undated_event("own:first", Importance::Core, |_| {});
        assert_eq!(take(&mut trace), "");
        trace.set_time(at(1005));
        trace.event("own:second", Importance::Core, |_| {});
        let expected = "\u{1e}{\"time\":5,\"name\":\"own:first\",\"data\":{}}\n\
                        \u{1e}{\"time\":5,\"name\":\"own:second\",\"data\":{}}\n";
        assert_eq!(take(&mut trace), expected);

        trace.undated_event("own:last", Importance::Core, |_| {});
        let mut out = Vec::new();
        trace.take(&mut out, true);
        assert!(out.starts_with(b"\x1e{\"time\":5,\"name\":\"own:last\""));
    }

    #[test]
    fn a_full_buffer_leaves_one_gap_and_tells_its_size() {
        let mut trace = trace(Config {
            max_buffer: 1000,
            ..Config::default()
        });
        take(&mut trace);
        let long = "x".repeat(600);
        for _ in 0..3 {
            trace.event("own:long", Importance::Core, |data| {
                data.field("text", long.as_str());
            });
        }
        // It would fit, but it came after others that did not.
        trace.event("own:short", Importance::Core, |_| {});
        trace.undated_event("own:short", Importance::Core, |_| {});
        let records = take(&mut trace);
        assert!(records.len() < 1000);
        assert_eq!(records.matches("own:long").count(), 1);
        assert!(!records.contains("own:short"));
        let warning = "\"name\":\"loglevel:warning\",\"data\":{\"message\":\"4 events were \
                       left out: the buffer was full\"}}\n";
        assert!(records.ends_with(warning), "{records}");

        trace.event("own:short", Importance::Core, |_| {});
        assert_eq!(take(&mut trace).matches("own:short").count(), 1);
    }

    #[test]
    fn an_event_that_is_too_large_leaves_no_memory_behind() {
        let mut trace = trace(Config {
            max_buffer: 1000,
            ..Config::default()
        });
        let long = "x".repeat(100_000);
        let write = |data: &mut Object<'_>| {
            data.field("text", long.as_str());
        };
        trace.event("own:long", Importance::Core, write);
        assert!(trace.out.capacity() < 10_000);
        take(&mut trace);
        trace.undated_event("own:long", Importance::Core, write);
        assert!(trace.undated.capacity() < 10_000);
    }
}
