//! Lines of JSON for the harness.

use std::fmt::{Display, Write};

/// One line, an object.
#[must_use]
pub(crate) struct Event(String);

impl Event {
    pub(crate) fn new(name: &str) -> Self {
        Self("{".into()).text("event", name)
    }

    fn key(&mut self, key: &str) {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        self.string(key);
        self.0.push(':');
    }

    fn string(&mut self, text: &str) {
        self.0.push('"');
        for c in text.chars() {
            match c {
                '"' | '\\' => self.0.extend(['\\', c]),
                c if c.is_control() => {
                    // Control characters are below U+0100.
                    let _ = write!(self.0, "\\u{:04x}", u32::from(c));
                }
                c => self.0.push(c),
            }
        }
        self.0.push('"');
    }

    pub(crate) fn text(mut self, key: &str, value: impl Display) -> Self {
        self.key(key);
        self.string(&value.to_string());
        self
    }

    pub(crate) fn number(mut self, key: &str, value: impl Into<u64>) -> Self {
        self.key(key);
        let _ = write!(self.0, "{}", value.into());
        self
    }

    pub(crate) fn print(self) {
        println!("{}}}", self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_json() {
        let event = Event::new("a")
            .text("b", "\"c\\\n\u{1b}é")
            .number("d", 7_u8);
        assert_eq!(
            event.0 + "}",
            "{\"event\":\"a\",\"b\":\"\\\"c\\\\\\u000a\\u001bé\",\"d\":7}"
        );
    }
}
