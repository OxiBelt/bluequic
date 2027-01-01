//! Writing JSON as qlog wants it (main schema §1.2, §11).

use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::time::Duration;

use crate::cid::ConnectionId;
use crate::types::StreamId;

/// The largest integer that every JSON parser reads exactly. Larger ones are
/// written as strings (main schema §11.3).
const MAX_EXACT: u64 = (1 << 53) - 1;

mod sealed {
    use super::Vec;

    pub trait Encode {
        /// Whether the field is left out.
        fn is_absent(&self) -> bool {
            false
        }

        fn encode(&self, out: &mut Vec<u8>);
    }
}

pub(super) use sealed::Encode;

/// What a field of a qlog event can hold.
///
/// Numbers, `bool` and text are written as they are, a [`Duration`] in
/// milliseconds, and bytes ([`Hex`], [`ConnectionId`]) as lowercase hexadecimal
/// digits. A field whose value is `None` is left out.
pub trait Value: Encode {}

impl<T: Encode + ?Sized> Value for T {}

/// Bytes, which qlog writes as hexadecimal digits.
#[derive(Clone, Copy, Debug)]
pub struct Hex<'a>(pub &'a [u8]);

/// A value that is JSON already.
#[derive(Debug, Default)]
pub(crate) struct Json(Vec<u8>);

impl Json {
    pub(crate) fn array(write: impl FnOnce(&mut Array<'_>)) -> Self {
        let mut out = Vec::new();
        Array::write(&mut out, write);
        Self(out)
    }
}

impl Encode for Json {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

/// Appends formatted text that needs no escapes.
struct Plain<'a>(&'a mut Vec<u8>);

impl fmt::Write for Plain<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0.extend_from_slice(text.as_bytes());
        Ok(())
    }
}

fn put(out: &mut Vec<u8>, value: impl fmt::Display) {
    // Writing to memory does not fail.
    let _ = write!(Plain(out), "{value}");
}

impl Encode for u64 {
    fn encode(&self, out: &mut Vec<u8>) {
        if *self <= MAX_EXACT {
            put(out, self);
        } else {
            put(out, format_args!("\"{self}\""));
        }
    }
}

macro_rules! encode_small {
    ($($ty:ty),*) => {$(
        impl Encode for $ty {
            fn encode(&self, out: &mut Vec<u8>) {
                put(out, self);
            }
        }
    )*};
}

encode_small!(u8, u16, u32, bool);

impl Encode for f64 {
    /// JSON has no infinity: the field is left out.
    fn is_absent(&self) -> bool {
        !self.is_finite()
    }

    fn encode(&self, out: &mut Vec<u8>) {
        put(out, if self.is_finite() { *self } else { 0.0 });
    }
}

impl Encode for Duration {
    fn encode(&self, out: &mut Vec<u8>) {
        // Exact for more than a hundred days in nanoseconds.
        (self.as_nanos() as f64 / 1e6).encode(out);
    }
}

impl Encode for str {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(b'"');
        for byte in self.bytes() {
            match byte {
                b'"' | b'\\' => out.extend_from_slice(&[b'\\', byte]),
                0..0x20 => put(out, format_args!("\\u{byte:04x}")),
                _ => out.push(byte),
            }
        }
        out.push(b'"');
    }
}

impl Encode for Hex<'_> {
    fn encode(&self, out: &mut Vec<u8>) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        out.push(b'"');
        for byte in self.0 {
            out.push(DIGITS[usize::from(byte >> 4)]);
            out.push(DIGITS[usize::from(byte & 0xf)]);
        }
        out.push(b'"');
    }
}

impl Encode for ConnectionId {
    fn encode(&self, out: &mut Vec<u8>) {
        Hex(self.as_slice()).encode(out);
    }
}

impl Encode for StreamId {
    fn encode(&self, out: &mut Vec<u8>) {
        self.into_u64().encode(out);
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    fn is_absent(&self) -> bool {
        (**self).is_absent()
    }

    fn encode(&self, out: &mut Vec<u8>) {
        (**self).encode(out);
    }
}

impl<T: Encode> Encode for Option<T> {
    fn is_absent(&self) -> bool {
        self.as_ref().is_none_or(Encode::is_absent)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Some(value) => value.encode(out),
            None => out.extend_from_slice(b"null"),
        }
    }
}

/// A JSON object that is being written, such as the data of an event.
///
/// Field names consist of lowercase letters, digits and single underscores
/// between them, and each occurs once (main schema §1.3).
#[derive(Debug)]
pub struct Object<'a> {
    out: &'a mut Vec<u8>,
    is_empty: bool,
}

impl<'a> Object<'a> {
    /// Writes an object with what `write` puts into it.
    pub(super) fn write(out: &'a mut Vec<u8>, write: impl FnOnce(&mut Object<'_>)) {
        out.push(b'{');
        write(&mut Object {
            out,
            is_empty: true,
        });
        out.push(b'}');
    }

    fn name(&mut self, name: &str) {
        debug_assert!(is_identifier(name), "{name}");
        if !core::mem::take(&mut self.is_empty) {
            self.out.push(b',');
        }
        name.encode(self.out);
        self.out.push(b':');
    }

    /// Writes a field, unless its value is `None`.
    pub fn field(&mut self, name: &str, value: impl Value) -> &mut Self {
        if !value.is_absent() {
            self.name(name);
            value.encode(self.out);
        }
        self
    }

    /// Writes a field that holds an object.
    pub fn object(&mut self, name: &str, write: impl FnOnce(&mut Object<'_>)) -> &mut Self {
        self.name(name);
        Object::write(self.out, write);
        self
    }

    /// Writes a field that holds an array.
    pub fn array(&mut self, name: &str, write: impl FnOnce(&mut Array<'_>)) -> &mut Self {
        self.name(name);
        Array::write(self.out, write);
        self
    }

    /// Writes a protocol's text, which should be UTF-8: as text in `name`, or
    /// if it is something else, as bytes in `name_bytes` (main schema §9.4).
    pub fn text(&mut self, name: &str, name_bytes: &str, text: &[u8]) -> &mut Self {
        match core::str::from_utf8(text) {
            Ok(text) => self.field(name, text),
            Err(_) => self.field(name_bytes, Hex(text)),
        }
    }
}

/// A JSON array that is being written.
#[derive(Debug)]
pub struct Array<'a> {
    out: &'a mut Vec<u8>,
    is_empty: bool,
}

impl<'a> Array<'a> {
    fn write(out: &'a mut Vec<u8>, write: impl FnOnce(&mut Array<'_>)) {
        out.push(b'[');
        write(&mut Array {
            out,
            is_empty: true,
        });
        out.push(b']');
    }

    fn next(&mut self) {
        if !core::mem::take(&mut self.is_empty) {
            self.out.push(b',');
        }
    }

    /// Adds a value, unless it is `None`.
    pub fn push(&mut self, value: impl Value) -> &mut Self {
        if !value.is_absent() {
            self.next();
            value.encode(self.out);
        }
        self
    }

    /// Adds an object.
    pub fn object(&mut self, write: impl FnOnce(&mut Object<'_>)) -> &mut Self {
        self.next();
        Object::write(self.out, write);
        self
    }

    /// Adds an array.
    pub fn array(&mut self, write: impl FnOnce(&mut Array<'_>)) -> &mut Self {
        self.next();
        Array::write(self.out, write);
        self
    }
}

/// Whether a name follows the syntax of identifiers (main schema §1.3).
pub(super) fn is_identifier(name: &str) -> bool {
    let is_part = |part: &str| {
        let mut bytes = part.bytes();
        !part.is_empty() && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    name.starts_with(|first: char| first.is_ascii_lowercase()) && name.split('_').all(is_part)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::*;

    fn json(value: impl Value) -> String {
        let mut out = Vec::new();
        value.encode(&mut out);
        String::from_utf8(out).unwrap_or_default()
    }

    #[test]
    fn numbers_beyond_the_exact_range_are_strings() {
        assert_eq!(json(MAX_EXACT), "9007199254740991");
        assert_eq!(json(MAX_EXACT + 1), "\"9007199254740992\"");
        assert_eq!(json((1u64 << 62) - 1), "\"4611686018427387903\"");
    }

    #[test]
    fn durations_are_milliseconds() {
        assert_eq!(json(Duration::from_millis(333)), "333");
        assert_eq!(json(Duration::from_nanos(1_234_567)), "1.234567");
        assert_eq!(json(Duration::from_nanos(1)), "0.000001");
        assert_eq!(json(Duration::ZERO), "0");
        // Never in exponential notation, which is harder to read.
        assert!(json(Duration::MAX).bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn text_cannot_leave_its_string() {
        let hostile = "\"},\n\u{1e}{\\\u{0}\u{7f}é";
        let expected = "\"\\\"},\\u000a\\u001e{\\\\\\u0000\u{7f}é\"";
        assert_eq!(json(hostile), expected);
    }

    #[test]
    fn absent_values_leave_no_trace() {
        let mut out = Vec::new();
        Object::write(&mut out, |object| {
            object.field("a", None::<u64>).field("b", f64::NAN);
            object.field("c", Some(1u8)).field("d", Hex(&[0, 0xaf]));
            object.array("e", |array| {
                array.push(None::<bool>).push(true).push("x");
                array.object(|_| {}).array(|_| {});
            });
            object.object("f", |object| {
                object.text("t", "t_bytes", b"ok");
                object.text("u", "u_bytes", &[0xff]);
            });
        });
        let expected = r#"{"c":1,"d":"00af","e":[true,"x",{},[]],"f":{"t":"ok","u_bytes":"ff"}}"#;
        assert_eq!(core::str::from_utf8(&out), Ok(expected));
    }

    #[test]
    fn identifiers_have_one_syntax() {
        for name in ["quic", "http3", "packet_sent", "a", "x1_2"] {
            assert!(is_identifier(name), "{name}");
        }
        for name in ["", "3a", "_a", "a_", "a__b", "A", "a-b", "a:b", "é"] {
            assert!(!is_identifier(name), "{name}");
        }
    }
}
