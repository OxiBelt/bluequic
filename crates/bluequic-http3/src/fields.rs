//! Header and trailer fields (RFC 9114 §4.2, RFC 9110 §5).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

/// One field line.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Field<'a> {
    /// The name, in lower case.
    pub name: &'a str,
    /// The value: no control characters but the tab, and no white space at
    /// either end.
    pub value: &'a [u8],
    /// Whether the value must not enter a compression table, here or at any
    /// later hop ("never indexed", RFC 9204 §7.1.3).
    pub sensitive: bool,
}

impl fmt::Debug for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.name)?;
        if self.sensitive {
            f.write_str("(sensitive)")
        } else {
            write!(f, "{}", self.value.escape_ascii())
        }
    }
}

/// Field lines in their order. Names can repeat.
///
/// Every line in it may be sent over HTTP/3: [`push`](Self::push) refuses the
/// others.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Fields {
    names: String,
    values: Vec<u8>,
    lines: Vec<Line>,
}

/// Where a line ends in the buffers.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Line {
    name_end: usize,
    value_end: usize,
    sensitive: bool,
}

/// A field line that cannot be sent over HTTP/3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidField {
    /// The name is empty or has a character that a field name cannot have.
    Name,
    /// The value has a character that a field value cannot have, or white
    /// space at one of its ends.
    Value,
    /// The field is about an HTTP/1.1 connection, such as `connection` or
    /// `transfer-encoding` (RFC 9114 §4.2).
    ConnectionSpecific,
}

impl InvalidField {
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Name => "invalid field name",
            Self::Value => "invalid field value",
            Self::ConnectionSpecific => "connection-specific field",
        }
    }
}

impl fmt::Display for InvalidField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl core::error::Error for InvalidField {}

/// Whether a byte can be in a token, such as a field name or a method (RFC
/// 9110 §5.6.2).
pub(crate) const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Checks a value against `field-value` of RFC 9110 §5.5. Bytes above 0x7f are
/// permitted there.
fn is_value(value: &[u8]) -> bool {
    let is_space = |byte: Option<&u8>| matches!(byte, Some(b' ' | b'\t'));
    let mut bytes = value.iter();
    bytes.all(|byte| matches!(byte, b'\t' | 0x20..=0x7e | 0x80..))
        && !is_space(value.first())
        && !is_space(value.last())
}

/// Checks a line whose name is in lower case.
fn check(name: &str, value: &[u8]) -> Result<(), InvalidField> {
    if name.is_empty() || !name.bytes().all(is_token_byte) {
        return Err(InvalidField::Name);
    }
    if !is_value(value) {
        return Err(InvalidField::Value);
    }
    match name {
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => {
            Err(InvalidField::ConnectionSpecific)
        }
        // RFC 9114 §4.2 permits this value only.
        "te" if !value.eq_ignore_ascii_case(b"trailers") => Err(InvalidField::ConnectionSpecific),
        _ => Ok(()),
    }
}

impl Fields {
    /// No fields.
    pub const fn new() -> Self {
        Self {
            names: String::new(),
            values: Vec::new(),
            lines: Vec::new(),
        }
    }

    /// Adds a line at the end. The name is converted to lower case.
    pub fn push(&mut self, name: &str, value: impl AsRef<[u8]>) -> Result<(), InvalidField> {
        self.add(name, value.as_ref(), false)
    }

    /// Adds a line whose value must not enter a compression table, because
    /// others could guess it from the length of packets. That is for short
    /// secrets above all.
    pub fn push_sensitive(
        &mut self,
        name: &str,
        value: impl AsRef<[u8]>,
    ) -> Result<(), InvalidField> {
        self.add(name, value.as_ref(), true)
    }

    fn add(&mut self, name: &str, value: &[u8], sensitive: bool) -> Result<(), InvalidField> {
        let start = self.names.len();
        self.names.push_str(name);
        self.names[start..].make_ascii_lowercase();
        if let Err(error) = check(&self.names[start..], value) {
            self.names.truncate(start);
            return Err(error);
        }
        self.values.extend_from_slice(value);
        self.lines.push(Line {
            name_end: self.names.len(),
            value_end: self.values.len(),
            sensitive,
        });
        Ok(())
    }

    /// Adds a received line, whose name must be in lower case already.
    pub(crate) fn push_received(
        &mut self,
        name: &[u8],
        value: &[u8],
        sensitive: bool,
    ) -> Result<(), InvalidField> {
        match str::from_utf8(name) {
            Ok(name) if !name.bytes().any(|byte| byte.is_ascii_uppercase()) => {
                self.add(name, value, sensitive)
            }
            _ => Err(InvalidField::Name),
        }
    }

    /// How many lines there are.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Whether there are no lines.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    fn line(&self, index: usize) -> Option<Field<'_>> {
        let line = self.lines.get(index)?;
        let before = index.checked_sub(1).and_then(|index| self.lines.get(index));
        let (name_start, value_start) =
            before.map_or((0, 0), |line| (line.name_end, line.value_end));
        let value: Range<usize> = value_start..line.value_end;
        Some(Field {
            name: &self.names[name_start..line.name_end],
            value: &self.values[value],
            sensitive: line.sensitive,
        })
    }

    /// The lines in their order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Field<'_>> + Clone {
        (0..self.lines.len()).map(|index| {
            // The index is in range.
            self.line(index).unwrap_or(Field {
                name: "",
                value: &[],
                sensitive: false,
            })
        })
    }

    /// The value of the first line with this name, which must be in lower
    /// case.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.get_all(name).next()
    }

    /// The values of all lines with this name, which must be in lower case.
    pub fn get_all<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        self.iter()
            .filter(move |field| field.name == name)
            .map(|field| field.value)
    }

    /// The cookies in one value, or `None` if there are none.
    ///
    /// HTTP/3 may split the `cookie` field into several lines. Code that is
    /// not about HTTP/2 or HTTP/3 must see them as one (RFC 9114 §4.2.1).
    pub fn cookie(&self) -> Option<Vec<u8>> {
        let mut crumbs = self.get_all("cookie");
        let mut cookie = crumbs.next()?.to_vec();
        for crumb in crumbs {
            cookie.extend_from_slice(b"; ");
            cookie.extend_from_slice(crumb);
        }
        Some(cookie)
    }

    /// The size by the measure of RFC 9114 §4.2.2.
    pub fn size(&self) -> usize {
        self.names.len() + self.values.len() + self.lines.len() * LINE_OVERHEAD
    }
}

/// What a field line counts in addition to its name and value (RFC 9114
/// §4.2.2, RFC 9204 §3.2.1).
pub(crate) const LINE_OVERHEAD: usize = 32;

impl fmt::Debug for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;

    #[test]
    fn lines_keep_their_order_and_repeat() {
        let mut fields = Fields::new();
        fields.push("Accept", "text/html").unwrap();
        fields.push("x-empty", "").unwrap();
        fields.push("accept", b"\xe9t\xe9").unwrap();
        fields.push_sensitive("authorization", "secret").unwrap();
        assert_eq!(fields.len(), 4);
        let names: Vec<_> = fields.iter().map(|field| field.name).collect();
        assert_eq!(names, ["accept", "x-empty", "accept", "authorization"]);
        assert_eq!(fields.get("accept"), Some(&b"text/html"[..]));
        assert_eq!(fields.get_all("accept").count(), 2);
        assert_eq!(fields.get("x-empty"), Some(&b""[..]));
        assert_eq!(fields.get("missing"), None);
        assert_eq!(fields.size(), 6 + 9 + 7 + 6 + 3 + 13 + 6 + 4 * 32);
        let debug = format!("{fields:?}");
        assert!(debug.contains("text/html") && !debug.contains("secret"));
    }

    #[test]
    fn invalid_lines_are_refused_and_leave_nothing() {
        let mut fields = Fields::new();
        fields.push("a", "1").unwrap();
        let before = fields.clone();
        for name in ["", ":path", "a b", "a:", "é", "a\n", "a\0"] {
            assert_eq!(fields.push(name, "x"), Err(InvalidField::Name), "{name:?}");
        }
        for value in ["a\r\nb: c", "a\nb", "\0", "a\x7f", " a", "a\t", " "] {
            let result = fields.push("a", value);
            assert_eq!(result, Err(InvalidField::Value), "{value:?}");
        }
        for (name, value) in [
            ("Connection", "close"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "close"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "h2c"),
            ("te", "gzip"),
        ] {
            let result = fields.push(name, value);
            assert_eq!(result, Err(InvalidField::ConnectionSpecific), "{name}");
        }
        assert_eq!(fields, before);
        fields.push("te", "trailers").unwrap();
        fields.push("b", "a\tb").unwrap();
    }

    #[test]
    fn received_names_must_be_in_lower_case() {
        let mut fields = Fields::new();
        fields.push_received(b"abc", b"1", false).unwrap();
        for name in [&b"Abc"[..], b"\xff"] {
            let result = fields.push_received(name, b"1", false);
            assert_eq!(result, Err(InvalidField::Name));
        }
    }

    #[test]
    fn cookie_lines_join() {
        let mut fields = Fields::new();
        assert_eq!(fields.cookie(), None);
        fields.push("cookie", "a=1").unwrap();
        fields.push("accept", "*/*").unwrap();
        fields.push("cookie", "b=2; c=3").unwrap();
        assert_eq!(
            fields.cookie(),
            Some(vec![
                b'a', b'=', b'1', b';', b' ', b'b', b'=', b'2', b';', b' ', b'c', b'=', b'3'
            ])
        );
    }
}
