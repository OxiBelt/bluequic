//! Reading a Dictionary of structured fields (RFC 9651 §4.2.2).
//!
//! Only the values that priorities use are kept. The syntax of all others is
//! checked, because an error anywhere makes the whole field void.

use alloc::vec::Vec;

/// The value of a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Integer(i64),
    Boolean(bool),
    /// Of another type.
    Other,
}

/// The input is not a Dictionary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NotADictionary;

type Result<T> = core::result::Result<T, NotADictionary>;

/// Reads a Dictionary, and passes its members on in order. Of several with the
/// same key, the last one counts.
pub(crate) fn read_dictionary(input: &[u8], sink: &mut dyn FnMut(&[u8], Value)) -> Result<()> {
    let mut parser = Parser { rest: input };
    parser.skip(b" ");
    while !parser.rest.is_empty() {
        let key = parser.key()?;
        let value = if parser.take(b'=') {
            if parser.take(b'(') {
                parser.inner_list()?;
                Value::Other
            } else {
                parser.bare_item()?
            }
        } else {
            Value::Boolean(true)
        };
        parser.parameters()?;
        sink(key, value);
        parser.skip(b" \t");
        if parser.rest.is_empty() {
            break;
        }
        parser.expect(b',')?;
        parser.skip(b" \t");
        if parser.rest.is_empty() {
            return Err(NotADictionary);
        }
    }
    Ok(())
}

struct Parser<'a> {
    rest: &'a [u8],
}

impl<'a> Parser<'a> {
    fn skip(&mut self, bytes: &[u8]) {
        self.take_while(|byte| bytes.contains(&byte));
    }

    fn take_while(&mut self, is_part: impl Fn(u8) -> bool) -> &'a [u8] {
        let end = self.rest.iter().position(|byte| !is_part(*byte));
        let (taken, rest) = self.rest.split_at(end.unwrap_or(self.rest.len()));
        self.rest = rest;
        taken
    }

    fn next(&mut self) -> Result<u8> {
        let (first, rest) = self.rest.split_first().ok_or(NotADictionary)?;
        self.rest = rest;
        Ok(*first)
    }

    /// Takes a byte if it is this one.
    fn take(&mut self, byte: u8) -> bool {
        let is_next = self.rest.first() == Some(&byte);
        if is_next {
            self.rest = &self.rest[1..];
        }
        is_next
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        check(self.take(byte))
    }

    fn key(&mut self) -> Result<&'a [u8]> {
        let first = self.rest.first();
        check(first.is_some_and(|byte| byte.is_ascii_lowercase() || *byte == b'*'))?;
        Ok(self.take_while(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'_' | b'-' | b'.' | b'*')
        }))
    }

    fn parameters(&mut self) -> Result<()> {
        while self.take(b';') {
            self.skip(b" ");
            self.key()?;
            if self.take(b'=') {
                self.bare_item()?;
            }
        }
        Ok(())
    }

    /// The rest of an Inner List with its parameters.
    fn inner_list(&mut self) -> Result<()> {
        loop {
            self.skip(b" ");
            if self.take(b')') {
                return self.parameters();
            }
            self.bare_item()?;
            self.parameters()?;
            check(matches!(self.rest.first(), Some(b' ' | b')')))?;
        }
    }

    fn bare_item(&mut self) -> Result<Value> {
        match self.rest.first() {
            Some(b'-' | b'0'..=b'9') => return self.number(),
            Some(b'"') => self.string()?,
            Some(b'*' | b'a'..=b'z' | b'A'..=b'Z') => {
                self.take_while(|byte| {
                    crate::fields::is_token_byte(byte) || matches!(byte, b':' | b'/')
                });
            }
            Some(b':') => self.byte_sequence()?,
            Some(b'?') => {
                self.next()?;
                return match self.next()? {
                    b'0' => Ok(Value::Boolean(false)),
                    b'1' => Ok(Value::Boolean(true)),
                    _ => Err(NotADictionary),
                };
            }
            Some(b'@') => {
                self.next()?;
                check(matches!(self.number()?, Value::Integer(_)))?;
            }
            Some(b'%') => self.display_string()?,
            _ => return Err(NotADictionary),
        }
        Ok(Value::Other)
    }

    /// An Integer of up to 15 digits, or a Decimal of up to 12 and 3.
    fn number(&mut self) -> Result<Value> {
        let is_negative = self.take(b'-');
        let digits = self.take_while(|byte| byte.is_ascii_digit());
        check(!digits.is_empty())?;
        if self.take(b'.') {
            let fraction = self.take_while(|byte| byte.is_ascii_digit());
            check(digits.len() <= 12 && (1..=3).contains(&fraction.len()))?;
            return Ok(Value::Other);
        }
        check(digits.len() <= 15)?;
        let add = |value, digit: &u8| 10 * value + i64::from(digit - b'0');
        let value = digits.iter().fold(0, add);
        Ok(Value::Integer(if is_negative { -value } else { value }))
    }

    fn string(&mut self) -> Result<()> {
        self.expect(b'"')?;
        loop {
            match self.next()? {
                b'"' => return Ok(()),
                b'\\' => check(matches!(self.next()?, b'"' | b'\\'))?,
                b' '..=b'~' => {}
                _ => return Err(NotADictionary),
            }
        }
    }

    fn byte_sequence(&mut self) -> Result<()> {
        self.expect(b':')?;
        let content =
            self.take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
        let padding = self.take_while(|byte| byte == b'=');
        self.expect(b':')?;
        // Missing padding is no error.
        let is_complete = (content.len() + padding.len()).is_multiple_of(4) && padding.len() < 3;
        check(content.len() % 4 != 1 && (padding.is_empty() || is_complete))
    }

    fn display_string(&mut self) -> Result<()> {
        self.expect(b'%')?;
        self.expect(b'"')?;
        let mut bytes = Vec::new();
        loop {
            match self.next()? {
                b'"' => return check(str::from_utf8(&bytes).is_ok()),
                b'%' => {
                    let mut digit = || match self.next()? {
                        digit @ b'0'..=b'9' => Ok(digit - b'0'),
                        digit @ b'a'..=b'f' => Ok(digit - b'a' + 10),
                        _ => Err(NotADictionary),
                    };
                    bytes.push(digit()? << 4 | digit()?);
                }
                byte @ b' '..=b'~' => bytes.push(byte),
                _ => return Err(NotADictionary),
            }
        }
    }
}

fn check(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(NotADictionary)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;

    fn read(input: &str) -> Result<Vec<(String, Value)>> {
        let mut members = Vec::new();
        read_dictionary(input.as_bytes(), &mut |key, value| {
            members.push((String::from_utf8_lossy(key).into_owned(), value));
        })?;
        Ok(members)
    }

    #[test]
    fn reads_every_type() {
        let cases = [
            ("a=1", Value::Integer(1)),
            ("a=-999999999999999", Value::Integer(-999_999_999_999_999)),
            ("a", Value::Boolean(true)),
            ("a=?0", Value::Boolean(false)),
            ("a=1.125", Value::Other),
            (r#"a="x \" \\ y""#, Value::Other),
            ("a=*tok:en/!", Value::Other),
            ("a=:aGVsbG8=:", Value::Other),
            ("a=:aGVsbG8:", Value::Other),
            ("a=::", Value::Other),
            ("a=@1659578233", Value::Other),
            (r#"a=%"f%c3%bc r""#, Value::Other),
            ("a=()", Value::Other),
            (r#"a=( 1  "b";c;d=2 ?1 );e=:YQ:"#, Value::Other),
            ("a;b;c=1; d=x", Value::Boolean(true)),
            ("  a=1  ", Value::Integer(1)),
        ];
        for (input, value) in cases {
            assert_eq!(read(input), Ok(vec![("a".into(), value)]), "{input}");
        }
        assert_eq!(read(""), Ok(vec![]));
        assert_eq!(read("   "), Ok(vec![]));
        let members = read("*a=1 \t,\t b_-.*2,a=2").map(|members| members.len());
        assert_eq!(members, Ok(3));
    }

    #[test]
    fn refuses_what_is_no_dictionary() {
        let cases = [
            "a=1,",
            "a=1, ",
            ",a",
            "a b",
            "a=1;",
            "a=",
            "a= 1",
            "a =1",
            "A=1",
            "1=1",
            "\ta",
            "é",
            "a=1000000000000000",
            "a=-",
            "a=1.",
            "a=1.1234",
            "a=1234567890123.1",
            "a=--1",
            r#"a="x"#,
            r#"a="\x""#,
            "a=\"\t\"",
            "a=\"é\"",
            "a=:a",
            "a=:a:",
            "a=:YQ=:",
            "a=:Y=Q=:",
            "a=:====:",
            "a=:Y-:",
            "a=?",
            "a=?2",
            "a=@1.5",
            "a=@",
            "a=%x",
            r#"a=%"%C3%BC""#,
            r#"a=%"%ff""#,
            r#"a=%"%c"#,
            r#"a=%"x"#,
            "a=(",
            "a=(1",
            "a=(1,2)",
            "a=(1\"b\")",
            "a=((1))",
            "a=1;=2",
            "a=1;b=",
        ];
        for input in cases {
            assert_eq!(read(input), Err(NotADictionary), "{input}");
        }
    }
}
