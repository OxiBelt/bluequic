//! Extensible priorities (RFC 9218).

use alloc::vec::Vec;
use core::fmt;

use crate::fields::Fields;
use crate::structured::{NotADictionary, Value, read_dictionary};

/// The priority of a response (RFC 9218 §4).
///
/// A client sends the initial priority in the `priority` header field of a
/// request, whose value [`Display`](fmt::Display) makes, and changes it with
/// [`Connection::set_priority`](crate::Connection::set_priority).
///
/// ```
/// # use bluequic_http3::{Priority, Request};
/// let mut request = Request::new("GET", "https", "example.com", "/hero.jpg");
/// let priority = Priority::new(5, true);
/// request.fields.push("priority", priority.to_string())?;
/// assert_eq!(request.fields.get("priority"), Some(&b"u=5, i"[..]));
/// assert_eq!(Priority::from_fields(&request.fields), priority);
/// # Ok::<(), bluequic_http3::InvalidField>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Priority {
    urgency: u8,
    incremental: bool,
}

impl Priority {
    /// The lowest urgency, for work in the background that no user waits for.
    pub const BACKGROUND: u8 = 7;

    /// A priority. `urgency` goes from 0, the most urgent, to 7; higher values
    /// count as 7. `incremental` tells that the client can use a part of the
    /// response before the rest arrives, so that such responses should
    /// share the bandwidth.
    pub const fn new(urgency: u8, incremental: bool) -> Self {
        let urgency = if urgency > 7 { 7 } else { urgency };
        Self {
            urgency,
            incremental,
        }
    }

    /// The urgency, from 0 to 7. Lower values go first.
    pub const fn urgency(self) -> u8 {
        self.urgency
    }

    /// Whether the response is useful in parts.
    pub const fn is_incremental(self) -> bool {
        self.incremental
    }

    /// The priority that the `priority` field of a request asks for. What the
    /// field does not say, or says in a wrong way, has its default (RFC 9218
    /// §4, §5).
    pub fn from_fields(fields: &Fields) -> Self {
        Parameters::from_fields(fields).over(Self::default())
    }
}

/// Writes the value of a `priority` field. Defaults are left out, so it is
/// empty for the default priority, which needs no field.
impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let default = Self::default();
        let has_urgency = self.urgency != default.urgency;
        if has_urgency {
            write!(f, "u={}", self.urgency)?;
        }
        if self.incremental {
            f.write_str(if has_urgency { ", i" } else { "i" })?;
        }
        Ok(())
    }
}

impl Default for Priority {
    /// Urgency 3, not incremental.
    fn default() -> Self {
        Self::new(3, false)
    }
}

/// The parameters that a signal has. The others are its silence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Parameters {
    urgency: Option<u8>,
    incremental: Option<bool>,
}

impl Parameters {
    /// Reads the value of a `priority` field or a PRIORITY_UPDATE frame.
    pub(crate) fn read(value: &[u8]) -> Result<Self, NotADictionary> {
        let mut parameters = Self::default();
        read_dictionary(value, &mut |key, value| match (key, value) {
            (b"u", Value::Integer(urgency)) => {
                let urgency = u8::try_from(urgency).ok();
                parameters.urgency = urgency.filter(|urgency| *urgency <= 7);
            }
            (b"u", _) => parameters.urgency = None,
            (b"i", Value::Boolean(incremental)) => parameters.incremental = Some(incremental),
            (b"i", _) => parameters.incremental = None,
            _ => {}
        })?;
        Ok(parameters)
    }

    /// Reads the `priority` fields. Several count as one that has their values
    /// one after another.
    pub(crate) fn from_fields(fields: &Fields) -> Self {
        let lines: Vec<&[u8]> = fields.get_all("priority").collect();
        Self::read(&lines.join(&b", "[..])).unwrap_or_default()
    }

    /// The priority with these parameters, and those of `base` for the rest.
    pub(crate) fn over(self, base: Priority) -> Priority {
        Priority {
            urgency: self.urgency.unwrap_or(base.urgency),
            incremental: self.incremental.unwrap_or(base.incremental),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    fn from_lines(lines: &[&str]) -> Priority {
        let mut fields = Fields::new();
        for line in lines {
            fields.push("priority", *line).unwrap();
        }
        Priority::from_fields(&fields)
    }

    #[test]
    fn values_round_trip() {
        for urgency in 0..8 {
            for incremental in [false, true] {
                let priority = Priority::new(urgency, incremental);
                assert_eq!(from_lines(&[&priority.to_string()]), priority);
            }
        }
        assert_eq!(Priority::default().to_string(), "");
        assert_eq!(Priority::new(200, true).to_string(), "u=7, i");
    }

    #[test]
    fn what_is_wrong_or_unknown_has_no_effect() {
        let default = Priority::default();
        for value in [
            "u=8", "u=-1", "u=1.0", "u=a", "u", "i=1", "x=2, u=8", "u=0, i,",
        ] {
            assert_eq!(from_lines(&[value]), default, "{value}");
        }
        assert_eq!(from_lines(&["u=8, i, x=y;z"]), Priority::new(3, true));
        assert_eq!(from_lines(&["u=1, i=?0"]), Priority::new(1, false));
        // The last one counts, even if it is wrong.
        assert_eq!(from_lines(&["u=1, u=2"]), Priority::new(2, false));
        assert_eq!(from_lines(&["u=1, u=9"]), default);
    }

    #[test]
    fn several_fields_are_one() {
        assert_eq!(from_lines(&["u=1", "i"]), Priority::new(1, true));
        assert_eq!(from_lines(&["u=1", "i=("]), Priority::default());
        assert_eq!(from_lines(&[]), Priority::default());
    }
}
