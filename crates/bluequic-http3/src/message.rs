//! Requests and responses without their content (RFC 9114 §4.1 to §4.4).

use alloc::string::String;
use core::fmt;

use crate::fields::{Fields, InvalidField, is_token_byte};

/// A message that breaks a rule of HTTP ("malformed", RFC 9114 §4.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMessage(&'static str);

impl InvalidMessage {
    pub(crate) const fn new(reason: &'static str) -> Self {
        Self(reason)
    }
}

impl fmt::Display for InvalidMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for InvalidMessage {}

impl From<InvalidField> for InvalidMessage {
    fn from(error: InvalidField) -> Self {
        Self(error.reason())
    }
}

/// The header section of a request.
///
/// The first four members are its "pseudo-header fields", what the request
/// line is in HTTP/1.1. All must be present but `authority`, which can be
/// missing if there is a `host` field, or if the scheme has no authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The method, such as `GET`.
    pub method: String,
    /// The scheme of the target URI; not with `CONNECT`.
    pub scheme: Option<String>,
    /// The host and port of the target URI.
    pub authority: Option<String>,
    /// The path and query of the target URI, or `*` for `OPTIONS`; not with
    /// `CONNECT`.
    pub path: Option<String>,
    /// The other header fields.
    pub fields: Fields,
}

impl Request {
    /// A request for a URI in its parts.
    pub fn new(
        method: impl Into<String>,
        scheme: impl Into<String>,
        authority: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            method: method.into(),
            scheme: Some(scheme.into()),
            authority: Some(authority.into()),
            path: Some(path.into()),
            fields: Fields::new(),
        }
    }

    /// A request for a tunnel to a host and port (RFC 9114 §4.4).
    pub fn connect(authority: impl Into<String>) -> Self {
        Self {
            method: String::from("CONNECT"),
            scheme: None,
            authority: Some(authority.into()),
            path: None,
            fields: Fields::new(),
        }
    }

    /// Whether the request asks for a tunnel.
    pub fn is_connect(&self) -> bool {
        self.method == "CONNECT"
    }

    /// The pseudo-header fields to send.
    pub(crate) fn pseudo(&self) -> impl Iterator<Item = (&'static str, &str)> {
        [
            (":method", Some(self.method.as_str())),
            (":scheme", self.scheme.as_deref()),
            (":authority", self.authority.as_deref()),
            (":path", self.path.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
    }

    /// Checks the rules of RFC 9114 §4.3.1 and §4.4.
    pub(crate) fn check(&self) -> Result<(), InvalidMessage> {
        let error = |reason| Err(InvalidMessage(reason));
        if self.method.is_empty() || !self.method.bytes().all(is_token_byte) {
            return error("invalid method");
        }
        content_length(&self.fields)?;
        if let Some(authority) = &self.authority
            && !is_authority(authority.as_bytes())
        {
            return error("invalid authority");
        }
        self.check_host()?;
        if self.is_connect() {
            return match (&self.scheme, &self.path, &self.authority) {
                (None, None, Some(authority)) if has_port(authority) => Ok(()),
                _ => error("CONNECT needs a host with a port and nothing else"),
            };
        }
        let (Some(scheme), Some(path)) = (&self.scheme, &self.path) else {
            return error("request without scheme or path");
        };
        if !is_scheme(scheme.as_bytes()) {
            return error("invalid scheme");
        }
        if !path.bytes().all(is_path_byte) {
            return error("invalid path");
        }
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            // If both are there, they are the same.
            let authority = self.authority.as_ref().map(String::as_bytes);
            match authority.or(self.fields.get("host")) {
                None => return error("request without authority"),
                Some(authority) if authority.contains(&b'@') => {
                    return error("user information in the authority");
                }
                Some(_) => {}
            }
            let is_asterisk = path == "*" && self.method == "OPTIONS";
            if !path.starts_with('/') && !is_asterisk {
                return error("path does not start with a slash");
            }
        }
        Ok(())
    }

    /// A `host` field must say the same as the authority.
    fn check_host(&self) -> Result<(), InvalidMessage> {
        let mut hosts = self.fields.get_all("host");
        let Some(host) = hosts.next() else {
            return Ok(());
        };
        if hosts.next().is_some() || !is_authority(host) {
            return Err(InvalidMessage("invalid host field"));
        }
        match &self.authority {
            Some(authority) if !authority.as_bytes().eq_ignore_ascii_case(host) => {
                Err(InvalidMessage("host field differs from the authority"))
            }
            _ => Ok(()),
        }
    }
}

/// The header section of a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code, from 100 to 999.
    pub status: u16,
    /// The header fields.
    pub fields: Fields,
}

impl Response {
    /// A response with this status code and no fields.
    pub const fn new(status: u16) -> Self {
        Self {
            status,
            fields: Fields::new(),
        }
    }

    /// Whether another response to the same request follows (RFC 9110
    /// §15.2). An interim response has no content.
    pub const fn is_interim(&self) -> bool {
        self.status < 200
    }

    pub(crate) fn check(&self) -> Result<(), InvalidMessage> {
        if !(100..1000).contains(&self.status) {
            return Err(InvalidMessage("invalid status code"));
        }
        // RFC 9114 §4.5.
        if self.status == 101 {
            return Err(InvalidMessage("HTTP/3 has no protocol switch"));
        }
        check_no_te(&self.fields)?;
        content_length(&self.fields).map(|_| ())
    }
}

/// Checks a trailer section.
pub(crate) fn check_trailers(fields: &Fields) -> Result<(), InvalidMessage> {
    check_no_te(fields)
}

/// `te` is for request headers only (RFC 9114 §4.2).
fn check_no_te(fields: &Fields) -> Result<(), InvalidMessage> {
    match fields.get("te") {
        Some(_) => Err(InvalidField::ConnectionSpecific.into()),
        None => Ok(()),
    }
}

/// The length that the `content-length` fields declare. Several must agree
/// (RFC 9110 §8.6).
pub(crate) fn content_length(fields: &Fields) -> Result<Option<u64>, InvalidMessage> {
    let error = InvalidMessage("invalid content length");
    let mut length = None;
    for value in fields.get_all("content-length") {
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Err(error);
        }
        let value = value.iter().try_fold(0u64, |length, digit| {
            length.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
        });
        let value = value.ok_or(error)?;
        if length.is_some_and(|length| length != value) {
            return Err(error);
        }
        length = Some(value);
    }
    Ok(length)
}

/// Whether a byte can be in an authority: visible ASCII but what ends the
/// authority in a URI. This does not check the whole grammar of RFC 3986.
fn is_authority(value: &[u8]) -> bool {
    let is_valid =
        |byte: &u8| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'?' | b'#' | b'\\');
    !value.is_empty() && value.iter().all(is_valid)
}

/// Whether an authority is a host and a port and nothing else, as CONNECT
/// needs it (RFC 9110 §9.3.6).
fn has_port(authority: &str) -> bool {
    let port = |port: &str| {
        let is_number = port.bytes().all(|byte| byte.is_ascii_digit());
        is_number && port.parse::<u16>().is_ok_and(|port| port > 0)
    };
    !authority.contains('@')
        && authority
            .rsplit_once(':')
            .is_some_and(|(host, number)| !host.is_empty() && port(number))
}

/// RFC 3986 §3.1.
fn is_scheme(value: &[u8]) -> bool {
    value.first().is_some_and(u8::is_ascii_alphabetic)
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// Whether a byte can be in a path and query. Some that a URI must encode are
/// permitted, because clients send them; a fragment is not.
const fn is_path_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() && byte != b'#'
}

/// Which section a [`Section`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Request,
    Response,
    Trailers,
}

const PSEUDO: [&[u8]; 5] = [b":method", b":scheme", b":authority", b":path", b":status"];

/// A section that is being received, one line after another.
///
/// It remembers the first error, because the decoder has to go through all
/// lines in any case.
#[derive(Debug)]
pub(crate) struct Section {
    kind: Kind,
    /// By the index in [`PSEUDO`].
    pseudo: [Option<String>; PSEUDO.len()],
    fields: Fields,
    error: Option<InvalidMessage>,
}

impl Section {
    pub(crate) fn new(kind: Kind) -> Self {
        Self {
            kind,
            pseudo: [const { None }; PSEUDO.len()],
            fields: Fields::new(),
            error: None,
        }
    }

    pub(crate) fn push(&mut self, name: &[u8], value: &[u8], sensitive: bool) {
        if self.error.is_none() {
            let added = if name.first() == Some(&b':') {
                self.push_pseudo(name, value)
            } else {
                let added = self.fields.push_received(name, value, sensitive);
                added.map_err(InvalidMessage::from)
            };
            self.error = added.err();
        }
    }

    fn push_pseudo(&mut self, name: &[u8], value: &[u8]) -> Result<(), InvalidMessage> {
        if !self.fields.is_empty() {
            return Err(InvalidMessage("pseudo-header field after another field"));
        }
        let permitted = match self.kind {
            Kind::Request => 0..4,
            Kind::Response => 4..5,
            Kind::Trailers => 0..0,
        };
        let index = PSEUDO.iter().position(|known| *known == name);
        let Some(index) = index.filter(|index| permitted.contains(index)) else {
            return Err(InvalidMessage("pseudo-header field not permitted here"));
        };
        let value = str::from_utf8(value).map_err(|_| InvalidMessage("invalid pseudo-header"))?;
        if self.pseudo[index].replace(value.into()).is_some() {
            return Err(InvalidMessage("repeated pseudo-header field"));
        }
        Ok(())
    }

    pub(crate) fn into_request(self) -> Result<Request, InvalidMessage> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let [method, scheme, authority, path, _] = self.pseudo;
        let request = Request {
            method: method.ok_or(InvalidMessage("request without method"))?,
            scheme,
            authority,
            path,
            fields: self.fields,
        };
        request.check()?;
        Ok(request)
    }

    pub(crate) fn into_response(self) -> Result<Response, InvalidMessage> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let [.., status] = self.pseudo;
        let status = status.ok_or(InvalidMessage("response without status code"))?;
        if status.len() != 3 || !status.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(InvalidMessage("invalid status code"));
        }
        let response = Response {
            status: status.parse().unwrap_or_default(),
            fields: self.fields,
        };
        response.check()?;
        Ok(response)
    }

    pub(crate) fn into_trailers(self) -> Result<Fields, InvalidMessage> {
        if let Some(error) = self.error {
            return Err(error);
        }
        check_trailers(&self.fields)?;
        Ok(self.fields)
    }
}

#[cfg(test)]
mod tests;
