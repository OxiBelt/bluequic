//! The HTTP requests to OCSP responders, which an application makes itself.
//!
//! This is enough HTTP for a responder on a test network: HTTP/1.0, so that
//! an answer has no chunks and ends with the connection, no TLS and no
//! redirects. An application would use its HTTP client.

use std::io;
use std::sync::Arc;

use bluequic::tls::browntls::revocation::{OcspHttpRequest, RevocationQuery};
use bluequic::tokio::tls::revocation::{FetchFuture, FetchLimits, FetchRevocation};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::output::Event;

/// The longest response header accepted.
const MAX_HEADER_LEN: usize = 8 * 1024;

/// Asks the responder that a certificate names, if it is one of those the
/// command line allows.
#[derive(Clone)]
pub(crate) struct Responders {
    allowed: Arc<[String]>,
    post: bool,
}

impl Responders {
    pub(crate) fn new(allowed: &[String], post: bool) -> Self {
        Self {
            allowed: allowed.into(),
            post,
        }
    }

    async fn ask(self, query: RevocationQuery, limits: FetchLimits) -> io::Result<Vec<u8>> {
        let named = query.responder_urls().iter();
        let url = named.clone().find(|url| self.allowed.contains(url));
        let Some(url) = url else {
            let named = named.map(String::as_str).collect::<Vec<_>>().join(" ");
            Event::new("ocsp-denied").text("named", named).print();
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        let max_len = limits.max_response_len;
        let (method, answer) = match query.http_request(url).map_err(io::Error::other)? {
            OcspHttpRequest::Get { url } if !self.post => {
                ("GET", exchange("GET", &url, &[], max_len).await?)
            }
            _ => {
                let body = query.request_der();
                ("POST", exchange("POST", url, body, max_len).await?)
            }
        };
        Event::new("ocsp")
            .text("method", method)
            .text("url", url)
            .number("status", answer.status)
            .number("length", answer.body.len() as u64)
            .print();
        answer.ocsp()
    }
}

impl FetchRevocation for Responders {
    fn fetch(&self, query: RevocationQuery, limits: FetchLimits) -> FetchFuture {
        let responders = self.clone();
        Box::pin(async move {
            let result = responders.ask(query, limits).await;
            if let Err(error) = &result {
                Event::new("ocsp-failed").text("message", error).print();
            }
            result
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Answer {
    /// The OCSP response in the answer.
    fn ocsp(self) -> io::Result<Vec<u8>> {
        if self.status != 200 {
            return Err(invalid("the responder refused the request"));
        }
        if self.content_type != "application/ocsp-response" {
            return Err(invalid("the answer is no OCSP response"));
        }
        Ok(self.body)
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let end = bytes.windows(4).position(|four| four == b"\r\n\r\n");
        let (header, body) = bytes.split_at(end.ok_or_else(|| invalid("no end of the header"))?);
        let mut body = &body[4..];
        let header = std::str::from_utf8(header).map_err(|_| invalid("a header with bytes"))?;
        let mut lines = header.split("\r\n");
        let status = lines.next().and_then(|line| {
            let mut words = line.strip_prefix("HTTP/1.")?.split(' ');
            words.nth(1)?.parse().ok()
        });
        let mut content_type = String::new();
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = value.to_ascii_lowercase();
            } else if name.eq_ignore_ascii_case("content-length") {
                let len = value.parse().map_err(|_| invalid("a bad length"))?;
                body = body.get(..len).ok_or_else(|| invalid("a short answer"))?;
            }
        }
        Ok(Self {
            status: status.ok_or_else(|| invalid("no HTTP/1 status"))?,
            content_type,
            body: body.to_vec(),
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// The host with its port, and the path of an `http` URL.
fn split(url: &str) -> io::Result<(&str, &str)> {
    let rest = url.strip_prefix("http://");
    let rest = rest.ok_or_else(|| invalid("the URL is not http"))?;
    Ok(rest.split_at(rest.find('/').unwrap_or(rest.len())))
}

async fn exchange(method: &str, url: &str, body: &[u8], max_len: usize) -> io::Result<Answer> {
    let (authority, path) = split(url)?;
    let path = if path.is_empty() { "/" } else { path };
    let mut head = format!(
        "{method} {path} HTTP/1.0\r\nHost: {authority}\r\nAccept: application/ocsp-response\r\n"
    );
    if method == "POST" {
        head += "Content-Type: application/ocsp-request\r\n";
        head += &format!("Content-Length: {}\r\n", body.len());
    }
    head += "\r\n";
    let mut stream = if authority.contains(':') {
        TcpStream::connect(authority).await?
    } else {
        TcpStream::connect((authority, 80)).await?
    };
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    let max_len = MAX_HEADER_LEN + max_len;
    let mut answer = Vec::new();
    // One byte more shows that the answer is too long.
    let mut limited = stream.take(max_len as u64 + 1);
    limited.read_to_end(&mut answer).await?;
    if answer.len() > max_len {
        return Err(invalid("the answer is too long"));
    }
    Answer::parse(&answer)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(split("http://a:80/b/c").unwrap(), ("a:80", "/b/c"));
        assert_eq!(split("http://a").unwrap(), ("a", ""));
        assert!(split("https://a/").is_err());
    }

    #[test]
    fn answers() {
        let text = b"HTTP/1.0 200 OK\r\nContent-type: application/ocsp-response\r\n\
            Content-Length: 3\r\n\r\nabcd";
        let answer = Answer::parse(text).unwrap();
        assert_eq!(answer.ocsp().unwrap(), b"abc");
        for (text, usable) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", false),
            ("HTTP/1.1 200 OK\r\nContent-Length: 3", false),
            ("SMTP 200\r\n\r\n", false),
            ("HTTP/1.1 301 Moved\r\nLocation: /\r\n\r\n", true),
        ] {
            assert_eq!(Answer::parse(text.as_bytes()).is_ok(), usable, "{text}");
        }
    }

    #[test]
    fn only_a_successful_ocsp_answer_counts() {
        let answer = |status, content_type: &str| Answer {
            status,
            content_type: content_type.into(),
            body: vec![1],
        };
        assert!(answer(200, "application/ocsp-response").ocsp().is_ok());
        assert!(answer(200, "text/html").ocsp().is_err());
        assert!(answer(404, "application/ocsp-response").ocsp().is_err());
    }
}
