#![allow(clippy::unwrap_used)]

use alloc::vec::Vec;

use super::*;

type Lines<'a> = &'a [(&'a str, &'a str)];

fn section(kind: Kind, lines: Lines<'_>) -> Section {
    let mut section = Section::new(kind);
    for (name, value) in lines {
        section.push(name.as_bytes(), value.as_bytes(), false);
    }
    section
}

fn request(lines: Lines<'_>) -> Result<Request, InvalidMessage> {
    section(Kind::Request, lines).into_request()
}

fn response(lines: Lines<'_>) -> Result<Response, InvalidMessage> {
    section(Kind::Response, lines).into_response()
}

/// The lines of a valid request with some of them replaced or added.
fn changed<'a>(changes: Lines<'a>) -> Vec<(&'a str, &'a str)> {
    let mut lines = Vec::from([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ]);
    for change in changes {
        match lines.iter_mut().find(|line| line.0 == change.0) {
            Some(line) => *line = *change,
            None => lines.push(*change),
        }
    }
    lines
}

fn without(name: &str) -> Vec<(&'static str, &'static str)> {
    let mut lines = changed(&[]);
    lines.retain(|line| line.0 != name);
    lines
}

#[test]
fn a_request_has_its_pseudo_header_fields() {
    let mut expected = Request::new("GET", "https", "example.com", "/a?b=c");
    expected.fields.push("accept", "*/*").unwrap();
    let lines = changed(&[(":path", "/a?b=c"), ("accept", "*/*")]);
    assert_eq!(request(&lines), Ok(expected.clone()));
    let pseudo: Vec<_> = expected.pseudo().collect();
    assert_eq!(pseudo, &lines[..4]);
}

#[test]
fn requests_that_are_valid() {
    for changes in [
        &[(":path", "//double")][..],
        &[(":method", "OPTIONS"), (":path", "*")],
        &[("host", "Example.com")],
        &[("te", "trailers")],
        &[("content-length", "0")],
        &[(":scheme", "ftp"), (":path", "")],
        &[(":path", "/?q=\"{}|\"")],
    ] {
        assert!(request(&changed(changes)).is_ok(), "{changes:?}");
    }
    let mut lines = without(":authority");
    lines.push(("host", "example.com"));
    assert!(request(&lines).is_ok());
    lines[1] = (":scheme", "urn");
    lines.pop();
    assert!(request(&lines).is_ok());
}

#[test]
fn malformed_requests_are_refused() {
    for changes in [
        &[(":method", "")][..],
        &[(":method", "GE T")],
        &[(":scheme", "")],
        &[(":scheme", "1http")],
        &[(":authority", "")],
        &[(":authority", "user@example.com")],
        &[(":authority", "example.com/x")],
        &[(":authority", "example .com")],
        &[(":path", "")],
        &[(":path", "*")],
        &[(":path", "a")],
        &[(":path", "/a b")],
        &[(":path", "/a\r\nx: y")],
        &[(":path", "/a#b")],
        &[(":path", "/é")],
        &[(":status", "200")],
        &[(":protocol", "websocket")],
        &[("host", "other.example")],
        &[("Accept", "*/*")],
        &[("accept", "a\nb")],
        &[("transfer-encoding", "chunked")],
        &[("te", "gzip")],
        &[("content-length", "-1")],
        &[("content-length", "")],
        &[("content-length", "99999999999999999999")],
    ] {
        assert!(request(&changed(changes)).is_err(), "{changes:?}");
    }
    for name in [":method", ":scheme", ":authority", ":path"] {
        assert!(request(&without(name)).is_err(), "{name}");
    }
    for (index, line) in [
        // Repeated, or behind a field.
        (4, (":path", "/")),
        (5, (":path", "/")),
        (5, ("content-length", "2")),
    ] {
        let mut lines = changed(&[("content-length", "1")]);
        lines.insert(index, line);
        assert!(request(&lines).is_err(), "{lines:?}");
    }
    let mut lines = without(":authority");
    lines.extend([("host", "a"), ("host", "a")]);
    assert!(request(&lines).is_err());
    let mut lines = without(":authority");
    lines.push(("host", "user@example.com"));
    assert!(request(&lines).is_err());
}

#[test]
fn connect_has_an_authority_only() {
    let lines = [(":method", "CONNECT"), (":authority", "example.com:443")];
    let connect = request(&lines).unwrap();
    assert_eq!(connect, Request::connect("example.com:443"));
    assert!(connect.is_connect());
    assert!(request(&lines[..1]).is_err());
    for extra in [(":scheme", "https"), (":path", "/")] {
        assert!(request(&[lines[0], lines[1], extra]).is_err());
    }
    assert!(request(&[lines[0], lines[1], ("host", "example.com:443")]).is_ok());
    assert!(request(&[lines[0], lines[1], ("host", "other.example:443")]).is_err());
    assert!(request(&[lines[0], (":authority", "[::1]:443")]).is_ok());
    for authority in [
        "example.com",
        "example.com:",
        "example.com:0",
        "example.com:+1",
        "example.com:65536",
        ":443",
        "[::1]",
        "user@example.com:443",
    ] {
        assert!(request(&[lines[0], (":authority", authority)]).is_err());
    }
}

#[test]
fn responses_have_a_status_code() {
    let ok = response(&[(":status", "204"), ("server", "x")]).unwrap();
    assert_eq!(ok.status, 204);
    assert!(!ok.is_interim());
    assert!(response(&[(":status", "103")]).unwrap().is_interim());
    for lines in [
        &[][..],
        &[("server", "x")],
        &[(":status", "20")],
        &[(":status", "+20")],
        &[(":status", "099")],
        &[(":status", "1000")],
        &[(":status", "101")],
        &[(":status", "200"), (":status", "200")],
        &[(":status", "200"), (":path", "/")],
        &[(":status", "200"), ("te", "trailers")],
        &[("server", "x"), (":status", "200")],
    ] {
        assert!(response(lines).is_err(), "{lines:?}");
    }
}

#[test]
fn trailers_have_no_pseudo_header_fields() {
    let trailers = |lines| section(Kind::Trailers, lines).into_trailers();
    assert_eq!(trailers(&[("checksum", "1")]).unwrap().len(), 1);
    assert!(trailers(&[]).unwrap().is_empty());
    assert!(trailers(&[(":status", "200")]).is_err());
    assert!(trailers(&[("te", "trailers")]).is_err());
}

#[test]
fn content_lengths_must_agree() {
    let mut fields = Fields::new();
    assert_eq!(content_length(&fields), Ok(None));
    fields.push("content-length", "42").unwrap();
    fields.push("content-length", "042").unwrap();
    assert_eq!(content_length(&fields), Ok(Some(42)));
    fields.push("content-length", "43").unwrap();
    assert!(content_length(&fields).is_err());
}
