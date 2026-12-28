//! The command line.

use std::time::Duration;

use crate::Failure;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    Server,
}

/// What a verifier does about the status of the peer's certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Revocation {
    /// Nothing.
    Off,
    /// Refuses a certificate whose status it cannot learn.
    Strict,
    /// Accepts it.
    BestEffort,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) role: Role,
    /// Server: the address to listen on.
    pub(crate) listen: String,
    /// Client: the server's host and port.
    pub(crate) connect: String,
    /// Client: the name the server's certificate must have.
    pub(crate) name: String,
    /// PEM files: this side's certificate chain and key.
    pub(crate) cert: Option<String>,
    pub(crate) key: Option<String>,
    /// PEM file: the roots the peer's certificate must lead to. A server
    /// with it asks for a client certificate.
    pub(crate) ca: Option<String>,
    /// How many connections to make, one after the other, or to accept.
    pub(crate) connections: usize,
    pub(crate) message: String,
    pub(crate) revocation: Revocation,
    /// Check the intermediate certificates too.
    pub(crate) full_chain: bool,
    /// Name certificates by SHA-1 hashes in requests, as RFC 5019 did.
    pub(crate) sha1_cert_id: bool,
    /// The only OCSP responders this side may ask. Without any, the verifier
    /// makes no queries.
    pub(crate) responders: Vec<String>,
    /// Always use POST. By default, short requests use GET.
    pub(crate) post: bool,
    /// How long a lookup may take.
    pub(crate) deadline: Duration,
    /// Server: get the status of its own certificate (whose root is in this
    /// PEM file) and staple it.
    pub(crate) staple: Option<String>,
}

impl Options {
    pub(crate) fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, Failure> {
        let mut args = args.into_iter();
        let role = match args.next().as_deref() {
            Some("client") => Role::Client,
            Some("server") => Role::Server,
            _ => return Err("the first argument is `client` or `server`".into()),
        };
        let mut options = Self {
            role,
            listen: "0.0.0.0:4433".into(),
            connect: String::new(),
            name: String::new(),
            cert: None,
            key: None,
            ca: None,
            connections: 1,
            message: "bluequic end-to-end check".into(),
            revocation: Revocation::Off,
            full_chain: false,
            sha1_cert_id: false,
            responders: Vec::new(),
            post: false,
            deadline: Duration::from_secs(5),
            staple: None,
        };
        while let Some(option) = args.next() {
            let mut value = || {
                args.next()
                    .ok_or_else(|| Failure::from(format!("{option} needs a value")))
            };
            match option.as_str() {
                "--listen" => options.listen = value()?,
                "--connect" => options.connect = value()?,
                "--name" => options.name = value()?,
                "--cert" => options.cert = Some(value()?),
                "--key" => options.key = Some(value()?),
                "--ca" => options.ca = Some(value()?),
                "--connections" => options.connections = value()?.parse()?,
                "--message" => options.message = value()?,
                "--revocation" => {
                    options.revocation = match value()?.as_str() {
                        "off" => Revocation::Off,
                        "strict" => Revocation::Strict,
                        "best-effort" => Revocation::BestEffort,
                        other => return Err(format!("unknown revocation policy {other}").into()),
                    }
                }
                "--full-chain" => options.full_chain = true,
                "--sha1-cert-id" => options.sha1_cert_id = true,
                "--responder" => options.responders.push(value()?),
                "--post" => options.post = true,
                "--deadline" => options.deadline = Duration::from_secs(value()?.parse()?),
                "--staple" => options.staple = Some(value()?),
                _ => return Err(format!("unknown option {option}").into()),
            }
        }
        options.check()?;
        Ok(options)
    }

    fn check(&self) -> Result<(), Failure> {
        let missing = match self.role {
            Role::Client if self.connect.is_empty() => "--connect",
            Role::Client if self.name.is_empty() => "--name",
            Role::Client if self.ca.is_none() => "--ca",
            Role::Server if self.cert.is_none() => "--cert",
            _ if self.cert.is_some() != self.key.is_some() => "--cert or --key",
            // Without roots there is no verifier to apply the policy.
            _ if self.revocation != Revocation::Off && self.ca.is_none() => "--ca",
            _ => return Ok(()),
        };
        Err(format!("{missing} is missing").into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Options, String> {
        Options::parse(line.split_whitespace().map(String::from)).map_err(|err| err.to_string())
    }

    #[test]
    fn options_of_both_roles() {
        let client = parse(
            "client --connect server:1 --name server --ca root.pem --revocation strict \
             --responder http://a/ --responder http://b/ --deadline 9 --full-chain",
        )
        .unwrap();
        assert_eq!(client.role, Role::Client);
        assert_eq!(client.revocation, Revocation::Strict);
        assert_eq!(client.responders, ["http://a/", "http://b/"]);
        assert_eq!(client.deadline, Duration::from_secs(9));
        assert!(client.full_chain && !client.post);
        let server = parse("server --cert c.pem --key k.pem --staple root.pem").unwrap();
        assert_eq!(server.staple.as_deref(), Some("root.pem"));
        assert_eq!(server.revocation, Revocation::Off);
    }

    #[test]
    fn mistakes_are_named() {
        for (line, expected) in [
            ("", "first argument"),
            ("client --name a --ca b", "--connect"),
            ("server --cert a", "--key"),
            ("server --cert a --key b --revocation strict", "--ca"),
            ("server --cert a --key b --revocation maybe", "maybe"),
            ("server --cert", "needs a value"),
            ("server --responder-url a", "unknown option"),
        ] {
            let error = parse(line).unwrap_err();
            assert!(error.contains(expected), "{line}: {error}");
        }
    }
}
