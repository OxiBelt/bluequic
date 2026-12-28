//! The connections of both roles.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bluequic::crypto::RandomSource;
use bluequic::tls::browntls::crypto::native;
use bluequic::tls::{Random, ResetKey, TokenKey};
use bluequic::tokio::tls::revocation::staple::StapleRefresh;
use bluequic::tokio::tls::revocation::{RevocationAnswers, RevocationFetcher};
use bluequic::tokio::{Connection, ConnectionError, Endpoint, EndpointBuilder, RecvStream};
use bluequic::{ClientConfig, ConnectionError as Lost, EndpointConfig, ServerConfig, VarInt};
use tokio::time::timeout;

use crate::Failure;
use crate::ocsp::Responders;
use crate::options::Options;
use crate::output::Event;
use crate::tls;

/// The longest message accepted.
const MAX_MESSAGE_LEN: usize = 64 * 1024;

/// How long the last packets of closed connections may take.
const DRAIN: Duration = Duration::from_secs(5);

fn secret() -> Result<[u8; 32], Failure> {
    let mut secret = [0; 32];
    Random::new(&native::default_provider())
        .fill(&mut secret)
        .map_err(|err| err.to_string())?;
    Ok(secret)
}

/// An endpoint whose connections share a fetcher of certificate status.
fn endpoint(options: &Options) -> Result<EndpointBuilder, Failure> {
    let provider = native::default_provider();
    let reset_key = ResetKey::new(&provider, &secret()?)?;
    let config = EndpointConfig::new(Arc::new(Random::new(&provider)), Arc::new(reset_key));
    let fetcher = RevocationFetcher::builder(Responders::new(&options.responders, options.post))
        .deadline(options.deadline)
        .build();
    let fetcher = Arc::new(fetcher);
    let answers = move || RevocationAnswers::with_fetcher(fetcher.clone());
    Ok(Endpoint::builder(config).session_driver(answers))
}

/// Makes the connections one after the other. Whether all worked.
pub(crate) async fn client(options: Options) -> Result<bool, Failure> {
    let config = ClientConfig::new(Arc::new(tls::client(&options)?));
    let endpoint = endpoint(&options)?.bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
    let server = tokio::net::lookup_host(&options.connect)
        .await?
        .find(SocketAddr::is_ipv4)
        .ok_or("the server has no IPv4 address")?;
    let mut worked = true;
    for index in 0..options.connections {
        let start = Instant::now();
        let connecting = endpoint.connect(config.clone(), server, &options.name)?;
        let result = async {
            let connection = connecting.await?;
            let handshake = start.elapsed();
            let received = request(&connection, options.message.as_bytes()).await?;
            report("client", index, &connection, handshake, &received);
            connection.close(VarInt::from_u32(0), b"done");
            Ok(())
        };
        worked &= concluded("client", index, start, result.await);
    }
    let _ = timeout(DRAIN, endpoint.wait_idle()).await;
    Ok(worked)
}

/// Accepts the connections one after the other. Whether all worked.
pub(crate) async fn server(options: Options) -> Result<bool, Failure> {
    let tls = tls::server(&options)?;
    if let Some(resolver) = tls.staples {
        let responders = Responders::new(&options.responders, options.post);
        let mut refresh = StapleRefresh::new(resolver, responders).deadline(options.deadline);
        let refreshed = refresh.refresh_once().await?;
        Event::new("staple")
            .number("installed", refreshed.installed as u64)
            .number("revoked", refreshed.revoked as u64)
            .print();
    }
    let token_key = TokenKey::new(&native::default_provider(), &secret()?)?;
    let config = ServerConfig::new(Arc::new(tls.config), Arc::new(token_key));
    let endpoint = endpoint(&options)?
        .server(config)
        .bind(options.listen.parse()?)?;
    Event::new("listening")
        .text("address", endpoint.local_addr()?)
        .print();
    let mut worked = true;
    for index in 0..options.connections {
        let incoming = endpoint.accept().await.ok_or("the endpoint closed")?;
        let start = Instant::now();
        let result = async {
            let connection = incoming.accept()?.await?;
            let handshake = start.elapsed();
            let received = answer(&connection).await?;
            report("server", index, &connection, handshake, &received);
            match connection.closed().await {
                // How the client ends.
                ConnectionError::Lost(Lost::ClosedByApplication { .. }) => Ok(()),
                error => Err(error.into()),
            }
        };
        worked &= concluded("server", index, start, result.await);
    }
    let _ = timeout(DRAIN, endpoint.wait_idle()).await;
    Ok(worked)
}

/// Sends `message` on a stream of its own and returns the answer.
async fn request(connection: &Connection, message: &[u8]) -> Result<Vec<u8>, Broken> {
    let exchange = async {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(message).await.map_err(Broken::stream)?;
        send.finish().map_err(Broken::stream)?;
        read(&mut recv).await
    };
    explained(connection, exchange.await)
}

/// Sends the message of a stream back in reverse, and returns the message.
async fn answer(connection: &Connection) -> Result<Vec<u8>, Broken> {
    let exchange = async {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let message = read(&mut recv).await?;
        let reversed = message.iter().rev().copied().collect::<Vec<_>>();
        send.write_all(&reversed).await.map_err(Broken::stream)?;
        send.finish().map_err(Broken::stream)?;
        Ok(message)
    };
    explained(connection, exchange.await)
}

async fn read(recv: &mut RecvStream) -> Result<Vec<u8>, Broken> {
    let mut message = Vec::new();
    let mut buf = [0; 4096];
    while let Some(len) = recv.read(&mut buf).await.map_err(Broken::stream)? {
        message.extend_from_slice(&buf[..len]);
        if message.len() > MAX_MESSAGE_LEN {
            return Err(Broken::Other("the message is too long".into()));
        }
    }
    Ok(message)
}

/// Why a connection did not do what it should.
enum Broken {
    Connection(ConnectionError),
    Other(String),
}

impl Broken {
    fn stream(error: impl std::error::Error) -> Self {
        Self::Other(error.to_string())
    }
}

impl From<ConnectionError> for Broken {
    fn from(error: ConnectionError) -> Self {
        Self::Connection(error)
    }
}

/// `result`, with the end of the connection as the reason if there was one:
/// a stream's error does not tell it.
fn explained<T>(connection: &Connection, result: Result<T, Broken>) -> Result<T, Broken> {
    result.map_err(|error| match connection.close_reason() {
        Some(reason) => Broken::Connection(reason),
        None => error,
    })
}

/// Prints what a connection negotiated and received.
fn report(role: &str, index: usize, connection: &Connection, handshake: Duration, received: &[u8]) {
    let event = Event::new("connection")
        .text("role", role)
        .number("index", index as u64)
        .number("handshake_ms", millis(handshake))
        .text("received", String::from_utf8_lossy(received));
    let event = connection.with_tls(|session| {
        let tls = session.tls()?;
        let certificates = tls.peer_certificates().map_or(0, <[_]>::len);
        let mut event = event.number("peer_certificates", certificates as u64);
        if let Some(suite) = tls.negotiated_cipher_suite() {
            event = event.text("suite", format_args!("{:?}", suite.suite()));
        }
        if let Some(group) = tls.negotiated_key_exchange_group() {
            event = event.text("group", format_args!("{:?}", group.name()));
        }
        if let Some(status) = tls.peer_revocation_status() {
            event = event.text("revocation", format_args!("{status:?}"));
        }
        Some(event)
    });
    if let Some(event) = event.flatten() {
        event.print();
    }
}

/// Prints why a connection failed. Whether it worked.
fn concluded(role: &str, index: usize, start: Instant, result: Result<(), Broken>) -> bool {
    let Err(broken) = result else {
        return true;
    };
    let event = Event::new("failed")
        .text("role", role)
        .number("index", index as u64)
        .number("after_ms", millis(start.elapsed()));
    let event = match broken {
        Broken::Other(message) => event.text("message", message),
        Broken::Connection(error) => {
            let event = event.text("message", &error);
            // Which side refused, and the alert that tells the other side.
            let (event, transport) = match &error {
                ConnectionError::Tls { error, reason } => (
                    event
                        .text("by", role)
                        .text("reason", format_args!("{reason:?}")),
                    Some(error),
                ),
                ConnectionError::Lost(Lost::ClosedByPeer(error)) => {
                    (event.text("by", "peer"), Some(error))
                }
                _ => (event, None),
            };
            match transport.and_then(|error| error.code.alert()) {
                Some(alert) => event.number("alert", alert),
                None => event,
            }
        }
    };
    event.print();
    false
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
