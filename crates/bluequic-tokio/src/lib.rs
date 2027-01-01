//! Asynchronous QUIC endpoints for Tokio, built on `bluequic-core`
//! (re-exported as [`bluequic`]).
//!
//! The crate drives the Sans-IO transport with UDP sockets and timers. The
//! `tls` feature adds the I/O side of the TLS session, the `http3` feature
//! HTTP/3 clients and servers, and `qlog` writes traces of connections.
//!
//! # Layout
//!
//! * [`Endpoint`]: a socket and its connections. It connects as a client and
//!   accepts as a server.
//! * [`Connection`] with [`SendStream`] and [`RecvStream`]: handles to one
//!   connection, its streams and its datagrams.
//! * [`Path`] and [`LocalSocket`]: connections over several networks at once.
//! * [`SessionDriver`]: what a handshake waits for outside the transport.
//! * [`socket`]: the datagram layer under an endpoint, as a trait and its
//!   implementation for Tokio's UDP socket.
//!
//! # Example
//!
//! A server that sends back what each stream brings:
//!
//! ```no_run
//! use bluequic_tokio::bluequic::{EndpointConfig, ServerConfig};
//! use bluequic_tokio::{Connection, Endpoint};
//!
//! async fn serve(config: EndpointConfig, server: ServerConfig) -> std::io::Result<()> {
//!     let addr = ([0, 0, 0, 0], 4433).into();
//!     let endpoint = Endpoint::builder(config).server(server).bind(addr)?;
//!     while let Some(incoming) = endpoint.accept().await {
//!         tokio::spawn(async move {
//!             if let Ok(connecting) = incoming.accept()
//!                 && let Ok(connection) = connecting.await
//!             {
//!                 echo(connection).await;
//!             }
//!         });
//!     }
//!     Ok(())
//! }
//!
//! async fn echo(connection: Connection) {
//!     while let Ok((mut send, mut recv)) = connection.accept_bi().await {
//!         tokio::spawn(async move {
//!             // An error drops `send`, which resets the stream.
//!             if tokio::io::copy(&mut recv, &mut send).await.is_ok() {
//!                 let _ = send.finish();
//!             }
//!         });
//!     }
//! }
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod clock;
mod connection;
mod endpoint;
mod error;
#[cfg(feature = "http3")]
pub mod http3;
#[cfg(feature = "qlog")]
pub mod qlog;
mod session;
pub mod socket;
mod stream;
#[cfg(feature = "tls")]
pub mod tls;

pub use bluequic_core as bluequic;
pub use bluequic_core::ResetAtError;

pub use crate::connection::{Connecting, Connection, HandshakeCompleted, Path, PathEvents};
pub use crate::endpoint::{Endpoint, EndpointBuilder, Incoming, LocalSocket};
pub use crate::error::{
    ClosedStream, ConnectError, ConnectionError, OpenPathError, ReadError, SendDatagramError,
    WriteError,
};
pub use crate::session::SessionDriver;
pub use crate::stream::{RecvStream, SendStream};
