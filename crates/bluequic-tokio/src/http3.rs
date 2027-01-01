//! HTTP/3 clients and servers (feature `http3`).
//!
//! The protocol is that of `bluequic-http3` (re-exported as
//! [`bluequic_http3`]): RFC 9114 with QPACK and the priorities of RFC 9218.
//! This module runs it over a [`Connection`](crate::Connection) and does the
//! waiting.
//!
//! * [`Client`]: sends requests, and receives what a server pushes.
//! * [`Server`]: accepts requests, each as an [`IncomingRequest`].
//! * [`MessageSender`] and [`MessageReceiver`]: the two directions of an
//!   exchange. They do not depend on each other, so a response can start before
//!   the request ended.
//!
//! TLS must have negotiated [`ALPN`](bluequic_http3::ALPN); this module does not
//! check it. One HTTP/3 session runs per connection. It handles every stream
//! that the peer opens. The application can still open streams of its own on
//! the QUIC connection, for extensions of HTTP/3.
//!
//! There is no task beyond that of the connection: it reads and writes the
//! streams that HTTP/3 has for itself, and the handles do the rest.
//!
//! # Example
//!
//! ```no_run
//! use bluequic_tokio::Connection;
//! use bluequic_tokio::http3::bluequic_http3::{Config, Request, Response};
//! use bluequic_tokio::http3::{Client, IncomingRequest, Server};
//!
//! async fn get(connection: Connection) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
//!     let client = Client::new(connection, Config::default())?;
//!     let request = Request::new("GET", "https", "example.com", "/");
//!     let (mut sender, mut receiver) = client.send_request(&request).await?;
//!     sender.finish().await?;
//!     let response = receiver.recv_response().await?;
//!     println!("status {}", response.status);
//!     let (mut content, mut buf) = (Vec::new(), [0; 4096]);
//!     while let Some(len) = receiver.recv_data(&mut buf).await? {
//!         content.extend_from_slice(&buf[..len]);
//!     }
//!     client.shutdown().await;
//!     Ok(content)
//! }
//!
//! async fn serve(connection: Connection) -> Result<(), Box<dyn std::error::Error>> {
//!     let server = Server::new(connection, Config::default())?;
//!     while let Ok(incoming) = server.accept().await {
//!         tokio::spawn(answer(incoming));
//!     }
//!     Ok(())
//! }
//!
//! async fn answer(incoming: IncomingRequest) {
//!     let Ok((request, mut sender, _receiver)) = incoming.receive().await else {
//!         return;
//!     };
//!     let text = format!("this is {}", request.path.unwrap_or_default());
//!     if sender.send_response(&Response::new(200)).await.is_ok()
//!         && sender.send_data(text.as_bytes()).await.is_ok()
//!     {
//!         let _ = sender.finish().await;
//!     }
//! }
//! ```

mod client;
mod error;
mod message;
mod observed;
mod server;
mod state;

pub use bluequic_http3;

pub use self::client::{Client, PushEvent};
pub use self::error::{ConnectionError, ReceiveError, SendError, StartError};
pub use self::message::{MessageReceiver, MessageSender};
pub use self::server::{IncomingRequest, Push, Server};
pub(crate) use self::state::Http3;
