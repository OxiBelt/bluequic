//! bluequic-http3: the Sans-IO HTTP/3 of bluequic (RFC 9114), with QPACK (RFC
//! 9204) and extensible priorities (RFC 9218).
//!
//! The crate is a state machine next to that of the QUIC connection. It owns
//! no socket, clock or task, and it does not own the QUIC connection either:
//! every call that may read or write streams takes a [`Transport`], which
//! [`bluequic_core::Connection`] implements. Whoever drives the QUIC
//! connection can therefore keep both behind one lock.
//!
//! The crate is `#![no_std]` with `alloc`. The `bluequic` crate has it as the
//! module `http3`, behind the feature of that name.
//!
//! # Layout
//!
//! * [`Connection`]: the state machine. Its documentation has the order of use.
//! * [`Transport`]: what HTTP/3 needs of a QUIC connection.
//! * [`Config`] and [`Settings`]: the limits of this side, and what the peer
//!   declared.
//! * [`Request`], [`Response`] and [`Fields`]: messages without their content.
//! * [`Event`]: what the application should know. [`Received`]: what a stream
//!   carries, in order.
//! * [`Error`]: what ends the connection. [`SendError`] and [`ReceiveError`]:
//!   what ends a stream, or stops it for now.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

mod codec;
mod config;
mod connection;
mod error;
mod event;
mod fields;
mod frame;
mod message;
mod priority;
#[cfg(feature = "qlog")]
pub mod qlog;
#[cfg(not(feature = "qlog"))]
#[path = "qlog_off.rs"]
mod qlog;
mod qpack;
mod settings;
mod structured;
mod transport;

pub use bluequic_core;

pub use crate::config::Config;
pub use crate::connection::Connection;
pub use crate::error::{Error, ErrorCode, ReceiveError, SendError};
pub use crate::event::{Event, PushId, Received};
pub use crate::fields::{Field, Fields, InvalidField};
pub use crate::message::{InvalidMessage, Request, Response};
pub use crate::priority::Priority;
pub use crate::settings::{InvalidSettings, Settings};
pub use crate::transport::Transport;

/// The ALPN protocol name of HTTP/3 (RFC 9114 §3.1). TLS must negotiate it
/// before a connection is used for HTTP/3.
pub const ALPN: &[u8] = b"h3";
