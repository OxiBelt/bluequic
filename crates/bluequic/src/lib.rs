//! bluequic: an independent QUIC library.
//!
//! This is the crate an application depends on. It has no code of its own:
//! its root is `bluequic-core`, and three features add the project's other
//! crates as modules.
//!
//! | Feature | Module | Crate | What it adds |
//! |---|---|---|---|
//! | (always) | the crate root | `bluequic-core` | The Sans-IO transport and the TLS mount point ([`crypto`]) |
//! | `tls` (default) | `bluequic::tls` | `bluequic-tls` | The browntls session |
//! | `http3` | `bluequic::http3` | `bluequic-http3` | The Sans-IO HTTP/3 |
//! | `tokio` | `bluequic::tokio` | `bluequic-tokio` | Asynchronous endpoints for Tokio |
//!
//! The items are the same ones the crates behind them define, not copies. A
//! library that names one path works with an application that names the
//! other.
//!
//! The project is under construction: see `docs/Architecture.md` in the
//! repository for what exists.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use bluequic_core::*;
#[cfg(feature = "http3")]
pub use bluequic_http3 as http3;
#[cfg(feature = "tls")]
pub use bluequic_tls as tls;
#[cfg(feature = "tokio")]
pub use bluequic_tokio as tokio;
