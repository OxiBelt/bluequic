//! Writing the qlog traces of connections (feature `qlog`).
//!
//! The transport records the events of each connection as JSON text sequences
//! ([`bluequic_core::qlog`]). [`EndpointBuilder::qlog`] says where they go: to
//! a file for each connection in a directory ([`QlogDir`]), or to any
//! [`AsyncWrite`] that a [`TraceOutput`] opens.
//!
//! ```no_run
//! use bluequic_tokio::bluequic::EndpointConfig;
//! use bluequic_tokio::Endpoint;
//! use bluequic_tokio::qlog::QlogDir;
//!
//! fn client(config: EndpointConfig) -> std::io::Result<Endpoint> {
//!     let mut builder = Endpoint::builder(config);
//!     // The environment variable `QLOGDIR`, only because this asks for it.
//!     if let Some(dir) = QlogDir::from_env()? {
//!         builder = builder.qlog(dir);
//!     }
//!     builder.bind(([0, 0, 0, 0], 0).into())
//! }
//! ```
//!
//! # Privacy
//!
//! A trace tells more than the network can see: when a peer was active, how
//! much it sent on which stream, and connection IDs that link its packets.
//! Nothing is recorded unless the application asks for it, and it should
//! restrict who can read the traces and how long they are kept.
//!
//! # Limits
//!
//! Writing never holds up a connection. While the output is slow, events wait
//! in memory, up to twice
//! [`max_buffer`](bluequic_core::qlog::Config::max_buffer) for each connection,
//! and those that do not fit are left out; the trace says how many. After an
//! error of the output, the rest of the trace is lost and the connection goes
//! on. Nothing reports the error, unless the output of the application does.
//!
//! A server starts a trace for each connection that it accepts, before the
//! handshake completes. So clients decide how many there are. With [`QlogDir`],
//! each needs a file, open until the connection ends.
//!
//! A connection is written to the end before
//! [`Endpoint::wait_idle`](crate::Endpoint::wait_idle) counts it as gone, for
//! at most five seconds. The end of a trace is lost if the runtime shuts down
//! before. If the endpoint ends because its socket failed, `wait_idle` returns at
//! once, and the traces are written in the background.
//!
//! [`EndpointBuilder::qlog`]: crate::EndpointBuilder::qlog

use std::ffi::OsString;
use std::fmt;
use std::fs::Metadata;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bluequic_core::Side;
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWrite;

/// Takes the bytes of one trace. It is shut down after the last ones, and not
/// flushed before.
pub type TraceWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// A connection that a trace would be about.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TraceInfo {
    /// Which end of the connection records.
    pub side: Side,
    /// The address of the peer.
    pub remote_address: SocketAddr,
    /// A name for a file with the trace, such as
    /// `5e1f0a8c3b2d4967_server_e5f30a7c91b2d648.sqlog`.
    ///
    /// It has the Original Destination Connection ID, the side, and a random
    /// number of this endpoint. The client chooses the first of them, so only
    /// the last keeps two connections apart. All characters are safe in a path.
    ///
    /// The files of both sides usually start with the same ID. They do not if
    /// the client started again after a Version Negotiation packet: its name
    /// keeps the ID of the first attempt.
    pub file_name: String,
}

/// Decides which connections are recorded, and where to.
///
/// Closures of the same form implement it.
pub trait TraceOutput: Send + Sync + 'static {
    /// The output for the trace of a new connection, or `None` to record
    /// nothing.
    ///
    /// The task of the connection calls this before anything else, so it must
    /// not block. What takes time belongs into the writer.
    fn open(&self, trace: &TraceInfo) -> Option<TraceWriter>;
}

impl<F> TraceOutput for F
where
    F: Fn(&TraceInfo) -> Option<TraceWriter> + Send + Sync + 'static,
{
    fn open(&self, trace: &TraceInfo) -> Option<TraceWriter> {
        self(trace)
    }
}

/// A directory with a file for each connection.
///
/// The files have the [name](TraceInfo::file_name) that the trace suggests.
/// None replaces an existing file, and on Unix only their owner can read them.
/// The names tell connection IDs to whoever can list the directory. Nothing
/// deletes old files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QlogDir(PathBuf);

impl QlogDir {
    /// Uses an existing directory. Fails if there is none at `path`.
    pub fn new(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        if std::fs::metadata(&path)
            .as_ref()
            .is_ok_and(Metadata::is_dir)
        {
            return Ok(Self(path));
        }
        let reason = format!("no directory for qlog files at {}", path.display());
        Err(io::Error::new(io::ErrorKind::NotFound, reason))
    }

    /// Uses the directory that the environment variable `QLOGDIR` names, as
    /// for other implementations of qlog. `None` if it is unset or empty.
    ///
    /// Whoever sets the environment of the process can turn on recording with
    /// this. `QLOGFILE`, for one file with all connections, is not supported.
    pub fn from_env() -> io::Result<Option<Self>> {
        Self::from_value(std::env::var_os("QLOGDIR"))
    }

    fn from_value(value: Option<OsString>) -> io::Result<Option<Self>> {
        let path = value.filter(|path| !path.is_empty());
        path.map(Self::new).transpose()
    }
}

impl TraceOutput for QlogDir {
    fn open(&self, trace: &TraceInfo) -> Option<TraceWriter> {
        let path = self.0.join(&trace.file_name);
        Some(Box::new(NewFile::Opening(Box::pin(async move {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            options.open(path).await
        }))))
    }
}

/// A file that is created when it is first written to.
enum NewFile {
    Opening(Pin<Box<dyn Future<Output = io::Result<File>> + Send>>),
    Open(File),
    Failed,
}

impl NewFile {
    fn poll_file(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Pin<&mut File>>> {
        if let Self::Opening(opening) = self {
            match ready!(opening.as_mut().poll(cx)) {
                Ok(file) => *self = Self::Open(file),
                Err(error) => {
                    *self = Self::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        Poll::Ready(match self {
            Self::Open(file) => Ok(Pin::new(file)),
            _ => Err(io::ErrorKind::NotConnected.into()),
        })
    }
}

impl AsyncWrite for NewFile {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_file(cx))?.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_file(cx))?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_file(cx))?.poll_shutdown(cx)
    }
}

/// Moves the trace of one connection from the transport to its output.
pub(crate) struct Recorder {
    writer: TraceWriter,
    buf: Vec<u8>,
    written: usize,
}

impl Recorder {
    pub(crate) fn new(writer: TraceWriter) -> Self {
        Self {
            writer,
            buf: Vec::new(),
            written: 0,
        }
    }

    /// Writes what `take` puts into the buffer, until that is nothing. An error
    /// is final.
    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        mut take: impl FnMut(&mut Vec<u8>),
    ) -> Poll<io::Result<()>> {
        loop {
            while let Some(rest @ [_, ..]) = self.buf.get(self.written..) {
                match ready!(Pin::new(&mut self.writer).poll_write(cx, rest))? {
                    0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    written => self.written += written,
                }
            }
            self.buf.clear();
            self.written = 0;
            take(&mut self.buf);
            if self.buf.is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }

    /// Ends the output, after everything was written.
    pub(crate) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

impl fmt::Debug for Recorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recorder")
            .field("unwritten", &(self.buf.len() - self.written))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn the_environment_names_an_existing_directory_or_nothing() {
        assert_eq!(QlogDir::from_value(None).unwrap(), None);
        assert_eq!(QlogDir::from_value(Some("".into())).unwrap(), None);
        let dir = std::env::temp_dir();
        let named = QlogDir::from_value(Some(dir.clone().into())).unwrap();
        assert_eq!(named, Some(QlogDir(dir.clone())));
        for wrong in [dir.join("bluequic-does-not-exist"), file!().into()] {
            let error = QlogDir::from_value(Some(wrong.into())).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
    }
}
