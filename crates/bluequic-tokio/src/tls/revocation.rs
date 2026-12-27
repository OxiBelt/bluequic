//! Certificate status (OCSP) lookups for handshakes that wait for one.
//!
//! A verifier that needs a status response the peer did not staple stops the
//! handshake with a query ([`TlsSession::pending_revocation`]).
//! [`RevocationAnswers`] belongs to one connection and answers its queries.
//! While TLS waits, an endpoint should go on responding to packets (RFC 9001
//! §4.1.4), so [`RevocationAnswers::poll`] never holds up the task that calls
//! it.
//!
//! With the `ocsp` feature, a `RevocationFetcher` makes the lookups. It is the
//! one of `browntls-tokio`: the application supplies the HTTP request, and the
//! fetcher adds a deadline, shares a fetch between connections and keeps a
//! bounded cache. A connection without a fetcher, which is every one without
//! the feature, has its queries answered as unavailable at once.
//!
//! The verifier that asked judges every answer, a missing one included.
//! Nothing here decides whether a certificate is good.

use std::any::Any;
use std::fmt;
#[cfg(feature = "ocsp")]
use std::future::Future;
#[cfg(feature = "ocsp")]
use std::pin::Pin;
#[cfg(feature = "ocsp")]
use std::sync::Arc;
use std::task::{Context, Poll};

use bluequic_core::TransportError;
use bluequic_core::crypto::Session;
use bluequic_tls::TlsSession;
use bluequic_tls::browntls::revocation::{RevocationQuery, RevocationResponse};
#[cfg(feature = "ocsp")]
use browntls::tokio::revocation::Resolve;
#[cfg(feature = "ocsp")]
pub use browntls::tokio::revocation::{
    FetchFuture, FetchLimits, FetchRevocation, RevocationFetcher, RevocationFetcherBuilder, staple,
};

/// Answers the certificate status queries of one connection.
///
/// The default has no fetcher and answers every query as unavailable.
/// Dropping this value gives up the lookup in progress, so drop it when the
/// connection closes.
#[derive(Default)]
pub struct RevocationAnswers {
    #[cfg(feature = "ocsp")]
    fetcher: Option<Arc<RevocationFetcher>>,
    /// The lookup in progress, with the id of its query.
    #[cfg(feature = "ocsp")]
    lookup: Option<(u64, Resolve)>,
}

impl RevocationAnswers {
    /// Answers the queries of one connection with `fetcher`, which many
    /// connections can share.
    ///
    /// The responder URLs of a query come from the peer's certificate.
    /// Requesting whatever they name lets a peer make this host send requests
    /// to addresses of its choosing, internal services included. So the
    /// application decides which responder may be asked:
    ///
    /// ```
    /// use std::io;
    /// use std::sync::Arc;
    ///
    /// use bluequic_tokio::tls::bluequic_tls::browntls::revocation::RevocationQuery;
    /// use bluequic_tokio::tls::revocation::{FetchLimits, RevocationAnswers, RevocationFetcher};
    ///
    /// /// The application's HTTP client: POST `body` as
    /// /// `application/ocsp-request` and read at most
    /// /// `limits.max_response_len` bytes of the answer.
    /// async fn post_ocsp(url: &str, body: &[u8], limits: FetchLimits) -> io::Result<Vec<u8>> {
    /// #   let _ = (url, body, limits);
    /// #   Err(io::ErrorKind::Unsupported.into())
    /// }
    ///
    /// const RESPONDER: &str = "http://ocsp.example/";
    ///
    /// let fetcher = RevocationFetcher::new(|query: RevocationQuery, limits: FetchLimits| async move {
    ///     if !query.responder_urls().iter().any(|url| url == RESPONDER) {
    ///         return Err(io::ErrorKind::PermissionDenied.into());
    ///     }
    ///     post_ocsp(RESPONDER, query.request_der(), limits).await
    /// });
    /// let answers = RevocationAnswers::with_fetcher(Arc::new(fetcher));
    /// # let _ = answers;
    /// ```
    ///
    /// A response that the verifier refused is not forgotten at once, as it is
    /// with the TLS streams of `browntls-tokio`. It stays in the fetcher's
    /// cache until its [`cache_ttl`](RevocationFetcherBuilder::cache_ttl)
    /// ends, 60 seconds by default. Until then, connections that ask for the
    /// same certificate get it again and are refused too.
    #[cfg(feature = "ocsp")]
    pub fn with_fetcher(fetcher: Arc<RevocationFetcher>) -> Self {
        Self {
            fetcher: Some(fetcher),
            lookup: None,
        }
    }

    /// Answers the query that `session` waits for, if there is one and its
    /// answer has arrived.
    ///
    /// Call it whenever the connection's task runs. `Ok(true)` means that the
    /// handshake went on, so [`Session::write_handshake`] may have output.
    /// After `Ok(false)` nothing changed; a lookup in progress wakes `cx` when
    /// it can go on. An error closes the connection, like one from
    /// [`Session::read_handshake`].
    ///
    /// A session other than [`TlsSession`] has no queries.
    ///
    /// # Panics
    ///
    /// A lookup by a fetcher has a deadline and panics outside a Tokio
    /// runtime with the time driver enabled. A panic of the application's
    /// fetch passes through.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut dyn Session,
    ) -> Result<bool, TransportError> {
        let session: &mut dyn Any = session;
        let Some(session) = session.downcast_mut::<TlsSession>() else {
            return Ok(false);
        };
        let mut answered = false;
        // An answer can lead to a query for the next certificate.
        while let Some(query) = session.pending_revocation() {
            let id = query.id();
            let Poll::Ready(response) = self.poll_response(cx, query) else {
                return Ok(answered);
            };
            answered |= session.resolve_revocation(id, response)?;
        }
        // A session that fails drops its query. Nothing polls the lookup from
        // then on, so its deadline would not end it either.
        self.cancel_lookup();
        Ok(answered)
    }

    #[cfg(feature = "ocsp")]
    fn cancel_lookup(&mut self) {
        self.lookup = None;
    }

    /// There are no lookups without the `ocsp` feature.
    #[cfg(not(feature = "ocsp"))]
    #[allow(clippy::unused_self)]
    fn cancel_lookup(&mut self) {}

    /// The answer to `query`, starting its lookup if there is none yet.
    #[cfg(feature = "ocsp")]
    fn poll_response(
        &mut self,
        cx: &mut Context<'_>,
        query: &RevocationQuery,
    ) -> Poll<RevocationResponse> {
        let Some(fetcher) = &self.fetcher else {
            return Poll::Ready(RevocationResponse::Unavailable);
        };
        let mut resolve = match self.lookup.take() {
            Some((id, resolve)) if id == query.id() => resolve,
            _ => fetcher.resolve(query),
        };
        let response = Pin::new(&mut resolve).poll(cx);
        if response.is_pending() {
            self.lookup = Some((query.id(), resolve));
        }
        response
    }

    /// There is no fetcher without the `ocsp` feature.
    #[cfg(not(feature = "ocsp"))]
    #[allow(clippy::unused_self)]
    fn poll_response(
        &mut self,
        _: &mut Context<'_>,
        _: &RevocationQuery,
    ) -> Poll<RevocationResponse> {
        Poll::Ready(RevocationResponse::Unavailable)
    }
}

impl fmt::Debug for RevocationAnswers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("RevocationAnswers");
        #[cfg(feature = "ocsp")]
        debug
            .field("fetcher", &self.fetcher.is_some())
            .field("query", &self.lookup.as_ref().map(|(id, _)| id));
        debug.finish()
    }
}
