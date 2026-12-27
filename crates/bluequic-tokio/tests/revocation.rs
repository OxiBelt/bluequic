//! Certificate status queries of real handshakes, answered by
//! `RevocationAnswers`.
#![allow(clippy::unwrap_used)]

mod common;

use std::any::Any;
use std::task::{Context, Waker};

use bluequic_core::crypto::ClientCrypto;
use bluequic_core::testing::TestCrypto;
use bluequic_core::{TransportError, Version};
use bluequic_tokio::tls::bluequic_tls::TlsSession;
use bluequic_tokio::tls::revocation::RevocationAnswers;
use browntls::CertificateError;
use common::{Peer, finish, waiting};

/// One poll that expects no wakeup.
fn poll_once(answers: &mut RevocationAnswers, peer: &mut Peer) -> Result<bool, TransportError> {
    answers.poll(&mut Context::from_waker(Waker::noop()), &mut *peer.session)
}

/// `error` closes the connection with a TLS alert, because of `reason`.
fn assert_refused(peer: &mut Peer, error: &TransportError, reason: CertificateError) {
    assert!(error.code.alert().is_some());
    // The transport hears of it from the session, too.
    let written = peer.session.write_handshake(&mut Vec::new());
    assert_eq!(written.err().as_ref(), Some(error));
    assert!(peer.session.is_handshaking());
    let session: &dyn Any = &*peer.session;
    let session = session.downcast_ref::<TlsSession>().unwrap();
    assert_eq!(session.tls_error(), Some(&reason.into()));
}

#[test]
fn without_a_fetcher_the_verifier_hears_that_the_status_is_unavailable() {
    let (mut client, _) = waiting(1);
    let error = poll_once(&mut RevocationAnswers::default(), &mut client).unwrap_err();
    assert_refused(
        &mut client,
        &error,
        CertificateError::UnknownRevocationStatus,
    );
}

#[test]
fn a_session_without_a_query_is_left_alone() {
    let (mut client, mut server) = waiting(0);
    let mut answers = RevocationAnswers::default();
    assert_eq!(poll_once(&mut answers, &mut client), Ok(false));
    assert_eq!(poll_once(&mut answers, &mut server), Ok(false));
    finish(&mut client, &mut server);
    assert_eq!(poll_once(&mut answers, &mut client), Ok(false));
}

#[test]
fn a_session_of_another_implementation_has_no_queries() {
    let mut session = TestCrypto::new(0)
        .start_session(Version::V1, "localhost", Vec::new())
        .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        RevocationAnswers::default().poll(&mut cx, &mut *session),
        Ok(false)
    );
}

#[cfg(feature = "ocsp")]
mod ocsp {
    use std::future::poll_fn;
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Poll;
    use std::time::Duration;

    use bluequic_core::crypto::EncryptionLevel;
    use bluequic_tokio::tls::bluequic_tls::browntls::revocation::RevocationQuery;
    use bluequic_tokio::tls::revocation::{FetchLimits, RevocationFetcher};
    use tokio::sync::Notify;
    use tokio::time::Instant;

    use super::common::GOOD;
    use super::*;

    /// The level and length of data that ends a client's handshake while it
    /// waits: a message longer than TLS accepts, and data at a level that is
    /// over, which the session refuses before TLS sees it.
    const BREAKING: [(EncryptionLevel, usize); 2] = [
        (EncryptionLevel::Handshake, 100_000),
        (EncryptionLevel::Initial, 1),
    ];

    /// Drives `answers` as a connection's task does, until something was
    /// answered.
    async fn answered(
        answers: &mut RevocationAnswers,
        peer: &mut Peer,
    ) -> Result<(), TransportError> {
        poll_fn(|cx| match answers.poll(cx, &mut *peer.session) {
            Ok(false) => Poll::Pending,
            Ok(true) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(error)),
        })
        .await
    }

    /// Tells when it is dropped.
    struct OnDrop(Arc<AtomicBool>);

    impl Drop for OnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_connection_task_can_hold_the_answers() {
        fn check<T: Send + 'static>() {}
        check::<RevocationAnswers>();
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_leaves_the_task_free_and_wakes_it_with_the_answer() {
        let (mut client, mut server) = waiting(1);
        let release = Arc::new(Notify::new());
        let fetches = Arc::new(AtomicUsize::new(0));
        let (gate, count) = (release.clone(), fetches.clone());
        let fetcher = RevocationFetcher::new(move |_: RevocationQuery, _: FetchLimits| {
            count.fetch_add(1, Ordering::Relaxed);
            let gate = gate.clone();
            async move {
                gate.notified().await;
                Ok(GOOD.to_vec())
            }
        });
        let mut answers = RevocationAnswers::with_fetcher(Arc::new(fetcher));

        // Polls while the responder is silent return and keep the one lookup.
        for _ in 0..3 {
            assert_eq!(poll_once(&mut answers, &mut client), Ok(false));
        }
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
        assert!(client.session.is_handshaking());

        let (result, ()) = tokio::join!(answered(&mut answers, &mut client), async {
            tokio::task::yield_now().await;
            release.notify_one();
        });
        assert_eq!(result, Ok(()));
        // The client's Finished is ready although nothing arrived.
        finish(&mut client, &mut server);
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_responder_is_given_up_at_the_deadline() {
        let (mut client, _) = waiting(1);
        let fetcher = RevocationFetcher::builder(|_: RevocationQuery, _: FetchLimits| {
            std::future::pending::<io::Result<Vec<u8>>>()
        })
        .deadline(Duration::from_secs(3))
        .build();
        let mut answers = RevocationAnswers::with_fetcher(Arc::new(fetcher));
        let start = Instant::now();
        let error = answered(&mut answers, &mut client).await.unwrap_err();
        assert_refused(
            &mut client,
            &error,
            CertificateError::UnknownRevocationStatus,
        );
        // Tokio's timers have a resolution of one millisecond.
        let waited = start.elapsed();
        assert!(waited >= Duration::from_secs(3) && waited < Duration::from_secs(4));
    }

    #[tokio::test]
    async fn each_certificate_of_a_chain_can_have_its_own_query() {
        let (mut client, mut server) = waiting(2);
        let fetches = Arc::new(AtomicUsize::new(0));
        let count = fetches.clone();
        let fetcher = RevocationFetcher::new(move |_: RevocationQuery, _: FetchLimits| {
            count.fetch_add(1, Ordering::Relaxed);
            async { Ok(GOOD.to_vec()) }
        });
        let mut answers = RevocationAnswers::with_fetcher(Arc::new(fetcher));
        // Both answers are there at once, so one poll gives both.
        assert_eq!(poll_once(&mut answers, &mut client), Ok(true));
        assert_eq!(fetches.load(Ordering::Relaxed), 2);
        finish(&mut client, &mut server);
    }

    #[tokio::test]
    async fn a_response_the_verifier_refuses_closes_the_connection() {
        let (mut client, _) = waiting(1);
        let fetcher = RevocationFetcher::new(|_: RevocationQuery, _: FetchLimits| async {
            Ok(b"not the status".to_vec())
        });
        let mut answers = RevocationAnswers::with_fetcher(Arc::new(fetcher));
        let error = poll_once(&mut answers, &mut client).unwrap_err();
        assert_refused(&mut client, &error, CertificateError::InvalidOcspResponse);
    }

    /// A fetcher whose responder never answers, and whether its fetch was
    /// dropped.
    fn silent() -> (Arc<RevocationFetcher>, Arc<AtomicBool>) {
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = dropped.clone();
        let fetcher = RevocationFetcher::new(move |_: RevocationQuery, _: FetchLimits| {
            let guard = OnDrop(flag.clone());
            async move {
                let _guard = guard;
                std::future::pending().await
            }
        });
        (Arc::new(fetcher), dropped)
    }

    #[tokio::test]
    async fn dropping_the_answers_cancels_the_lookup() {
        let (mut client, _) = waiting(1);
        let (fetcher, dropped) = silent();
        let mut answers = RevocationAnswers::with_fetcher(fetcher.clone());
        assert_eq!(poll_once(&mut answers, &mut client), Ok(false));
        assert!(!dropped.load(Ordering::Relaxed));
        drop(answers);
        // The fetcher itself lives on, for other connections.
        assert!(dropped.load(Ordering::Relaxed));
        drop(fetcher);
    }

    #[tokio::test]
    async fn a_peer_that_breaks_the_handshake_does_not_keep_the_lookup_alive() {
        for (level, len) in BREAKING {
            let (mut client, _) = waiting(1);
            let (fetcher, dropped) = silent();
            let mut answers = RevocationAnswers::with_fetcher(fetcher);
            assert_eq!(poll_once(&mut answers, &mut client), Ok(false));

            let read = client.session.read_handshake(level, &vec![0xff; len]);
            assert!(read.is_err());
            assert_eq!(poll_once(&mut answers, &mut client), Ok(false));
            assert!(dropped.load(Ordering::Relaxed), "{level:?}");
        }
    }

    #[tokio::test]
    async fn a_session_that_failed_already_starts_no_lookup() {
        for (level, len) in BREAKING {
            let (mut client, _) = waiting(1);
            let read = client.session.read_handshake(level, &vec![0xff; len]);
            assert!(read.is_err());
            let fetches = Arc::new(AtomicUsize::new(0));
            let count = fetches.clone();
            let fetcher = RevocationFetcher::new(move |_: RevocationQuery, _: FetchLimits| {
                count.fetch_add(1, Ordering::Relaxed);
                async { Ok(GOOD.to_vec()) }
            });
            let mut answers = RevocationAnswers::with_fetcher(Arc::new(fetcher));
            assert_eq!(poll_once(&mut answers, &mut client), Ok(false));
            assert_eq!(fetches.load(Ordering::Relaxed), 0, "{level:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connections_share_a_fetch_that_outlives_the_one_that_began_it() {
        // The queries of both ask for the same.
        let ((mut first, _), (mut second, mut server)) = (waiting(1), waiting(1));
        let release = Arc::new(Notify::new());
        let fetches = Arc::new(AtomicUsize::new(0));
        let (gate, count) = (release.clone(), fetches.clone());
        let fetcher = Arc::new(RevocationFetcher::new(
            move |_: RevocationQuery, _: FetchLimits| {
                count.fetch_add(1, Ordering::Relaxed);
                let gate = gate.clone();
                async move {
                    gate.notified().await;
                    Ok(GOOD.to_vec())
                }
            },
        ));
        let mut gone = RevocationAnswers::with_fetcher(fetcher.clone());
        let mut answers = RevocationAnswers::with_fetcher(fetcher);
        assert_eq!(poll_once(&mut gone, &mut first), Ok(false));

        let (result, ()) = tokio::join!(answered(&mut answers, &mut second), async {
            tokio::task::yield_now().await;
            drop(gone);
            release.notify_one();
        });
        assert_eq!(result, Ok(()));
        finish(&mut second, &mut server);
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
    }
}
