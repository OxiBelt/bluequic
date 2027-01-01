//! The qlog trace of one connection. Without the feature `qlog`, there is
//! none.

use std::task::{Context, Poll};
use std::time::Duration;

use super::Shared;
#[cfg(feature = "qlog")]
use crate::qlog::{Recorder, TraceInfo, TraceOutput};

/// How long a connection that ended waits for its trace to be written.
pub(super) const LINGER: Duration = Duration::from_secs(5);

/// Where an endpoint has its traces written, if anywhere.
#[derive(Clone, Default)]
pub(crate) struct Output {
    #[cfg(feature = "qlog")]
    pub(crate) output: Option<std::sync::Arc<dyn TraceOutput>>,
}

pub(super) enum Trace {
    /// The task did not run yet.
    New(Output),
    Off,
    #[cfg(feature = "qlog")]
    On(Recorder),
    /// Everything is written. The output may still have to do so.
    #[cfg(feature = "qlog")]
    Ending(Recorder),
}

#[cfg(feature = "qlog")]
impl Trace {
    /// Asks the application where the trace goes, before the transport does
    /// anything. This runs its code, so the lock must be free.
    pub(super) fn open(&mut self, shared: &Shared) {
        let Self::New(Output { output }) = self else {
            return;
        };
        let output = output.take();
        let info = {
            let transport = &shared.lock().transport;
            transport.qlog_file_name().map(|file_name| TraceInfo {
                side: transport.side(),
                remote_address: transport.remote_address(),
                file_name: file_name.to_owned(),
            })
        };
        let writer = output.zip(info).and_then(|(out, info)| out.open(&info));
        *self = match writer {
            Some(writer) => Self::On(Recorder::new(writer)),
            None => Self::Off,
        };
        if matches!(self, Self::Off) {
            self.stop(shared);
        }
    }

    /// Ends the trace, whether or not all of it was written. The transport
    /// records nothing any more.
    pub(super) fn stop(&mut self, shared: &Shared) {
        *self = Self::Off;
        shared.lock().transport.stop_qlog();
    }

    /// Writes what the transport recorded, as much as the output takes.
    /// Returns whether that was everything.
    pub(super) fn write(&mut self, cx: &mut Context<'_>, shared: &Shared) -> Poll<()> {
        let Self::On(recorder) = self else {
            return Poll::Ready(());
        };
        let take = |buf: &mut Vec<u8>| shared.lock().transport.take_qlog(buf);
        let result = std::task::ready!(recorder.poll_write(cx, take));
        if result.is_err() {
            self.stop(shared);
        }
        Poll::Ready(())
    }

    /// Writes the rest and ends the output.
    pub(super) fn finish(&mut self, cx: &mut Context<'_>, shared: &Shared) -> Poll<()> {
        std::task::ready!(self.write(cx, shared));
        *self = match std::mem::replace(self, Self::Off) {
            Self::On(recorder) => {
                // Events of the application would come too late from now on.
                self.stop(shared);
                Self::Ending(recorder)
            }
            other => other,
        };
        if let Self::Ending(recorder) = self {
            // Nobody is left who could act on an error.
            let _ = std::task::ready!(recorder.poll_shutdown(cx));
            *self = Self::Off;
        }
        Poll::Ready(())
    }
}

#[cfg(not(feature = "qlog"))]
impl Trace {
    pub(super) fn open(&mut self, shared: &Shared) {
        self.stop(shared);
    }

    pub(super) fn stop(&mut self, _: &Shared) {
        *self = Self::Off;
    }

    pub(super) fn write(&mut self, _: &mut Context<'_>, _: &Shared) -> Poll<()> {
        Poll::Ready(())
    }

    pub(super) fn finish(&mut self, _: &mut Context<'_>, _: &Shared) -> Poll<()> {
        Poll::Ready(())
    }
}
