//! A QUIC client and server for the Docker end-to-end tests in `tests/e2e/`.
//!
//! ```text
//! bluequic-e2e server --cert CHAIN --key KEY [options]
//! bluequic-e2e client --connect HOST:PORT --name NAME --ca ROOTS [options]
//! ```
//!
//! The client sends a message on a stream of each connection, and the server
//! sends it back in reverse. Both print what happened as lines of JSON to
//! standard output. The exit status is 0 if every connection worked.
//!
//! The program is for tests: it is no example of a hardened application.
#![forbid(unsafe_code)]

mod ocsp;
mod options;
mod output;
mod peer;
mod tls;

use std::process::ExitCode;

use options::{Options, Role};
use output::Event;

/// What can go wrong outside a connection. The harness only prints it.
type Failure = Box<dyn std::error::Error + Send + Sync>;

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            Event::new("error").text("message", &error).print();
            ExitCode::from(2)
        }
    }
}

/// Whether every connection worked.
fn run() -> Result<bool, Failure> {
    let options = Options::parse(std::env::args().skip(1))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match options.role {
            Role::Client => peer::client(options).await,
            Role::Server => peer::server(options).await,
        }
    })
}
