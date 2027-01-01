//! Traces of connections on a simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_tokio::bluequic::qlog::Importance;
use bluequic_tokio::bluequic::{Side, VarInt};
use bluequic_tokio::qlog::{QlogDir, TraceInfo, TraceOutput, TraceWriter};
use bluequic_tokio::{Connection, ConnectionError, Endpoint};
use network::{Conditions, Network};
use peers::*;
use tokio::io::AsyncWrite;
use tokio::time::{Instant, sleep};

/// Two endpoints that both write traces to `output`.
fn recording(output: impl TraceOutput + Clone) -> Pair {
    let network = Network::new(1, Conditions::default());
    let client = Endpoint::builder(endpoint_config(1)).qlog(output.clone());
    let server = Endpoint::builder(endpoint_config(2)).qlog(output);
    let server = server.server(server_config());
    Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    }
}

/// Has the server send back `len` bytes.
async fn exchange(client: &Connection, server: Connection, len: usize) {
    tokio::spawn(echo(server));
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(len);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
}

async fn close(pair: &Pair) {
    pair.client.close(VarInt::from_u32(7), b"done");
    pair.client.wait_idle().await;
    pair.server.wait_idle().await;
}

/// Checks the framing of JSON text sequences and returns the records.
fn records(trace: &[u8]) -> Vec<&str> {
    let trace = std::str::from_utf8(trace).unwrap();
    let records = trace.strip_prefix('\x1e').unwrap().split('\x1e');
    let records = records.map(|record| record.strip_suffix('\n').unwrap());
    records.collect()
}

fn check_trace(trace: &[u8], side: &str) {
    let records = records(trace);
    let (header, events) = records.split_first().unwrap();
    assert!(header.contains("urn:ietf:params:qlog:file:sequential"));
    assert!(header.contains(&format!("\"type\":\"{side}\"")), "{header}");
    assert!(header.contains("\"wall_clock_time\":\"20"), "{header}");
    let has = |name: &str| events.iter().any(|event| event.contains(name));
    assert!(has("\"quic:connection_started\""));
    assert!(has("\"quic:packet_sent\"") && has("\"quic:packet_received\""));
    assert!(has("\"quic:connection_closed\""));
    // The end of the trace, after the connection drained.
    let last = events.last().unwrap();
    assert!(last.contains("\"new\":\"closed\""), "{last}");
}

#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Vec<(TraceInfo, Written)>>>);

/// What a writer got, and whether it was shut down.
type Written = Arc<Mutex<(Vec<u8>, bool)>>;

struct MemoryWriter(Written);

impl TraceOutput for Memory {
    fn open(&self, trace: &TraceInfo) -> Option<TraceWriter> {
        let written = Written::default();
        let mut traces = self.0.lock().unwrap();
        traces.push((trace.clone(), written.clone()));
        Some(Box::new(MemoryWriter(written)))
    }
}

impl AsyncWrite for MemoryWriter {
    /// Takes little at a time.
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let part = &buf[..buf.len().min(100)];
        self.0.lock().unwrap().0.extend_from_slice(part);
        Poll::Ready(Ok(part.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().unwrap().1 = true;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn both_sides_write_a_whole_trace() {
    let memory = Memory::default();
    let pair = recording(memory.clone());
    let (client, server) = pair.connect(client_config()).await;
    exchange(&client, server, 100_000).await;
    close(&pair).await;
    assert!(client.with_qlog(|_| ()).is_none(), "nobody would write it");

    let traces = memory.0.lock().unwrap();
    assert_eq!(traces.len(), 2);
    for (info, written) in traces.iter() {
        let (side, peer) = match info.side {
            Side::Client => ("client", SERVER),
            Side::Server => ("server", CLIENT),
        };
        assert_eq!(info.remote_address, peer);
        assert!(info.file_name.contains(side), "{info:?}");
        assert!(info.file_name.ends_with(".sqlog"), "{info:?}");
        let written = written.lock().unwrap();
        assert!(written.1, "not shut down");
        check_trace(&written.0, side);
    }
    assert_ne!(traces[0].0.file_name, traces[1].0.file_name);
}

#[tokio::test(start_paused = true)]
async fn the_application_adds_its_events() {
    let memory = Memory::default();
    let pair = recording(memory.clone());
    let (client, _server) = pair.connect(client_config()).await;
    client
        .with_qlog(|log| {
            log.event("example:greeting", Importance::Core, |data| {
                data.field("language", "ko");
            });
        })
        .unwrap();
    close(&pair).await;

    let traces = memory.0.lock().unwrap();
    for (info, written) in traces.iter() {
        let written = written.lock().unwrap();
        let mut events = records(&written.0).into_iter();
        let event = events.find(|event| event.contains("\"example:greeting\""));
        assert_eq!(event.is_some(), info.side.is_client());
        assert!(event.is_none_or(|event| event.contains("\"language\":\"ko\"")));
    }
}

/// The events of HTTP/3 go through the I/O layer to the same trace.
#[cfg(feature = "http3")]
#[tokio::test(start_paused = true)]
async fn http3_adds_its_events() {
    use bluequic_tokio::http3::bluequic_http3::{Config, Request, Response};
    use bluequic_tokio::http3::{Client, Server};

    let memory = Memory::default();
    let pair = recording(memory.clone());
    let (client, server) = pair.connect(client_config()).await;
    let client = Client::new(client, Config::default()).unwrap();
    let server = Server::new(server, Config::default()).unwrap();
    let request = Request::new("GET", "https", "localhost", "/secret");
    let (mut sender, mut receiver) = client.send_request(&request).await.unwrap();
    sender.finish().await.unwrap();
    let incoming = server.accept().await.unwrap();
    let (_, mut sender, _) = incoming.receive().await.unwrap();
    sender.send_response(&Response::new(204)).await.unwrap();
    sender.finish().await.unwrap();
    assert_eq!(receiver.recv_response().await.unwrap().status, 204);
    close(&pair).await;

    let traces = memory.0.lock().unwrap();
    assert_eq!(traces.len(), 2);
    for (info, written) in traces.iter() {
        let written = written.lock().unwrap();
        let records = records(&written.0);
        for name in ["parameters_set", "frame_created", "frame_parsed"] {
            let name = format!("\"http3:{name}\"");
            assert!(records.iter().any(|r| r.contains(&name)), "{info:?} {name}");
        }
        assert!(!records.iter().any(|record| record.contains("/secret")));
    }
}

#[tokio::test(start_paused = true)]
async fn nothing_is_recorded_unless_an_output_wants_it() {
    let silent = Pair::new();
    let refusing = recording(|_: &TraceInfo| None);
    for pair in [silent, refusing] {
        let (client, server) = pair.connect(client_config()).await;
        assert!(client.with_qlog(|_| ()).is_none());
        exchange(&client, server, 1_000).await;
        close(&pair).await;
    }
}

/// Never takes anything, or fails.
struct Broken {
    fails: bool,
}

impl Broken {
    fn poll<T>(&self) -> Poll<io::Result<T>> {
        if self.fails {
            return Poll::Ready(Err(io::ErrorKind::StorageFull.into()));
        }
        Poll::Pending
    }
}

impl AsyncWrite for Broken {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.poll()
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }
}

fn broken(fails: bool) -> impl TraceOutput + Clone {
    move |_: &TraceInfo| Some(Box::new(Broken { fails }) as TraceWriter)
}

#[tokio::test(start_paused = true)]
async fn an_output_that_fails_does_not_harm_the_connection() {
    let pair = recording(broken(true));
    let (client, server) = pair.connect(client_config()).await;
    exchange(&client, server, 1_000_000).await;
    assert!(client.with_qlog(|_| ()).is_none());
    close(&pair).await;
}

#[tokio::test(start_paused = true)]
async fn an_output_that_hangs_delays_only_the_end() {
    let pair = recording(broken(false));
    let (client, server) = pair.connect(client_config()).await;
    exchange(&client, server, 1_000_000).await;
    let start = Instant::now();
    close(&pair).await;
    let waited = start.elapsed();
    let limit = Duration::from_secs(5);
    assert!(waited >= limit && waited < 2 * limit, "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn a_trace_ends_well_when_the_socket_fails() {
    let memory = Memory::default();
    let pair = recording(memory.clone());
    let (client, _server) = pair.connect(client_config()).await;
    // The client's socket notices, because the server is still sending to it.
    pair.network.set(|conditions| conditions.broken = true);
    assert_eq!(client.closed().await, ConnectionError::EndpointStopped);
    sleep(Duration::from_secs(1)).await;
    assert!(client.with_qlog(|_| ()).is_none());

    let traces = memory.0.lock().unwrap();
    let (_, written) = traces.iter().find(|(t, _)| t.side.is_client()).unwrap();
    let written = written.lock().unwrap();
    assert!(written.1, "not shut down");
    check_trace(&written.0, "client");
    // The end has the time at which it happened.
    let last = *records(&written.0).last().unwrap();
    let time = last.split_once("\"time\":").unwrap().1;
    let time = time.split(',').next().unwrap().parse::<f64>().unwrap();
    assert!(time < 10_000.0, "{last}");
}

/// A new directory, deleted at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let name = format!("bluequic-qlog-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn a_directory_gets_a_file_for_each_connection() {
    let dir = TempDir::new("files");
    let pair = recording(QlogDir::new(&dir.0).unwrap());
    let (client, server) = pair.connect(client_config()).await;
    exchange(&client, server, 100_000).await;
    close(&pair).await;

    let mut sides = Vec::new();
    for entry in std::fs::read_dir(&dir.0).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let side = name.split('_').nth(1).unwrap().to_owned();
        check_trace(&std::fs::read(entry.path()).unwrap(), &side);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = entry.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }
        sides.push(side);
    }
    sides.sort();
    assert_eq!(sides, ["client", "server"]);
}

#[tokio::test]
async fn a_directory_that_went_away_does_not_harm_the_connection() {
    let dir = TempDir::new("gone");
    let output = QlogDir::new(&dir.0).unwrap();
    drop(dir);
    let pair = recording(output);
    let (client, server) = pair.connect(client_config()).await;
    exchange(&client, server, 100_000).await;
    close(&pair).await;
}
