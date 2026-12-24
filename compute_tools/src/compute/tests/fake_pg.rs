//! Test-only stand-in for Postgres used by the `ddl_hash` bookkeeping tests.
//!
//! Split from `compute.rs` (and further into `protocol.rs`) so each file stays
//! small; the module is a child of `compute::tests`.

use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

mod protocol;

use protocol::handle_connection;

/// The body of an `SSLRequest` packet, i.e. the request magic without its
/// length prefix.
const SSL_REQUEST: [u8; 4] = [0x04, 0xd2, 0x16, 0x2f];

/// How the stand-in answers a simple query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryReply {
    /// One row, like a `SELECT` that matched.
    OneRow,
    /// No rows, like a `SELECT` that matched nothing, or any DDL.
    NoRows,
    /// An `ErrorResponse`, like a query against a missing table.
    Error,
    /// A successful answer for the first query of a connection and an error
    /// for every query after it.
    ErrorOnLaterQueries,
    /// A successful answer for the first query of a connection, after which
    /// the connection is hung up, like a server that goes away mid-session.
    CloseAfterFirstQuery,
    /// A single `bool` row (like the static-objects `EXISTS(...)` probe),
    /// answered over the extended query protocol.
    BoolRow(bool),
    /// Send the startup greeting and then hang up immediately, so the
    /// client's connection future observes an error.
    CloseImmediately,
}

/// Accept loop shared by the TCP and unix-socket stand-ins.
///
/// `accept` yields the next client connection (non-blocking; `WouldBlock`
/// means "nothing pending yet") and `next_reply` picks the canned answer for
/// it. Every connection is served on its own thread so that an open
/// connection does not block the next one; the handles are kept so that
/// `Drop` can join them instead of leaking orphan threads.
fn run_accept_loop<S, A, R>(
    stop: Arc<AtomicBool>,
    captured: Arc<Mutex<Vec<String>>>,
    conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
    mut accept: A,
    mut next_reply: R,
) where
    S: std::io::Read + std::io::Write + Send + 'static,
    A: FnMut() -> std::io::Result<S>,
    R: FnMut() -> QueryReply,
{
    while !stop.load(Ordering::SeqCst) {
        match accept() {
            Ok(stream) => {
                let reply = next_reply();
                let captured = Arc::clone(&captured);
                let handle = thread::spawn(move || {
                    let _ = handle_connection(stream, reply, Some(captured));
                });
                conns
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(handle);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

/// A loopback Postgres stand-in, stopped and cleaned up on drop.
pub(crate) struct FakePostgres {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
    socket_path: Option<PathBuf>,
    captured: Arc<Mutex<Vec<String>>>,
}

impl FakePostgres {
    /// Start listening on an ephemeral loopback TCP port.
    pub(crate) fn start(reply: QueryReply) -> Self {
        Self::start_sequence(vec![reply])
    }

    /// Start listening on the loopback TCP `port` (`0` picks an ephemeral one).
    ///
    /// A fixed port is needed for clients whose port is not configurable, e.g.
    /// the PgBouncer admin console on 6432.
    pub(crate) fn start_on_port(port: u16, reply: QueryReply) -> std::io::Result<Self> {
        Self::start_sequence_on_port(port, vec![reply])
    }

    /// Start listening on an ephemeral loopback TCP port, answering each new
    /// connection with the next entry of `replies` (the last one repeats).
    ///
    /// This lets a single test drive a code path that opens more than one
    /// connection (e.g. a hash lookup followed by a separate static-objects
    /// probe), each with its own canned answer.
    pub(crate) fn start_sequence(replies: Vec<QueryReply>) -> Self {
        Self::start_sequence_on_port(0, replies).expect("failed to bind the fake postgres listener")
    }

    /// Like [`FakePostgres::start_sequence`], but on the loopback TCP `port`
    /// (`0` picks an ephemeral one).
    pub(crate) fn start_sequence_on_port(
        port: u16,
        replies: Vec<QueryReply>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop);
        let replies = Arc::new(replies);
        let accepted = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_for_thread = Arc::clone(&captured);
        let conns = Arc::new(Mutex::new(Vec::new()));
        let conns_for_thread = Arc::clone(&conns);
        let thread = thread::spawn(move || {
            run_accept_loop(
                stop_for_thread,
                captured_for_thread,
                conns_for_thread,
                || listener.accept().map(|(stream, _)| stream),
                || {
                    let idx = accepted.fetch_add(1, Ordering::SeqCst);
                    *replies
                        .get(idx)
                        .or_else(|| replies.last())
                        .unwrap_or(&QueryReply::NoRows)
                },
            );
        });

        Ok(Self {
            port,
            stop,
            thread: Some(thread),
            conns,
            socket_path: None,
            captured,
        })
    }

    /// Start listening on the unix socket `<dir>/.s.PGSQL.6432`, which is
    /// where a client connecting to `host=<dir> port=6432` looks for it.
    pub(crate) fn start_on_unix_socket(dir: &Path, reply: QueryReply) -> std::io::Result<Self> {
        let socket_path = dir.join(".s.PGSQL.6432");
        let listener = UnixListener::bind(&socket_path)?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_for_thread = Arc::clone(&captured);
        let conns = Arc::new(Mutex::new(Vec::new()));
        let conns_for_thread = Arc::clone(&conns);
        let thread = thread::spawn(move || {
            run_accept_loop(
                stop_for_thread,
                captured_for_thread,
                conns_for_thread,
                || listener.accept().map(|(stream, _)| stream),
                || reply,
            );
        });

        Ok(Self {
            port: 6432,
            stop,
            thread: Some(thread),
            conns,
            socket_path: Some(socket_path),
            captured,
        })
    }

    /// The TCP port the stand-in listens on (`6432` for the unix socket one).
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// The simple-query SQL text received so far, in arrival order. Lets a
    /// test assert on the exact DDL a code path issued.
    pub(crate) fn captured(&self) -> Vec<String> {
        // A panicking connection thread poisons the lock; recover the data
        // instead of turning that into a second panic in the test.
        self.captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl Drop for FakePostgres {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // Best-effort join of the per-connection threads: give them a short
        // grace period to notice the client hang-up, but never block `Drop`
        // indefinitely. A client that keeps its connection open would otherwise
        // hang the test; whatever is still running is detached and reclaimed by
        // the OS when the test process exits.
        let handles: Vec<JoinHandle<()>> = {
            let mut conns = self
                .conns
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *conns)
        };
        let deadline = std::time::Instant::now() + Duration::from_millis(100);
        for handle in handles {
            while !handle.is_finished() && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
        if let Some(socket_path) = self.socket_path.take() {
            let _ = std::fs::remove_file(socket_path);
        }
    }
}
